"""Windows 防火墙快照的有界、并发安全回滚状态机。"""
import ipaddress
import json
import logging
import sqlite3
import time
from dataclasses import dataclass

from backend.core.config import EXEC_TIMEOUT_SECONDS
from backend.services import execute_retry
from backend.services.execute_runtime import remaining_seconds, run_command_once
from backend.services.firewall_runtime import DbFactory, FIREWALL_LOCK
from backend.services.firewall_rollback import FirewallRollbackResult

_LOGGER = logging.getLogger(__name__)


@dataclass(frozen=True)
class WindowsRuleIdentity:
    """从快照中严格解析出的 Windows 规则身份。"""

    src_ip: str
    action: str
    rule_name: str
    direction: str


def parse_windows_snapshot_identity(
    rule_comment: str, applied_rule: str
) -> WindowsRuleIdentity | None:
    """同时校验 Windows 规范前缀、动作、IPv4 和 netsh argv。"""
    prefix = "SecurityAgent-Windows-"
    if not rule_comment.startswith(prefix):
        return None
    remainder = rule_comment[len(prefix):]
    action = next((item for item in ("封禁攻击源IP", "隔离受害主机")
                   if remainder.startswith(f"{item}-")), None)
    if action is None:
        return None
    raw_ip = remainder[len(action) + 1:]
    try:
        src_ip = str(ipaddress.IPv4Address(raw_ip))
        argv = json.loads(applied_rule)
    except (ipaddress.AddressValueError, json.JSONDecodeError, TypeError):
        return None
    is_block = action == "封禁攻击源IP"
    rule_name = f"{'Block' if is_block else 'Isolate'}_{src_ip}"
    direction_arg = "dir=in" if is_block else "dir=out"
    expected = ["netsh", "advfirewall", "firewall", "add", "rule",
                f"name={rule_name}", direction_arg, "action=block",
                f"remoteip={src_ip}"]
    if argv != expected:
        return None
    return WindowsRuleIdentity(
        src_ip, action, rule_name, "Inbound" if is_block else "Outbound"
    )


def _result(snapshot_id: int, status: str, message: str, changed: bool = False
            ) -> FirewallRollbackResult:
    """构造统一回滚结果。"""
    return FirewallRollbackResult(
        status == "rolled_back", changed, message, status, snapshot_id
    )


def _commit_rolled_back(
    conn: sqlite3.Connection, snapshot: sqlite3.Row, changed: bool
) -> FirewallRollbackResult:
    """原子提交回滚状态、黑名单清理和幂等审计。"""
    snapshot_id = int(snapshot["id"])
    action = f"[rollback snapshot={snapshot_id} status=rolled_back]"
    result_text = json.dumps(
        {"original_snapshot_id": snapshot_id, "status": "rolled_back"},
        ensure_ascii=False,
    )
    try:
        conn.execute("BEGIN IMMEDIATE")
        cursor = conn.execute(
            "UPDATE firewall_rule_snapshot SET status='rolled_back',rolled_back_at=?,"
            "error_message=NULL WHERE id=? AND status='applied'",
            (max(int(time.time()), int(snapshot["applied_at"])), snapshot_id),
        )
        if cursor.rowcount != 1:
            conn.rollback()
            return _result(snapshot_id, "reconcile_required", "并发状态已变化")
        conn.execute("DELETE FROM black_ip WHERE firewall_snapshot_id=?", (snapshot_id,))
        existing = conn.execute(
            "SELECT id FROM execute_log WHERE decision_id=? AND exec_action=? LIMIT 1",
            (int(snapshot["decision_id"]), action),
        ).fetchone()
        if existing is None:
            conn.execute(
                "INSERT INTO execute_log(decision_id,exec_action,exec_result,exec_time,"
                "firewall_snapshot_id) VALUES (?,?,?,?,NULL)",
                (int(snapshot["decision_id"]), action, result_text,
                 time.strftime("%Y-%m-%d %H:%M:%S")),
            )
        conn.commit()
    except Exception as exc:
        conn.rollback()
        _LOGGER.exception("Windows 回滚数据库提交失败: snapshot_id=%s", snapshot_id)
        return _result(snapshot_id, "reconcile_required", f"数据库提交失败: {exc}")
    return _result(snapshot_id, "rolled_back", "Windows 防火墙规则已撤销", changed)


def rollback_windows_firewall(
    snapshot_id: int, db_factory: DbFactory
) -> FirewallRollbackResult:
    """按快照身份、资格窗口和独立命令期限撤销 Windows 规则。"""
    with FIREWALL_LOCK:
        with db_factory() as conn:
            conn.row_factory = sqlite3.Row
            snapshot = conn.execute(
                "SELECT * FROM firewall_rule_snapshot WHERE id=?", (snapshot_id,)
            ).fetchone()
            if snapshot is None:
                return _result(snapshot_id, "not_found", "未找到防火墙快照")
            status = snapshot["status"]
            if status == "rolled_back":
                return _result(snapshot_id, "rolled_back", "快照已经撤销")
            if status == "reconcile_required":
                return _result(snapshot_id, status, "快照待人工核对")
            if status != "applied":
                return _result(snapshot_id, "not_applicable", f"状态 {status} 不可撤销")
            applied_at, rollback_deadline = snapshot["applied_at"], snapshot["rollback_deadline"]
            if type(applied_at) is not int or type(rollback_deadline) is not int \
                    or rollback_deadline < applied_at:
                return _result(snapshot_id, "reconcile_required", "快照时间字段损坏")
            if time.time() > rollback_deadline:
                return _result(snapshot_id, "rollback_expired", "撤销期限已过")
            identity = parse_windows_snapshot_identity(
                snapshot["rule_comment"], snapshot["applied_rule"]
            )
            if identity is None or identity.src_ip != snapshot["src_ip"]:
                return _result(snapshot_id, "reconcile_required", "Windows 快照身份损坏")
            command_deadline = time.monotonic() + EXEC_TIMEOUT_SECONDS
            state = execute_retry.verify_windows_firewall_rule(
                identity.rule_name, identity.direction, identity.src_ip, command_deadline
            )
            if state == "unknown":
                return _result(snapshot_id, "reconcile_required", "首次规则核验状态未知")
            if state == "absent" or state == "not_applied":
                return _commit_rolled_back(conn, snapshot, False)
            timeout = remaining_seconds(command_deadline)
            if timeout <= 0.1:
                return _result(snapshot_id, "rollback_failed", "回滚命令预算不足")
            deleted = run_command_once(
                ["netsh", "advfirewall", "firewall", "delete", "rule",
                 f"name={identity.rule_name}"],
                shell=False, deadline=command_deadline, attempt_timeout=timeout,
            )
            final = execute_retry.verify_windows_firewall_rule(
                identity.rule_name, identity.direction, identity.src_ip, command_deadline
            )
            if final in {"not_applied", "absent"}:
                return _commit_rolled_back(conn, snapshot, True)
            if final == "applied":
                detail = deleted.error or deleted.stderr or "规则仍存在"
                return _result(snapshot_id, "rollback_failed", detail)
            return _result(snapshot_id, "reconcile_required", "最终规则状态未知")
