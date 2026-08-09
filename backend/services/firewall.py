"""iptables 防火墙快照服务."""
import ipaddress
import logging
import platform
import sqlite3
import time
from backend.core.config import EXEC_TIMEOUT_SECONDS, ROLLBACK_WINDOW_SECONDS
from backend.services.firewall_apply_persistence import (
    create_finished_snapshot as _create_finished, log_snapshot as _log,
    record_failure as _record_failure)
from backend.services.firewall_apply_types import (
    FirewallApplyResult, latest_snapshot as _latest)
from backend.services.firewall_runtime import (
    FIREWALL_LOCK, CommandResult, DeadlineCommandRunner, DbFactory,
    build_rule_commands as _commands, check_state as _check_state,
    command_summary as _command_summary, compensate_rule as _compensate,
    compensation_message as _compensation_message,
    has_external_rule as _has_external_rule, run_command as _run_command,
)
from backend.services.execute_progress import notify_progress, retrying_progress
from backend.services.execute_retry import CommandSpec
from backend.services.execute_types import ProgressCallback
_LOGGER = logging.getLogger(__name__)
def compensate_semi_command(spec: CommandSpec, deadline: float) -> tuple[str, str]:
    """撤销失败的半自动防火墙命令并核验恢复状态。"""
    if spec.verifier is None:
        return "reconcile_required", "命令缺少规则核验器，无法确认回滚结果"
    if spec.verifier(deadline) == "not_applied":
        return "apply_failed", "命令失败后规则未生效，无需执行逆向命令"
    command = spec.command
    if command[0] == "iptables" and command[1] == "-A":
        rollback = [command[0], "-D", *command[2:]]
    elif command[:5] == ["netsh", "advfirewall", "firewall", "add", "rule"]:
        rule_name = next((item for item in command if item.startswith("name=")), None)
        if rule_name is None:
            return "reconcile_required", "netsh 命令缺少规则名称，无法安全回滚"
        rollback = ["netsh", "advfirewall", "firewall", "delete", "rule", rule_name]
    else:
        return "reconcile_required", "命令不属于可补偿的防火墙动作"
    result = _run_command(rollback, deadline=deadline)
    state = spec.verifier(deadline)
    detail = _command_summary(result)
    if state == "not_applied":
        return "apply_failed", f"失败命令已自动回滚，规则恢复为未执行状态；{detail}"
    reason = "规则仍存在" if state == "applied" else "规则状态无法确认"
    return "reconcile_required", f"失败命令回滚后{reason}；{detail}"
def _apply_locked(
    conn: sqlite3.Connection, decision_id: int, src_ip: str, exec_time: str,
    retry_failed: bool, deadline: float, cycle_attempt: int,
    on_progress: ProgressCallback | None,
) -> FirewallApplyResult:
    """在进程锁和单连接内执行完整状态机."""
    runner = DeadlineCommandRunner(deadline, _run_command)
    latest = _latest(conn, decision_id)
    if latest is not None:
        status, snapshot_id = latest["status"], int(latest["id"])
        if status in {"applied", "no_change"}:
            return FirewallApplyResult(True, False, "该决策已完成，幂等返回", status, snapshot_id)
        if status in {"prepared", "reconcile_required"}:
            return FirewallApplyResult(False, False, "快照待人工核对，拒绝重试", status, snapshot_id)
        if status == "apply_failed":
            rows = conn.execute(
                "SELECT status FROM firewall_rule_snapshot WHERE decision_id=? "
                "ORDER BY attempt_no DESC LIMIT 2",
                (decision_id,),
            ).fetchall()
            if sum(1 for row in rows if row["status"] == "apply_failed") >= 2:
                return FirewallApplyResult(
                    False, False, "本执行周期两次真实尝试均失败", status, snapshot_id
                )
    active = conn.execute(
        "SELECT * FROM firewall_rule_snapshot WHERE src_ip=? "
        "AND status IN ('prepared','applied','reconcile_required') LIMIT 1",
        (src_ip,),
    ).fetchone()
    if active is not None:
        status, snapshot_id = active["status"], int(active["id"])
        if status != "applied":
            return FirewallApplyResult(False, False, "同 IP 有待核对快照", status, snapshot_id)
        check = _commands(src_ip, active["rule_comment"])[1]
        if _check_state(
            check_result := runner.run(check)
        ) == "present":
            try:
                _log(conn, decision_id, snapshot_id, "复用已存在系统规则", exec_time)
                conn.commit()
                return FirewallApplyResult(True, False, "复用同 IP 已应用规则", status, snapshot_id)
            except Exception:
                conn.rollback()
                _LOGGER.exception("复用规则日志写入失败: snapshot_id=%s", snapshot_id)
                return FirewallApplyResult(False, False, "复用日志写入失败", "reconcile_required", snapshot_id)
        return _record_failure(
            conn, decision_id, snapshot_id, "reconcile_required",
            f"数据库活动快照与系统规则不一致；-C {_command_summary(check_result)}", exec_time,
            command_count=runner.invocation_count,
            attempt_count=0,
        )
    attempt_no = int(conn.execute(
        "SELECT COALESCE(MAX(attempt_no),0)+1 FROM firewall_rule_snapshot WHERE decision_id=?",
        (decision_id,),
    ).fetchone()[0])
    if cycle_attempt == 2:
        previous_snapshot_id = int(latest["id"]) if latest is not None else None
        notify_progress(on_progress, retrying_progress(previous_snapshot_id))
    attempt_count = 1
    saved = runner.run(["iptables-save", "-t", "filter"])
    if not (saved.started and not saved.timed_out and saved.returncode == 0):
        message = f"iptables-save 失败: {_command_summary(saved)}"
        snapshot_id = _create_finished(
            conn, decision_id, attempt_no, src_ip, saved.stdout,
            "apply_failed", message, exec_time,
        )
        return FirewallApplyResult(
            False, False, message, "apply_failed", snapshot_id,
            retryable=not saved.started,
            command_invocation_count=runner.invocation_count,
            attempt_count=attempt_count,
        )
    if _has_external_rule(saved.stdout, src_ip):
        message = "已存在外部精确等价规则，未作修改"
        snapshot_id = _create_finished(
            conn, decision_id, attempt_no, src_ip, saved.stdout,
            "no_change", message, exec_time,
        )
        if snapshot_id is None:
            return FirewallApplyResult(
                False, False, "外部规则快照写入失败", "apply_failed",
                attempt_count=attempt_count,
            )
        return FirewallApplyResult(
            True, False, message, "no_change", snapshot_id,
            attempt_count=attempt_count,
        )
    try:
        cursor = conn.execute(
            "INSERT INTO firewall_rule_snapshot(decision_id,attempt_no,src_ip,original_rules,"
            "status,created_at) VALUES (?,?,?,?,'prepared',?)",
            (decision_id, attempt_no, src_ip, saved.stdout, int(time.time())),
        )
        snapshot_id = int(cursor.lastrowid)
        comment = f"SecurityAgent-AutoBlock-{snapshot_id}"
        insert, check, delete = _commands(src_ip, comment)
        conn.execute(
            "UPDATE firewall_rule_snapshot SET applied_rule=?,rule_comment=? WHERE id=?",
            (" ".join(insert), comment, snapshot_id),
        )
        conn.commit()
    except Exception:
        conn.rollback()
        _LOGGER.exception("prepared 快照创建或提交失败: decision_id=%s", decision_id)
        return FirewallApplyResult(
            False, False, "prepared 快照创建失败", "apply_failed",
            attempt_count=attempt_count,
        )
    inserted = runner.run(insert)
    if not inserted.started:
        detail = inserted.error or inserted.stderr or "命令未启动"
        return _record_failure(
            conn, decision_id, snapshot_id, "apply_failed",
            f"iptables 添加命令未启动: {detail}", exec_time,
            retryable=True, command_count=runner.invocation_count,
            attempt_count=attempt_count,
        )
    checked_result = runner.run(check)
    checked = _check_state(checked_result)
    if checked == "absent":
        return _record_failure(
            conn, decision_id, snapshot_id, "apply_failed",
            "核对确认系统规则不存在", exec_time,
            retryable=True, command_count=runner.invocation_count,
            attempt_count=attempt_count,
        )
    if checked == "unknown":
        return _record_failure(
            conn, decision_id, snapshot_id, "reconcile_required",
            f"系统规则核对结果不确定；-C {_command_summary(checked_result)}", exec_time,
            command_count=runner.invocation_count,
            attempt_count=attempt_count,
        )
    if inserted.timed_out or inserted.returncode != 0:
        post_state, delete_summary = _compensate(runner, check, delete)
        status, message = _compensation_message("添加异常", post_state, delete_summary)
        return _record_failure(
            conn, decision_id, snapshot_id, status, message, exec_time,
            command_count=runner.invocation_count,
            attempt_count=attempt_count,
        )
    applied_at = int(time.time())
    try:
        conn.execute(
            "UPDATE firewall_rule_snapshot SET status='applied',applied_at=?,"
            "rollback_deadline=? WHERE id=?",
            (applied_at, applied_at + ROLLBACK_WINDOW_SECONDS, snapshot_id),
        )
        conn.execute(
            "INSERT INTO black_ip(ip_addr,ban_reason,ban_start,ban_end,firewall_snapshot_id) "
            "VALUES (?,?,?,?,?)",
            (src_ip, f"自动封禁决策 {decision_id}", exec_time, "永久黑名单", snapshot_id),
        )
        _log(conn, decision_id, snapshot_id, "iptables 封禁规则应用成功", exec_time)
        conn.commit()
        return FirewallApplyResult(
            True, True, "iptables 封禁规则应用成功", "applied", snapshot_id,
            command_invocation_count=runner.invocation_count,
            attempt_count=attempt_count,
        )
    except Exception:
        conn.rollback()
        _LOGGER.exception("最终防火墙业务事务失败: snapshot_id=%s", snapshot_id)
        post_state, delete_summary = _compensate(runner, check, delete)
        status, message = _compensation_message("最终事务失败", post_state, delete_summary)
        return _record_failure(
            conn, decision_id, snapshot_id, status, message, exec_time,
            command_count=runner.invocation_count,
            attempt_count=attempt_count,
        )
def apply_iptables_block(
    decision_id: int,
    src_ip: str,
    exec_time: str,
    retry_failed: bool = False,
    db_factory: DbFactory | None = None,
    deadline: float | None = None,
    cycle_attempt: int = 1,
    on_progress: ProgressCallback | None = None,
) -> FirewallApplyResult:
    """应用 IPv4 封禁规则.

    Args:
        decision_id: 决策记录 ID
        src_ip: 待封禁的 IPv4 地址
        exec_time: 执行时间文本
        retry_failed: 是否重试既有明确失败
        db_factory: 可选数据库上下文工厂
        deadline: 执行周期的单调时钟绝对期限
        cycle_attempt: 顶层重试周期序号，仅允许 1 或 2
        on_progress: 可选的执行阶段回调

    Returns:
        防火墙规则应用结果
    """
    if cycle_attempt not in {1, 2}:
        raise ValueError("cycle_attempt 仅允许整数 1 或 2")
    try:
        normalized_ip = str(ipaddress.IPv4Address(src_ip))
    except ipaddress.AddressValueError:
        return FirewallApplyResult(False, False, "源地址不是合法 IPv4 地址", "apply_failed")
    if db_factory is None:
        from backend.core.database import get_db
        db_factory = get_db
    effective_deadline = (
        deadline if deadline is not None
        else time.monotonic() + EXEC_TIMEOUT_SECONDS
    )
    acquired = FIREWALL_LOCK.acquire(
        timeout=max(0.0, effective_deadline - time.monotonic())
    )
    if not acquired:
        return FirewallApplyResult(
            False, False, "等待防火墙执行锁超时", "apply_failed", retryable=True
        )
    try:
        try:
            with db_factory() as conn:
                if isinstance(conn, sqlite3.Connection):
                    conn.row_factory = sqlite3.Row
                return _apply_locked(
                    conn, decision_id, normalized_ip, exec_time,
                    retry_failed, effective_deadline, cycle_attempt, on_progress,
                )
        except Exception:
            _LOGGER.exception("防火墙状态机数据库访问失败: decision_id=%s", decision_id)
            return FirewallApplyResult(False, False, "数据库访问失败", "apply_failed")
    finally:
        FIREWALL_LOCK.release()


def rollback_iptables(
    decision_id: int, db_factory: DbFactory | None = None
) -> FirewallApplyResult:
    """按决策记录回滚可撤销的防火墙规则.

    Args:
        decision_id: 决策记录 ID。
        db_factory: 可选数据库连接上下文工厂。

    Returns:
        防火墙回滚结果。
    """
    if db_factory is None:
        from backend.core.database import get_db
        db_factory = get_db
    with db_factory() as conn:
        decision = conn.execute(
            "SELECT suggest_action FROM decision_record WHERE id=?", (decision_id,)
        ).fetchone()
        if decision is None:
            return FirewallApplyResult(False, False, "决策记录不存在", "not_found")
        action = decision["suggest_action"]
        if action not in {"封禁攻击源IP", "隔离受害主机"}:
            return FirewallApplyResult(
                False, False, "该决策动作不支持撤销", "not_applicable"
            )
        snapshot = _latest(conn, decision_id)
    if snapshot is None:
        return FirewallApplyResult(
            False, False, "未找到该决策的防火墙快照", "not_applicable"
        )
    snapshot_id, status = int(snapshot["id"]), snapshot["status"]
    if status == "rolled_back":
        return FirewallApplyResult(
            True, False, "防火墙快照已经撤销", status, snapshot_id
        )
    if status != "applied":
        return FirewallApplyResult(
            False, False, f"快照状态 {status} 不可撤销",
            "not_applicable", snapshot_id,
        )
    applied_at, rollback_deadline = (
        snapshot["applied_at"], snapshot["rollback_deadline"]
    )
    if type(applied_at) is not int or type(rollback_deadline) is not int \
            or rollback_deadline < applied_at:
        return FirewallApplyResult(
            False, False, "快照时间字段损坏", "reconcile_required", snapshot_id
        )
    if time.time() > rollback_deadline:
        return FirewallApplyResult(
            False, False, "撤销期限已过", "rollback_expired", snapshot_id
        )
    if platform.system().lower() != "linux":
        from backend.services.execute_rollback import rollback_firewall_snapshot
        result = rollback_firewall_snapshot(snapshot_id, db_factory)
        return FirewallApplyResult(
            result.success, result.changed, result.message, result.status,
            result.snapshot_id,
        )
    src_ip, comment = snapshot["src_ip"], snapshot["rule_comment"]
    try:
        src_ip = str(ipaddress.IPv4Address(src_ip))
    except ipaddress.AddressValueError:
        return FirewallApplyResult(
            False, False, "快照源 IP 损坏", "reconcile_required", snapshot_id
        )
    valid_comments = (
        {"SecurityAgent-Isolate"} if action == "隔离受害主机" else
        {"SecurityAgent-AutoBlock", f"SecurityAgent-AutoBlock-{snapshot_id}"}
    )
    if comment not in valid_comments:
        return FirewallApplyResult(
            False, False, "快照规则标识损坏", "reconcile_required", snapshot_id
        )
    _, check, delete = _commands(src_ip, comment)
    if action == "隔离受害主机":
        check = ["FORWARD" if item == "INPUT" else item for item in check]
        delete = ["FORWARD" if item == "INPUT" else item for item in delete]
    with FIREWALL_LOCK:
        first_state = _check_state(_run_command(check))
        if first_state == "unknown":
            return FirewallApplyResult(
                False, False, "首次规则核验状态未知",
                "reconcile_required", snapshot_id,
            )
        changed = False
        if first_state == "present":
            delete_result = _run_command(delete)
            final_state = _check_state(_run_command(check))
            if final_state != "absent":
                detail = _command_summary(delete_result)
                status = "rollback_failed" if final_state == "present" \
                    else "reconcile_required"
                return FirewallApplyResult(
                    False, False, f"规则删除后未确认消失；{detail}",
                    status, snapshot_id,
                )
            changed = True
        try:
            with db_factory() as conn:
                cursor = conn.execute(
                    "UPDATE firewall_rule_snapshot SET status='rolled_back',"
                    "rolled_back_at=?,error_message=NULL WHERE id=? AND status='applied'",
                    (max(int(time.time()), applied_at), snapshot_id),
                )
                if cursor.rowcount != 1:
                    conn.rollback()
                    return FirewallApplyResult(
                        False, changed, "快照状态已并发变化",
                        "reconcile_required", snapshot_id,
                    )
                conn.execute(
                    "DELETE FROM black_ip WHERE firewall_snapshot_id=?", (snapshot_id,)
                )
                audit_action = f"[rollback snapshot={snapshot_id} status=rolled_back]"
                exists = conn.execute(
                    "SELECT id FROM execute_log WHERE decision_id=? AND exec_action=?",
                    (decision_id, audit_action),
                ).fetchone()
                if exists is None:
                    conn.execute(
                        "INSERT INTO execute_log(decision_id,exec_action,exec_result,"
                        "exec_time,firewall_snapshot_id) VALUES (?,?,?,?,NULL)",
                        (decision_id, audit_action, "防火墙规则已撤销",
                         time.strftime("%Y-%m-%d %H:%M:%S")),
                    )
                conn.commit()
        except Exception:
            _LOGGER.exception("回滚状态提交失败: snapshot_id=%s", snapshot_id)
            return FirewallApplyResult(
                False, changed, "规则已删除但状态提交失败",
                "reconcile_required", snapshot_id,
            )
    return FirewallApplyResult(
        True, changed, "iptables 规则已精确撤销", "rolled_back", snapshot_id
    )
