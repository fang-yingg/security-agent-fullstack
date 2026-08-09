"""按快照精确撤销 iptables 防火墙规则."""
import logging
import sqlite3
import time
from collections.abc import Mapping
from dataclasses import dataclass
from typing import cast

from backend.services.firewall_runtime import (
    FIREWALL_LOCK,
    CommandResult,
    DbFactory,
    build_rule_commands,
    check_state,
    command_summary,
    run_command,
)
from backend.services.firewall_rollback_types import (
    CachedBlackIp,
    RollbackConnection,
    RollbackRecoveryContext,
    cache_black_ip,
)
from backend.services.firewall_rollback_compensation import (
    _compensate_rule,
    _restore_reconcile_state,
)
from backend.services.firewall_rollback_recovery import resolve_commit_uncertainty
from backend.services.firewall_rollback_validation import integrity_error, valid_time

_LOGGER = logging.getLogger(__name__)
_run_command = run_command
@dataclass(frozen=True)
class FirewallRollbackResult:
    """防火墙撤销结果."""

    success: bool
    changed: bool
    message: str
    status: str
    snapshot_id: int
def _result(
    snapshot_id: int,
    status: str,
    message: str,
    *,
    changed: bool = False,
) -> FirewallRollbackResult:
    """构造满足成功状态不变量的结果."""
    return FirewallRollbackResult(
        status == "rolled_back", changed, message, status, snapshot_id
    )
def _rollback_quietly(conn: RollbackConnection) -> None:
    """记录数据库回滚本身的异常."""
    try:
        conn.rollback()
    except Exception:
        _LOGGER.exception("撤销事务回滚失败")


def _persist_error(
    conn: RollbackConnection | None,
    snapshot_id: int,
    original_status: str,
    message: str,
    *,
    transition: bool,
) -> None:
    """尽力条件持久化完整诊断及可选待核对状态."""
    if conn is None:
        _LOGGER.error("无法持久化撤销诊断: %s", message)
        return
    status_sql = "status='reconcile_required', " if transition else ""
    try:
        conn.execute(
            f"UPDATE firewall_rule_snapshot SET {status_sql}error_message=? "
            "WHERE id=? AND status=?",
            (message, snapshot_id, original_status),
        )
        conn.commit()
    except Exception:
        _rollback_quietly(conn)
        _LOGGER.exception("撤销诊断写入失败: snapshot_id=%s", snapshot_id)


def _commit_absent(
    conn: RollbackConnection,
    snapshot: Mapping[str, object],
    cached_black_ip: CachedBlackIp | None,
    db_factory: DbFactory,
    *,
    candidate_changed: bool,
) -> FirewallRollbackResult:
    """在规则明确不存在时原子收敛快照和黑名单."""
    snapshot_id = int(snapshot["id"])
    context = RollbackRecoveryContext(
        snapshot_id,
        candidate_changed,
        cached_black_ip,
        db_factory,
        cast(str, snapshot["src_ip"]),
        cast(str, snapshot["rule_comment"]),
        cast(str, snapshot["table_name"]),
        cast(str, snapshot["chain_name"]),
    )
    rolled_back_at = max(int(time.time()), int(snapshot["applied_at"]))
    try:
        cursor = conn.execute(
            "UPDATE firewall_rule_snapshot SET status='rolled_back',rolled_back_at=?,"
            "error_message=NULL WHERE id=? AND status='applied'",
            (rolled_back_at, snapshot_id),
        )
        if cursor.rowcount != 1:
            _rollback_quietly(conn)
            return _resolve_commit_uncertainty(context, "正常收敛条件更新未命中", conn)
        conn.execute(
            "DELETE FROM black_ip WHERE firewall_snapshot_id=?", (snapshot_id,)
        )
        conn.commit()
    except Exception as exc:
        _rollback_quietly(conn)
        _LOGGER.exception("撤销正常事务提交不确定: snapshot_id=%s", snapshot_id)
        return _resolve_commit_uncertainty(context, f"正常收敛事务异常: {exc}", conn)
    return _result(
        snapshot_id, "rolled_back", "iptables 规则已精确撤销",
        changed=candidate_changed,
    )


def _resolve_commit_uncertainty(
    context: RollbackRecoveryContext,
    message: str,
    conn: RollbackConnection | None,
) -> FirewallRollbackResult:
    """用新连接最终重读并转为公共撤销结果."""
    del conn
    decision = resolve_commit_uncertainty(
        context, message, _run_command, _compensate_rule
    )
    return _result(
        context.snapshot_id,
        decision.status,
        decision.message,
        changed=decision.changed,
    )


def _rollback_loaded(
    snapshot: Mapping[str, object],
    black_ip: CachedBlackIp | None,
    request_time: float,
    conn: RollbackConnection | None = None,
    db_factory: DbFactory | None = None,
) -> FirewallRollbackResult:
    """对已读取快照执行基础撤销状态机."""
    snapshot_id = int(snapshot["id"])
    status = cast(str, snapshot["status"])
    if status == "rolled_back":
        return _result(snapshot_id, "rolled_back", "快照已经撤销，幂等返回")
    if status == "reconcile_required":
        return _result(snapshot_id, status, "快照待人工核对")
    if status in {"prepared", "no_change", "apply_failed"}:
        return _result(snapshot_id, "not_applicable", f"状态 {status} 不可撤销")
    applied_at = snapshot["applied_at"]
    deadline = snapshot["rollback_deadline"]
    if (
        not valid_time(applied_at)
        or not valid_time(deadline)
        or deadline < applied_at
    ):
        message = (
            f"时间字段损坏: snapshot_id={snapshot_id}, original_status={status}, "
            f"applied_at={applied_at!r}, rollback_deadline={deadline!r}"
        )
        _persist_error(conn, snapshot_id, status, message, transition=True)
        return _result(snapshot_id, "reconcile_required", message)
    deadline_time = cast(int, deadline)
    if request_time > deadline_time:
        return _result(snapshot_id, "rollback_expired", "撤销期限已过")
    damaged = integrity_error(snapshot)
    if damaged is not None:
        message = (
            f"快照字段 {damaged} 损坏: snapshot_id={snapshot_id}, "
            f"original_status={status}"
        )
        _persist_error(conn, snapshot_id, status, message, transition=True)
        return _result(snapshot_id, "reconcile_required", message)
    _, check, delete = build_rule_commands(
        cast(str, snapshot["src_ip"]), cast(str, snapshot["rule_comment"])
    )
    first_result = _run_command(check)
    first_state = check_state(first_result)
    if first_state == "absent":
        if conn is None or db_factory is None:
            return _result(snapshot_id, "reconcile_required", "缺少数据库恢复上下文")
        return _commit_absent(
            conn, snapshot, black_ip, db_factory, candidate_changed=False
        )
    if first_state == "unknown":
        message = f"首次 -C 状态未知；{command_summary(first_result)}"
        _persist_error(conn, snapshot_id, status, message, transition=True)
        return _result(snapshot_id, "reconcile_required", message)
    try:
        delete_result = _run_command(delete)
    except Exception as exc:
        _LOGGER.exception("iptables -D 调用异常: snapshot_id=%s", snapshot_id)
        delete_result = CommandResult(False, None, "", "", error=str(exc))
    final_result = _run_command(check)
    final_state = check_state(final_result)
    diagnostic = (
        f"-D {command_summary(delete_result)}；最终 -C {command_summary(final_result)}"
    )
    if final_state == "absent":
        if conn is None or db_factory is None:
            return _result(snapshot_id, "reconcile_required", "缺少数据库恢复上下文")
        return _commit_absent(
            conn, snapshot, black_ip, db_factory, candidate_changed=True
        )
    if final_state == "present":
        message = f"删除后规则仍存在；{diagnostic}"
        _persist_error(conn, snapshot_id, status, message, transition=False)
        return _result(snapshot_id, "rollback_failed", message)
    message = f"删除后规则状态未知；{diagnostic}"
    _persist_error(conn, snapshot_id, status, message, transition=True)
    return _result(snapshot_id, "reconcile_required", message)


def rollback_iptables_block(
    snapshot_id: int,
    db_factory: DbFactory | None = None,
) -> FirewallRollbackResult:
    """根据快照 ID 精确撤销 iptables 封禁规则.

    Args:
        snapshot_id: 防火墙快照 ID
        db_factory: 可选数据库连接上下文工厂

    Returns:
        基础撤销状态机结果
    """
    if db_factory is None:
        from backend.core.database import get_db
        db_factory = get_db
    with FIREWALL_LOCK:
        try:
            with db_factory() as conn:
                if isinstance(conn, sqlite3.Connection):
                    conn.row_factory = sqlite3.Row
                try:
                    snapshot_row = conn.execute(
                        "SELECT * FROM firewall_rule_snapshot WHERE id=?", (snapshot_id,)
                    ).fetchone()
                except Exception as exc:
                    _LOGGER.exception("撤销快照查询失败: snapshot_id=%s", snapshot_id)
                    return _result(snapshot_id, "rollback_failed", f"快照查询失败: {exc}")
                try:
                    black_row = conn.execute(
                        "SELECT ip_addr,ban_reason,ban_start,ban_end,firewall_snapshot_id "
                        "FROM black_ip WHERE firewall_snapshot_id=? LIMIT 1",
                        (snapshot_id,),
                    ).fetchone()
                except Exception as exc:
                    _LOGGER.exception("撤销关联黑名单查询失败: snapshot_id=%s", snapshot_id)
                    if snapshot_row is not None:
                        snapshot = cast(Mapping[str, object], snapshot_row)
                        status = cast(str, snapshot["status"])
                        message = (
                            f"关联黑名单查询异常: {exc}; snapshot_id={snapshot_id}; "
                            f"original_status={status}"
                        )
                        _persist_error(conn, snapshot_id, status, message, transition=False)
                    else:
                        message = f"关联黑名单查询异常: {exc}; snapshot_id={snapshot_id}"
                    return _result(snapshot_id, "rollback_failed", message)
                request_time = time.time()
                if snapshot_row is None:
                    return _result(snapshot_id, "not_found", "未找到防火墙快照")
                snapshot = cast(Mapping[str, object], snapshot_row)
                return _rollback_loaded(
                    snapshot, cache_black_ip(black_row), request_time, conn, db_factory
                )
        except Exception as exc:
            _LOGGER.exception("撤销初始数据库读取失败: snapshot_id=%s", snapshot_id)
            return _result(snapshot_id, "rollback_failed", f"数据库读取失败: {exc}")
