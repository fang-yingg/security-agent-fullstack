"""iptables 撤销精确重插补偿与原子数据库恢复."""
import logging
from collections.abc import Callable, Mapping
from typing import cast

from backend.services.firewall_rollback_types import (
    CachedBlackIp,
    RecoveryDecision,
    RollbackConnection,
    RollbackRecoveryContext,
)
from backend.services.firewall_rollback_validation import integrity_error
from backend.services.firewall_runtime import (
    CommandResult,
    DbFactory,
    RuleState,
    build_rule_commands,
    check_state,
    command_summary,
)

_LOGGER = logging.getLogger(__name__)
CommandRunner = Callable[[list[str]], CommandResult]


def _rollback_quietly(conn: RollbackConnection) -> None:
    """尽力回滚恢复事务并记录二次异常."""
    try:
        conn.rollback()
    except Exception:
        _LOGGER.exception("提交不确定恢复事务回滚失败")


def _cached_dict(cached: CachedBlackIp | None) -> dict[str, object] | None:
    """将不可变缓存转为恢复 SQL 所需业务字段."""
    if cached is None:
        return None
    return {
        "ip_addr": cached.ip_addr,
        "ban_reason": cached.ban_reason,
        "ban_start": cached.ban_start,
        "ban_end": cached.ban_end,
        "firewall_snapshot_id": cached.firewall_snapshot_id,
    }


def _restore_black_ip(
    conn: RollbackConnection,
    snapshot_id: int,
    cached: dict[str, object] | None,
) -> None:
    """按缓存精确恢复黑名单并查询确认全部业务字段."""
    if cached is None:
        unexpected = conn.execute(
            "SELECT id FROM black_ip WHERE firewall_snapshot_id=? LIMIT 1",
            (snapshot_id,),
        ).fetchone()
        if unexpected is not None:
            raise RuntimeError("撤销前无黑名单但恢复确认发现意外关联行")
        return
    conn.execute(
        "DELETE FROM black_ip WHERE firewall_snapshot_id=?", (snapshot_id,)
    )
    conn.execute(
        "INSERT INTO black_ip(ip_addr,ban_reason,ban_start,ban_end,"
        "firewall_snapshot_id) VALUES (?,?,?,?,?)",
        (
            cached["ip_addr"], cached["ban_reason"], cached["ban_start"],
            cached["ban_end"], snapshot_id,
        ),
    )
    confirmed = conn.execute(
        "SELECT ip_addr,ban_reason,ban_start,ban_end,firewall_snapshot_id "
        "FROM black_ip WHERE firewall_snapshot_id=? LIMIT 1",
        (snapshot_id,),
    ).fetchone()
    if confirmed is None or tuple(confirmed) != (
        cached["ip_addr"], cached["ban_reason"], cached["ban_start"],
        cached["ban_end"], snapshot_id,
    ):
        raise RuntimeError("恢复黑名单后确认查询与撤销前缓存不一致")


def _restore_state(
    snapshot_id: int,
    observed_status: str,
    error_message: str,
    cached: dict[str, object] | None,
    db_factory: DbFactory,
    *,
    keep_applied: bool,
) -> bool:
    """同一新事务条件更新、恢复确认黑名单并写诊断."""
    try:
        with db_factory() as opened:
            conn = cast(RollbackConnection, opened)
            try:
                if keep_applied:
                    cursor = conn.execute(
                        "UPDATE firewall_rule_snapshot SET error_message=? "
                        "WHERE id=? AND status='applied'",
                        (error_message, snapshot_id),
                    )
                else:
                    cursor = conn.execute(
                        "UPDATE firewall_rule_snapshot SET "
                        "status='reconcile_required',error_message=? "
                        "WHERE id=? AND status=?",
                        (error_message, snapshot_id, observed_status),
                    )
                if cursor.rowcount != 1:
                    raise RuntimeError(
                        f"恢复条件更新影响行数异常: rowcount={cursor.rowcount}"
                    )
                _restore_black_ip(conn, snapshot_id, cached)
                conn.commit()
                return True
            except Exception:
                _rollback_quietly(conn)
                _LOGGER.exception(
                    "严重: 提交不确定恢复失败: snapshot_id=%s, original_status=%s",
                    snapshot_id, observed_status,
                )
                return False
    except Exception:
        _LOGGER.exception(
            "严重: 无法打开提交不确定恢复事务: snapshot_id=%s, "
            "original_status=%s", snapshot_id, observed_status,
        )
        return False


def _restore_reconcile_state(
    snapshot_id: int,
    observed_status: str,
    error_message: str,
    cached: dict[str, object] | None,
    db_factory: DbFactory,
) -> bool:
    """条件转待核对，并在同一事务恢复及确认原黑名单."""
    return _restore_state(
        snapshot_id, observed_status, error_message, cached, db_factory,
        keep_applied=False,
    )


def _preserve_applied_state(
    snapshot_id: int,
    error_message: str,
    cached: dict[str, object] | None,
    db_factory: DbFactory,
) -> bool:
    """保持 applied，仅原子写诊断并恢复确认原黑名单."""
    return _restore_state(
        snapshot_id, "applied", error_message, cached, db_factory,
        keep_applied=True,
    )


def _identity_valid(
    context: RollbackRecoveryContext,
    snapshot: Mapping[str, object],
) -> bool:
    """再次校验快照完整性及其与候选上下文的同一身份."""
    if integrity_error(snapshot) is not None:
        return False
    return (
        int(snapshot["id"]) == context.snapshot_id
        and snapshot["src_ip"] == context.src_ip
        and snapshot["rule_comment"] == context.rule_comment
        and snapshot["table_name"] == context.table_name == "filter"
        and snapshot["chain_name"] == context.chain_name == "INPUT"
        and (
            context.cached_black_ip is None
            or context.cached_black_ip.firewall_snapshot_id == context.snapshot_id
        )
    )


def _safe_run(runner: CommandRunner, command: list[str], label: str) -> CommandResult:
    """将命令调用异常转成可核验、可诊断的不确定结果."""
    try:
        return runner(command)
    except Exception as exc:
        _LOGGER.exception("精确补偿 %s 调用异常: %s", label, command)
        return CommandResult(True, None, "", "", error=str(exc))


def _compensate_rule(
    context: RollbackRecoveryContext,
    snapshot: Mapping[str, object],
    observed_status: str,
    system_state: RuleState,
    diagnostic: str,
    runner: CommandRunner,
) -> RecoveryDecision | None:
    """五项条件及身份齐全时执行唯一一次精确重插并最终核验."""
    if not (
        context.candidate_changed
        and observed_status == "applied"
        and system_state == "absent"
        and snapshot["status"] == "applied"
        and _identity_valid(context, snapshot)
    ):
        _LOGGER.critical(
            "精确补偿入口校验失败: snapshot_id=%s; %s",
            context.snapshot_id, diagnostic,
        )
        return None
    insert, check, _ = build_rule_commands(context.src_ip, context.rule_comment)
    insert_result = _safe_run(runner, insert, "-I")
    final_result = _safe_run(runner, check, "最终 -C")
    final_state = check_state(final_result)
    full_diagnostic = (
        f"{diagnostic}; compensate_insert={command_summary(insert_result)}; "
        f"compensate_final_check={command_summary(final_result)}; "
        f"compensate_final_state={final_state}"
    )
    cached = _cached_dict(context.cached_black_ip)
    if final_state == "present":
        _preserve_applied_state(
            context.snapshot_id, full_diagnostic, cached, context.db_factory
        )
        return RecoveryDecision("rollback_failed", full_diagnostic)
    _restore_reconcile_state(
        context.snapshot_id, "applied", full_diagnostic, cached, context.db_factory
    )
    return RecoveryDecision(
        "reconcile_required", full_diagnostic, final_state == "absent"
    )
