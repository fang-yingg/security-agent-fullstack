"""防火墙撤销提交不确定恢复操作."""
import logging
import sqlite3
from collections.abc import Callable, Mapping
from typing import cast

from backend.services.firewall_rollback_compensation import (
    _cached_dict,
    _preserve_applied_state,
    _restore_reconcile_state,
)
from backend.services.firewall_rollback_types import (
    RecoveryDecision,
    RollbackRecoveryContext,
)
from backend.services.firewall_runtime import (
    CommandResult,
    DbFactory,
    RuleState,
    build_rule_commands,
    check_state,
    command_summary,
)

_LOGGER = logging.getLogger(__name__)
CheckRunner = Callable[[list[str]], CommandResult]
CompensationHook = Callable[
    [RollbackRecoveryContext, Mapping[str, object], str, RuleState, str, CheckRunner],
    RecoveryDecision | None,
]


def _read_snapshot(context: RollbackRecoveryContext) -> Mapping[str, object] | None:
    """使用全新连接重读目标快照，查询异常向调用方传播."""
    with context.db_factory() as conn:
        if isinstance(conn, sqlite3.Connection):
            conn.row_factory = sqlite3.Row
        row = conn.execute(
            "SELECT * FROM firewall_rule_snapshot WHERE id=?",
            (context.snapshot_id,),
        ).fetchone()
        return None if row is None else cast(Mapping[str, object], row)


def resolve_commit_uncertainty(
    context: RollbackRecoveryContext,
    trigger: str,
    run_check: CheckRunner,
    compensate: CompensationHook,
) -> RecoveryDecision:
    """新连接最终重读并按数据库/系统组合恢复状态."""
    try:
        snapshot = _read_snapshot(context)
    except Exception as exc:
        message = f"恢复快照重读失败: {exc}; trigger={trigger}"
        _LOGGER.exception("严重数据库错误: snapshot_id=%s", context.snapshot_id)
        return RecoveryDecision("reconcile_required", message)

    _, check, _ = build_rule_commands(context.src_ip, context.rule_comment)
    try:
        check_result = run_check(check)
    except Exception as exc:
        _LOGGER.exception("恢复只读 -C 调用异常: snapshot_id=%s", context.snapshot_id)
        check_result = CommandResult(False, None, "", "", error=str(exc))
    system_state = check_state(check_result)
    observed_status = "missing" if snapshot is None else str(snapshot["status"])
    diagnostic = (
        f"original_status={observed_status}; trigger={trigger}; "
        f"recheck={system_state}; {command_summary(check_result)}"
    )
    cached = _cached_dict(context.cached_black_ip)

    if snapshot is None:
        _LOGGER.critical(
            "快照消失，无法持久化阻断状态: snapshot_id=%s; %s",
            context.snapshot_id,
            diagnostic,
        )
        changed = system_state == "absent" and context.candidate_changed
        return RecoveryDecision("reconcile_required", diagnostic, changed)
    if observed_status == "rolled_back" and system_state == "absent":
        return RecoveryDecision(
            "rolled_back", diagnostic, context.candidate_changed
        )
    if observed_status == "applied" and system_state == "present":
        _preserve_applied_state(context.snapshot_id, diagnostic, cached, context.db_factory)
        return RecoveryDecision("rollback_failed", diagnostic)
    if (
        observed_status == "applied"
        and system_state == "absent"
        and context.candidate_changed
    ):
        decision = compensate(
            context, snapshot, observed_status, system_state, diagnostic, run_check
        )
        if decision is not None:
            return decision
    _restore_reconcile_state(
        context.snapshot_id,
        observed_status,
        diagnostic,
        cached,
        context.db_factory,
    )
    return RecoveryDecision("reconcile_required", diagnostic)
