"""半自动与生产模式的通用命令执行流程."""
import json
import time
from functools import partial
from backend.core.config import EXEC_MAX_ATTEMPTS, EXEC_TIMEOUT_SECONDS
from backend.services.execute_degrade import (
    finish_degraded as _finish_degraded, format_retry_result as _format_retry_result)
from backend.services.execute_feedback import feed_evolve
from backend.services.execute_persistence import (
    create_generic_snapshot, record_execution, update_snapshot_error)
from backend.services.execute_retry import (
    CommandSpec, build_command_plan, build_command_spec, execute_plan_with_retry,
    execute_with_retry, verify_iptables_rule,
)
from backend.services.execute_runtime import (
    CommandAttemptResult, remaining_seconds, run_command_once)
from backend.services.execute_types import ExecuteResult, ProgressCallback
from backend.services.firewall import compensate_semi_command
ROLLBACKABLE_ACTIONS: set[str] = {"封禁攻击源IP", "隔离受害主机"}
RECORD_ONLY_ACTION = "仅记录告警, 持续观测"
def _record_only(decision_id: int, src_ip: str, action: str, now: str,
                 event_type: str = "", level: str = "") -> ExecuteResult:
    """不启动进程地直接持久化仅记录动作。"""
    result_text = f"[仅记录] 已持久化告警并持续观测: {src_ip}"
    record_execution(decision_id, src_ip, action, result_text, now, None)
    feed_evolve(src_ip, action, result_text,
                event_type=event_type, level=level)
    return ExecuteResult(True, result_text, "completed", attempt_count=0,
                         max_attempts=EXEC_MAX_ATTEMPTS)
def capture_firewall_snapshot(os_type: str, deadline: float) -> CommandAttemptResult:
    """在共享 deadline 内采集防火墙规则快照。"""
    command = (["netsh", "advfirewall", "firewall", "show", "rule", "name=all"]
               if os_type == "windows" else ["iptables-save", "-t", "filter"])
    return run_command_once(
        command, shell=False, deadline=deadline,
        attempt_timeout=remaining_seconds(deadline),
    )
def _prepare_snapshot(
    decision_id: int, src_ip: str, action: str, os_type: str, deadline: float,
    rule_comment: str, applied_rule: str,
) -> tuple[int | None, str | None]:
    """先采集规则再持久化通用快照。"""
    captured = capture_firewall_snapshot(os_type, deadline)
    if captured.returncode != 0 or captured.timed_out or not captured.started:
        reason = captured.error or captured.stderr or "快照命令异常退出"
        return None, f"防火墙快照采集失败: {reason}"
    snapshot_id = create_generic_snapshot(
        decision_id, src_ip, action, original_rules=captured.stdout,
        applied_rule=applied_rule, rule_comment=rule_comment,
    )
    return ((snapshot_id, None) if snapshot_id is not None
            else (None, "防火墙快照持久化失败"))
def execute_semi(
    decision_id: int, src_ip: str, action: str, dst_ip: str, now: str,
    os_type: str, deadline: float | None = None,
    on_progress: ProgressCallback | None = None,
    event_type: str = "", level: str = "",
) -> ExecuteResult:
    """在共享期限内执行半自动安全命令.
    Args:
        decision_id: 决策记录 ID。
        src_ip: 攻击源 IPv4 地址。
        action: 处置动作。
        dst_ip: 目标 IP（保留兼容）。
        now: 执行时间文本。
        os_type: 执行平台。
        deadline: 执行周期绝对期限。
        on_progress: 可选的执行阶段回调。
        event_type: 事件类型 (传递给进化层/DQN反馈)。
        level: 风险等级 (传递给进化层/DQN反馈)。
    Returns:
        完成或降级仿真的结构化结果。
    """
    del dst_ip
    effective_deadline = deadline or (time.monotonic() + EXEC_TIMEOUT_SECONDS)
    if action == RECORD_ONLY_ACTION:
        return _record_only(decision_id, src_ip, action, now,
                            event_type=event_type, level=level)
    try:
        if action == "持续监控行为":
            command = build_command_plan(action, os_type, src_ip)
            command_text = json.dumps(
                [list(step.argv) for step in command.steps],
                ensure_ascii=False, separators=(",", ":"))
        elif action == "隔离受害主机" and os_type == "linux":
            validated = build_command_spec(
                "封禁攻击源IP", os_type, src_ip, now, safe=True)
            normalized_ip = validated.command[validated.command.index("-s") + 1]
            command_args = [
                "iptables", "-A", "FORWARD", "-s", normalized_ip, "-j", "DROP",
                "-m", "comment", "--comment", "SecurityAgent-Isolate"]
            check = [command_args[0], "-C", *command_args[2:]]
            command = CommandSpec(
                command_args, False, "verify", partial(verify_iptables_rule, check))
            command_text = json.dumps(command.command, ensure_ascii=False,
                                      separators=(",", ":"))
        else:
            command = build_command_spec(action, os_type, src_ip, now, safe=True)
            command_text = json.dumps(command.command, ensure_ascii=False,
                                      separators=(",", ":"))
    except (ValueError, NameError) as exc:
        return _finish_degraded(
            decision_id, src_ip, action, now, str(exc),
            max_attempts=EXEC_MAX_ATTEMPTS,
            event_type=event_type, level=level,
        )
    if action in ROLLBACKABLE_ACTIONS and command.verifier is not None:
        precheck_started = time.monotonic()
        pre_state = command.verifier(effective_deadline)
        if pre_state == "unknown":
            return _finish_degraded(
                decision_id, src_ip, action, now, "执行前规则状态无法确认",
                command_invocation_offset=1, max_attempts=EXEC_MAX_ATTEMPTS,
                event_type=event_type, level=level,
            )
        if pre_state == "applied":
            result_text = (
                f"[半自动] 规则执行前已存在，未重复执行\n  command: {command_text}\n"
                f"  output: preexisting\n  duration_seconds: "
                f"{time.monotonic() - precheck_started:.3f}"
            )
            record_execution(decision_id, src_ip, action, result_text, now, None)
            feed_evolve(src_ip, action, result_text,
                        event_type=event_type, level=level,
                        success=True, threat_eliminated=True)
            return ExecuteResult(True, result_text, "completed", changed=False,
                                 attempt_count=0, max_attempts=EXEC_MAX_ATTEMPTS)
    snapshot_id = None
    if action in ROLLBACKABLE_ACTIONS:
        rule_comment = (
            f"SecurityAgent-Windows-{action}-{src_ip}" if os_type == "windows"
            else "SecurityAgent-Isolate" if action == "隔离受害主机"
            else "SecurityAgent-AutoBlock"
        )
        snapshot_id, error = _prepare_snapshot(
            decision_id, src_ip, action, os_type, effective_deadline,
            rule_comment, command_text,
        )
        if error is not None:
            return _finish_degraded(
                decision_id, src_ip, action, now, error,
                command_invocation_offset=1,
                max_attempts=EXEC_MAX_ATTEMPTS,
                event_type=event_type, level=level,
            )
    execution_started = time.monotonic()
    runner = execute_plan_with_retry if action == "持续监控行为" else execute_with_retry
    reserve = min(2.0, remaining_seconds(effective_deadline) * 0.2) \
        if action in ROLLBACKABLE_ACTIONS else 0.0
    summary = runner(
        command, deadline=effective_deadline - reserve,
        max_attempts=EXEC_MAX_ATTEMPTS,
        on_progress=on_progress,
    )
    duration_seconds = time.monotonic() - execution_started
    output_text = json.dumps(
        [{"stdout": item.stdout, "stderr": item.stderr}
         for item in summary.attempts],
        ensure_ascii=False, separators=(",", ":"),
    )
    audit_text = (
        f"command: {command_text}\n  output: {output_text}\n"
        f"  duration_seconds: {duration_seconds:.3f}"
    )
    if not summary.success:
        if snapshot_id is not None:
            rollback_status, rollback_message = compensate_semi_command(
                command, effective_deadline
            )
            update_snapshot_error(
                snapshot_id,
                f"{summary.reason}; {rollback_message}",
                status=rollback_status,
            )
            audit_text = f"{audit_text}\n  rollback: {rollback_message}"
        return _finish_degraded(
            decision_id, src_ip, action, now, f"{summary.reason}\n  {audit_text}",
            summary,
            command_invocation_offset=1 if snapshot_id is not None else 0,
            max_attempts=EXEC_MAX_ATTEMPTS,
            event_type=event_type, level=level,
        )
    result_text = _format_retry_result(
        "半自动", action, os_type, summary,
        1 if snapshot_id is not None else 0,
    )
    result_text = f"{result_text}\n  {audit_text}"
    record_execution(
        decision_id, src_ip, action, result_text, now,
        ("安全威胁自动封禁(半自动)", "永久黑名单"),
        snapshot_id=snapshot_id,
    )
    feed_evolve(src_ip, action, result_text,
                event_type=event_type, level=level,
                success=True, threat_eliminated=True)
    return ExecuteResult(
        True,
        result_text,
        "completed",
        snapshot_id=snapshot_id,
        attempt_count=summary.attempt_count,
        max_attempts=EXEC_MAX_ATTEMPTS,
    )
def execute_prod(
    decision_id: int,
    src_ip: str,
    action: str,
    now: str,
    os_type: str,
    retry_failed: bool,
    deadline: float | None,
    on_progress: ProgressCallback | None = None,
    event_type: str = "",
    level: str = "",
) -> ExecuteResult:
    """执行非 Linux 原生封禁的生产命令路径.
    Args:
        decision_id: 决策记录 ID。
        src_ip: 攻击源 IPv4 地址。
        action: 处置动作。
        now: 执行时间文本。
        os_type: 执行平台。
        retry_failed: 是否显式重试已有失败。
        deadline: 执行周期绝对期限。
        on_progress: 可选的执行阶段回调。
        event_type: 事件类型 (传递给进化层/DQN反馈)。
        level: 风险等级 (传递给进化层/DQN反馈)。
    Returns:
        完成或降级仿真的结构化结果。
    """
    effective_deadline = deadline or (time.monotonic() + EXEC_TIMEOUT_SECONDS)
    max_attempts = 1 if retry_failed else EXEC_MAX_ATTEMPTS
    if action == RECORD_ONLY_ACTION:
        return _record_only(decision_id, src_ip, action, now,
                            event_type=event_type, level=level)
    if os_type not in {"linux", "windows"}:
        return _finish_degraded(
            decision_id, src_ip, action, now,
            f"不支持的执行平台: {os_type}", max_attempts=max_attempts,
            event_type=event_type, level=level,
        )
    if action == "临时黑名单限流" or (
        os_type == "linux" and action == "隔离受害主机"
    ):
        return _finish_degraded(
            decision_id, src_ip, action, now,
            f"动作在 {os_type} 尚无安全实现", max_attempts=max_attempts,
            event_type=event_type, level=level,
        )
    try:
        command = (
            build_command_plan(action, os_type, src_ip)
            if action == "持续监控行为"
            else build_command_spec(action, os_type, src_ip, now)
        )
    except ValueError as exc:
        return _finish_degraded(
            decision_id,
            src_ip,
            action,
            now,
            str(exc),
            max_attempts=max_attempts,
            event_type=event_type, level=level,
        )
    snapshot_id = None
    if action in ROLLBACKABLE_ACTIONS and os_type == "windows":
        snapshot_id, error = _prepare_snapshot(
            decision_id,
            src_ip,
            action,
            os_type,
            effective_deadline,
            f"SecurityAgent-Windows-{action}-{src_ip}",
            json.dumps(command.command, ensure_ascii=False, separators=(",", ":")),
        )
        if error is not None:
            return _finish_degraded(
                decision_id, src_ip, action, now, error,
                command_invocation_offset=1,
                max_attempts=max_attempts,
                event_type=event_type, level=level,
            )
    runner = execute_plan_with_retry if action == "持续监控行为" else execute_with_retry
    summary = runner(
        command, deadline=effective_deadline, max_attempts=max_attempts,
        on_progress=on_progress,
    )
    if not summary.success:
        if snapshot_id is not None:
            update_snapshot_error(
                snapshot_id,
                summary.reason,
                status="reconcile_required" if summary.state_unknown else "apply_failed",
            )
        return _finish_degraded(
            decision_id, src_ip, action, now, summary.reason, summary,
            command_invocation_offset=1 if snapshot_id is not None else 0,
            max_attempts=max_attempts,
            event_type=event_type, level=level,
        )
    result_text = _format_retry_result(
        "生产", action, os_type, summary,
        1 if snapshot_id is not None else 0,
    )
    record_execution(
        decision_id,
        src_ip,
        action,
        result_text,
        now,
        ("安全威胁自动封禁(生产)", "永久黑名单") if "封禁" in action else None,
        snapshot_id=snapshot_id,
    )
    feed_evolve(src_ip, action, result_text,
                event_type=event_type, level=level,
                success=True, threat_eliminated=True)
    return ExecuteResult(
        True,
        result_text,
        "completed",
        snapshot_id=snapshot_id,
        attempt_count=summary.attempt_count,
        max_attempts=max_attempts,
    )
