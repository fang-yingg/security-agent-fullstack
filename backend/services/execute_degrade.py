"""通用命令结果格式化与无外部命令降级收尾."""

from backend.services.execute_diagnostics import format_retry_diagnostics
from backend.services.execute_feedback import feed_evolve, get_simulate_result
from backend.services.execute_persistence import record_execution
from backend.services.execute_retry import RetryExecutionResult
from backend.services.execute_types import ExecuteResult


def format_retry_result(
    mode: str,
    action: str,
    os_type: str,
    summary: RetryExecutionResult,
    command_invocation_offset: int = 0,
) -> str:
    """格式化真实命令执行汇总.

    Args:
        mode: 生产或半自动模式名称。
        action: 处置动作。
        os_type: 执行平台。
        summary: 重试状态机汇总。
        command_invocation_offset: 快照等前置命令调用数。

    Returns:
        可审计的执行结果文本。
    """
    return (
        f"[{mode}] 智能体自主执行: {action}\n"
        f"  OS: {os_type}\n"
        f"  {format_retry_diagnostics(summary, command_invocation_offset)}"
    )


def finish_degraded(
    decision_id: int,
    src_ip: str,
    action: str,
    now: str,
    reason: str,
    summary: RetryExecutionResult | None = None,
    command_invocation_offset: int = 0,
    max_attempts: int = 1,
    event_type: str = "",
    level: str = "",
) -> ExecuteResult:
    """不启动额外命令地完成降级仿真、日志与进化反馈.

    Args:
        decision_id: 决策记录 ID。
        src_ip: 攻击源 IP。
        action: 处置动作。
        now: 执行时间文本。
        reason: 真实执行失败原因。
        summary: 可选的完整重试状态机汇总。
        command_invocation_offset: 快照等前置命令调用数。
        max_attempts: 本执行周期允许的最大真实尝试次数。
        event_type: 事件类型 (传递给进化层/DQN反馈)。
        level: 风险等级 (传递给进化层/DQN反馈)。

    Returns:
        状态为 degraded 的成功业务结果。
    """
    simulation = get_simulate_result(src_ip, action)
    diagnostics = (
        format_retry_diagnostics(summary, command_invocation_offset)
        if summary is not None
        else f"action_attempt_count: 0\n  command_invocation_count: {command_invocation_offset}"
    )
    message = (
        f"[降级仿真] {simulation}\n  {diagnostics}\n  最终降级原因: {reason}"
    )
    record_execution(
        decision_id, src_ip, f"[降级仿真] {action}", message, now, None,
        success=False,
    )
    feed_evolve(src_ip, action, message,
                event_type=event_type, level=level,
                success=False, threat_eliminated=False)
    return ExecuteResult(
        True,
        message,
        "degraded",
        attempt_count=summary.attempt_count if summary is not None else 0,
        max_attempts=max_attempts,
    )
