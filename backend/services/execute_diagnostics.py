"""E2 执行尝试、终止与核验诊断格式化."""

from backend.services.execute_retry import RetryExecutionResult


def format_retry_diagnostics(
    summary: RetryExecutionResult,
    command_invocation_offset: int = 0,
) -> str:
    """格式化每次真实尝试和业务核验状态.

    Args:
        summary: 通用命令重试周期汇总。
        command_invocation_offset: 快照等前置命令调用数。

    Returns:
        可直接持久化的多行完整诊断。
    """
    lines = [
        f"action_attempt_count: {summary.attempt_count}",
        "command_invocation_count: "
        f"{summary.command_invocation_count + command_invocation_offset}",
    ]
    for index, attempt in enumerate(summary.attempts, start=1):
        lines.append(
            f"attempt[{index}]: started={attempt.started}, "
            f"returncode={attempt.returncode}, timed_out={attempt.timed_out}, "
            f"termination_attempted={attempt.termination_attempted}, "
            f"termination_confirmed={attempt.termination_confirmed}, "
            f"termination_error={attempt.termination_error!r}, "
            f"stderr={attempt.stderr!r}, error={attempt.error!r}"
        )
    verifier_text = ",".join(summary.verifier_states) or "none"
    lines.append(f"verifier_states: {verifier_text}")
    lines.append(f"final_reason: {summary.reason}")
    return "\n  ".join(lines)
