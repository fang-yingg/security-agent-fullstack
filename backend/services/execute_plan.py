"""复合只读命令计划的构建与共享期限执行。"""
import ipaddress
from dataclasses import dataclass

from backend.services import execute_retry as retry_runtime
from backend.services.execute_progress import notify_progress, retrying_progress
from backend.services.execute_types import ProgressCallback


@dataclass(frozen=True)
class CommandStep:
    """复合只读计划中的单个 argv 步骤。"""

    argv: tuple[str, ...]
    required: bool = True
    stdout_contains: str | None = None

    def __post_init__(self) -> None:
        """拒绝空步骤及空参数。"""
        if not self.argv or any(not arg for arg in self.argv):
            raise ValueError("命令步骤必须包含非空 argv")


@dataclass(frozen=True)
class CommandPlan:
    """共享期限且最多重试一次的复合只读计划。"""

    steps: tuple[CommandStep, ...]
    retry_policy: retry_runtime.RetryPolicy
    verifier: retry_runtime.Verifier | None = None

    def __post_init__(self) -> None:
        """要求计划至少包含一个必需步骤。"""
        if not self.steps or not any(step.required for step in self.steps):
            raise ValueError("命令计划必须包含必需步骤")


def build_command_plan(action: str, os_type: str, remote_ip: str) -> CommandPlan:
    """构建持续监控的跨平台复合只读计划。"""
    try:
        normalized_ip = str(ipaddress.IPv4Address(remote_ip))
    except ipaddress.AddressValueError as exc:
        raise ValueError(f"IP 地址非法: {remote_ip!r}") from exc
    if action != "持续监控行为" or os_type not in {"linux", "windows"}:
        raise ValueError(f"动作 {action!r} 在平台 {os_type!r} 上没有复合计划")
    if os_type == "linux":
        steps = (
            CommandStep(("tcpdump", "-i", "any", "host", normalized_ip, "-c", "5"),
                        required=False),
            CommandStep(("ping", "-c", "2", normalized_ip)),
        )
    else:
        steps = (
            CommandStep(("ping", "-n", "3", normalized_ip)),
            CommandStep(("netstat", "-ano"), stdout_contains=normalized_ip),
        )
    return CommandPlan(steps, "idempotent")


def execute_plan_with_retry(
    plan: CommandPlan,
    *,
    deadline: float,
    max_attempts: int,
    on_progress: ProgressCallback | None = None,
) -> retry_runtime.RetryExecutionResult:
    """在单一共享期限内执行复合只读计划。"""
    if isinstance(max_attempts, bool) or max_attempts not in {1, 2}:
        raise ValueError("max_attempts 仅允许整数 1 或 2")
    results: list[retry_runtime.CommandAttemptResult] = []
    states: list[retry_runtime.VerifyState] = []
    invocation_count = 0
    reason = "复合只读计划未成功"
    for attempt_index in range(max_attempts):
        if attempt_index == 1:
            notify_progress(on_progress, retrying_progress())
        required_failed = False
        started_failure = False
        for step_index, step in enumerate(plan.steps):
            remaining = retry_runtime.remaining_seconds(deadline)
            work_units = len(plan.steps) - step_index + max_attempts - attempt_index - 1
            timeout = remaining * 0.9 / max(1, work_units)
            if timeout <= 0.1:
                reason = "剩余执行预算不足，未启动新的计划步骤"
                required_failed = any(
                    pending.required for pending in plan.steps[step_index:]
                )
                break
            result = retry_runtime.run_command_once(
                list(step.argv), shell=False, deadline=deadline,
                attempt_timeout=timeout,
            )
            results.append(result)
            invocation_count += 1
            succeeded = retry_runtime._command_succeeded(result) and (
                step.stdout_contains is None or step.stdout_contains in result.stdout
            )
            if succeeded:
                continue
            if step.required:
                required_failed = True
                started_failure = result.started
                reason = result.error or "必需计划步骤失败"
                break
        if not required_failed:
            if plan.verifier is not None:
                state = plan.verifier(deadline)
                states.append(state)
                invocation_count += 1
                if state != "applied":
                    reason = "计划业务核验未确认成功"
                    if state == "unknown":
                        return retry_runtime.RetryExecutionResult(
                            False, True, attempt_index + 1, invocation_count,
                            tuple(results), tuple(states), reason,
                        )
                    continue
            return retry_runtime.RetryExecutionResult(
                True, False, attempt_index + 1, invocation_count,
                tuple(results), tuple(states), "复合只读计划执行成功",
            )
        if plan.retry_policy == "never" and started_failure:
            break
    return retry_runtime.RetryExecutionResult(
        False, False, max_attempts, invocation_count,
        tuple(results), tuple(states), reason,
    )
