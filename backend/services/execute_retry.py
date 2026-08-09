"""通用命令的强类型构建、业务核验与安全重试编排."""
import ipaddress
import json
from dataclasses import dataclass
from functools import partial
from typing import Callable, Literal
from backend.services.execute_commands import COMMAND_TEMPLATES
from backend.services.execute_runtime import (
    CommandAttemptResult,
    allocate_attempt_timeout,
    remaining_seconds,
    run_command_once,
)
from backend.services.execute_progress import notify_progress, retrying_progress
from backend.services.execute_types import ProgressCallback
RetryPolicy = Literal["idempotent", "verify", "never"]
VerifyState = Literal["applied", "not_applied", "unknown"]
Verifier = Callable[[float], VerifyState]
@dataclass(frozen=True)
class CommandSpec:
    """经过校验且绑定安全重试策略的命令."""
    command: list[str]
    shell: Literal[False]
    retry_policy: RetryPolicy
    verifier: Verifier | None = None
    def __post_init__(self) -> None:
        """拒绝 shell、字符串命令及空 argv。"""
        if self.shell is not False:
            raise ValueError("外部命令必须使用 shell=False")
        if not isinstance(self.command, list) or not self.command:
            raise ValueError("外部命令必须是非空 argv 列表")
        if any(not isinstance(arg, str) or not arg for arg in self.command):
            raise ValueError("外部命令 argv 不得包含空参数")
@dataclass(frozen=True)
class RetryExecutionResult:
    """一次通用命令执行周期的完整汇总."""
    success: bool
    state_unknown: bool
    attempt_count: int
    command_invocation_count: int
    attempts: tuple[CommandAttemptResult, ...]
    verifier_states: tuple[VerifyState, ...]
    reason: str
def _command_succeeded(result: CommandAttemptResult) -> bool:
    """判断外部命令是否正常完成.
    Args:
        result: 单次外部命令结果。
    Returns:
        命令已启动、未超时且退出码为 0 时返回 True。
    """
    return result.started and not result.timed_out and result.returncode == 0
def verify_iptables_rule(command: list[str], deadline: float) -> VerifyState:
    """使用 ``iptables -C`` 核验规则是否精确存在.
    Args:
        command: 完整的 iptables 核验参数数组。
        deadline: 执行周期绝对期限。
    Returns:
        已生效、明确未生效或未知三态结果。
    """
    timeout = remaining_seconds(deadline)
    if timeout <= 0:
        return "unknown"
    result = run_command_once(
        command,
        shell=False,
        deadline=deadline,
        attempt_timeout=timeout,
    )
    if not result.started or result.timed_out:
        return "unknown"
    if result.returncode == 0:
        return "applied"
    if result.returncode == 1:
        return "not_applied"
    return "unknown"
def verify_windows_firewall_rule(
    rule_name: str,
    direction: str,
    remote_ip: str,
    deadline: float,
) -> VerifyState:
    """精确核验 Windows 防火墙规则及地址过滤器属性.
    Args:
        rule_name: 预期规则显示名称。
        direction: 预期方向，Inbound 或 Outbound。
        remote_ip: 预期远端 IPv4 地址。
        deadline: 执行周期绝对期限。
    Returns:
        已生效、明确未生效或未知三态结果。
    """
    ipaddress.IPv4Address(remote_ip)
    if direction not in {"Inbound", "Outbound"}:
        raise ValueError(f"Windows 防火墙方向非法: {direction!r}")
    timeout = remaining_seconds(deadline)
    if timeout <= 0:
        return "unknown"
    script = (
        f"$r=Get-NetFirewallRule -DisplayName '{rule_name}' -ErrorAction SilentlyContinue;"
        "if($null -eq $r){'NOT_FOUND';exit 0};"
        "$a=$r|Get-NetFirewallAddressFilter;"
        "[pscustomobject]@{Name=$r.DisplayName;Direction=[string]$r.Direction;"
        "Action=[string]$r.Action;RemoteAddress=[string]$a.RemoteAddress}|ConvertTo-Json -Compress"
    )
    result = run_command_once(
        ["powershell", "-NoProfile", "-NonInteractive", "-Command", script],
        shell=False,
        deadline=deadline,
        attempt_timeout=timeout,
    )
    if not result.started or result.timed_out or result.returncode != 0:
        return "unknown"
    output = result.stdout.strip()
    if output == "NOT_FOUND":
        return "not_applied"
    try:
        properties = json.loads(output)
    except (json.JSONDecodeError, TypeError):
        return "unknown"
    expected = {
        "Name": rule_name,
        "Direction": direction,
        "Action": "Block",
        "RemoteAddress": remote_ip,
    }
    return "applied" if properties == expected else "unknown"
def _iptables_verifier(action: str, remote_ip: str) -> Verifier:
    """构造 Linux 防火墙精确核验闭包.
    Args:
        action: 处置动作。
        remote_ip: 已校验的 IPv4 地址。
    Returns:
        绑定完整参数数组的核验器。
    """
    chain = "INPUT" if action == "封禁攻击源IP" else "FORWARD"
    comment = "SecurityAgent-AutoBlock" if chain == "INPUT" else "SecurityAgent-Isolate"
    command = [
        "iptables", "-C", chain, "-s", remote_ip, "-j", "DROP",
        "-m", "comment", "--comment", comment,
    ]
    return partial(verify_iptables_rule, command)
def _windows_verifier(action: str, remote_ip: str) -> Verifier:
    """构造 Windows 防火墙精确核验闭包.
    Args:
        action: 处置动作。
        remote_ip: 已校验的 IPv4 地址。
    Returns:
        绑定规则身份的核验器。
    """
    is_block = action == "封禁攻击源IP"
    rule_name = f"Block_{remote_ip}" if is_block else f"Isolate_{remote_ip}"
    direction = "Inbound" if is_block else "Outbound"
    return partial(verify_windows_firewall_rule, rule_name, direction, remote_ip)
def build_command_spec(
    action: str,
    os_type: str,
    remote_ip: str,
    now: str,
    *,
    safe: bool = False,
) -> CommandSpec:
    """从模板构建已校验、带实际核验器的命令规格.
    Args:
        action: 处置动作。
        os_type: linux 或 windows。
        remote_ip: 命令目标 IPv4 地址。
        now: 执行时间文本。
        safe: 是否选择半自动安全模板。
    Returns:
        可交给重试状态机执行的命令规格。
    Raises:
        ValueError: 动作、平台、IP 或模板元数据非法。
    """
    try:
        normalized_ip = str(ipaddress.IPv4Address(remote_ip))
    except ipaddress.AddressValueError as exc:
        raise ValueError(f"IP 地址非法: {remote_ip!r}") from exc
    if os_type not in {"linux", "windows"}:
        raise ValueError(f"执行平台非法: {os_type!r}")
    templates = COMMAND_TEMPLATES.get(action)
    if templates is None:
        raise ValueError(f"处置动作没有命令模板: {action!r}")
    del safe
    template = templates.get(os_type)
    if template is None:
        raise ValueError(f"动作 {action!r} 在平台 {os_type!r} 上不受支持")
    policy = template["retry_policy"]
    if policy not in {"idempotent", "verify", "never"}:
        raise ValueError(f"命令重试策略非法: {policy!r}")
    del now
    raw_argv = template.get("argv")
    if not isinstance(raw_argv, list):
        raise ValueError("命令模板缺少 argv")
    command = [str(arg).format(ip=normalized_ip) for arg in raw_argv]
    verifier: Verifier | None = None
    verifier_name = template.get("verifier_name")
    if verifier_name == "iptables":
        verifier = _iptables_verifier(action, normalized_ip)
    elif verifier_name == "windows_firewall":
        verifier = _windows_verifier(action, normalized_ip)
    elif verifier_name is not None:
        raise ValueError(f"命令核验器非法: {verifier_name!r}")
    return CommandSpec(command, False, policy, verifier)
def execute_with_retry(
    spec: CommandSpec,
    *,
    deadline: float,
    max_attempts: int,
    on_progress: ProgressCallback | None = None,
) -> RetryExecutionResult:
    """按副作用策略在共享 deadline 内执行最多两次真实尝试.
    Args:
        spec: 已绑定重试策略和可选核验器的命令规格。
        deadline: 执行周期绝对期限。
        max_attempts: 本次调用允许的真实尝试次数，仅允许 1 或 2。
        on_progress: 可选的执行阶段回调。
    Returns:
        尝试、核验、调用计数和最终原因汇总。
    """
    if isinstance(max_attempts, bool) or max_attempts not in {1, 2}:
        raise ValueError("max_attempts 仅允许整数 1 或 2")
    attempts: list[CommandAttemptResult] = []
    states: list[VerifyState] = []
    invocation_count = 0
    state_unknown = False
    reason = "真实命令未成功"
    for index in range(max_attempts):
        remaining_attempts = max_attempts - index
        remaining = remaining_seconds(deadline)
        attempt_deadline = deadline - remaining + remaining / remaining_attempts
        timeout = allocate_attempt_timeout(deadline, remaining_attempts)
        if timeout is None:
            reason = "剩余执行预算不足，未启动新的真实尝试"
            break
        if index == 1 and max_attempts == 2:
            notify_progress(on_progress, retrying_progress())
        result = run_command_once(
            spec.command,
            shell=spec.shell,
            deadline=attempt_deadline,
            attempt_timeout=timeout,
        )
        attempts.append(result)
        invocation_count += 1
        if _command_succeeded(result) and spec.retry_policy != "verify":
            return RetryExecutionResult(
                True, False, len(attempts), invocation_count,
                tuple(attempts), tuple(states), "真实命令执行成功",
            )
        if not result.started:
            reason = result.error or "命令未启动"
            continue
        if result.termination_attempted and not result.termination_confirmed:
            state_unknown = True
            reason = result.termination_error or "进程树终止状态未确认"
            break
        if spec.retry_policy == "verify":
            if spec.verifier is None:
                state_unknown = True
                reason = "verify 策略缺少业务核验器"
                break
            state = spec.verifier(attempt_deadline)
            states.append(state)
            invocation_count += 1
            if state == "applied":
                return RetryExecutionResult(
                    True, False, len(attempts), invocation_count,
                    tuple(attempts), tuple(states), "业务核验确认已生效",
                )
            if state == "unknown":
                state_unknown = True
                reason = "业务核验状态未知"
                break
            reason = "业务核验确认未生效"
            continue
        if spec.retry_policy == "never":
            reason = "命令启动后失败，never 策略禁止重试"
            break
        reason = result.error or f"命令退出码: {result.returncode}"
    return RetryExecutionResult(
        False,
        state_unknown,
        len(attempts),
        invocation_count,
        tuple(attempts),
        tuple(states),
        reason,
    )
from backend.services.execute_plan import (  # noqa: E402
    CommandPlan,
    CommandStep,
    build_command_plan,
    execute_plan_with_retry,
)
