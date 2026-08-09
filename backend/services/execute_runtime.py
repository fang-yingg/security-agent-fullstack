"""执行层共享的单调时钟预算与进程运行时."""
import logging
import os
import platform
import signal
import subprocess
import time
from dataclasses import dataclass

_LOGGER = logging.getLogger(__name__)


@dataclass(frozen=True)
class CommandAttemptResult:
    """单次外部命令调用的完整结果."""

    started: bool
    returncode: int | None
    stdout: str
    stderr: str
    timed_out: bool = False
    termination_attempted: bool = False
    termination_confirmed: bool = False
    termination_error: str | None = None
    error: str | None = None


def remaining_seconds(deadline: float) -> float:
    """计算绝对期限的剩余秒数.

    Args:
        deadline: 单调时钟绝对期限。

    Returns:
        非负的剩余秒数。
    """
    return max(0.0, deadline - time.monotonic())


def allocate_attempt_timeout(
    deadline: float,
    remaining_action_attempts: int,
) -> float | None:
    """为下一次真实业务尝试分配时间片.

    Args:
        deadline: 执行周期的单调时钟绝对期限。
        remaining_action_attempts: 包含本次在内的剩余业务尝试次数。

    Returns:
        可用命令秒数；预算不足时返回 ``None``。

    Raises:
        ValueError: 剩余尝试次数不是正整数。
    """
    if isinstance(remaining_action_attempts, bool) or remaining_action_attempts <= 0:
        raise ValueError("remaining_action_attempts 必须是正整数")
    time_slice = remaining_seconds(deadline) / remaining_action_attempts
    termination_reserve = min(1.0, time_slice * 0.10)
    attempt_timeout = time_slice - termination_reserve
    return attempt_timeout if attempt_timeout > 0.1 else None


def _kill_parent_fallback(
    process: subprocess.Popen[str],
    deadline: float,
) -> str | None:
    """尝试终止父进程并返回错误文本.

    Args:
        process: 已启动的父进程。
        deadline: 执行周期绝对期限。

    Returns:
        终止调用失败信息；调用成功时为 ``None``。
    """
    try:
        process.kill()
    except OSError as exc:
        _LOGGER.exception("父进程兜底终止失败: pid=%s", process.pid)
        return str(exc)
    remaining = remaining_seconds(deadline)
    if remaining <= 0:
        return "父进程已 kill，但无剩余预算回收"
    try:
        process.communicate(timeout=remaining)
    except subprocess.TimeoutExpired:
        _LOGGER.error("父进程兜底回收超时: pid=%s", process.pid)
        return "父进程兜底回收超时"
    return None


def _terminate_windows_process(
    process: subprocess.Popen[str],
    deadline: float,
) -> tuple[bool, str | None]:
    """在全局期限内终止并回收 Windows 进程树.

    Args:
        process: 已启动的父进程。
        deadline: 执行周期绝对期限。

    Returns:
        是否严格确认终止及错误说明。
    """
    remaining = remaining_seconds(deadline)
    if remaining <= 0:
        fallback_error = _kill_parent_fallback(process, deadline)
        message = "无剩余预算确认 Windows 进程树终止"
        return False, f"{message}: {fallback_error}" if fallback_error else message
    try:
        completed = subprocess.run(
            ["taskkill", "/PID", str(process.pid), "/T", "/F"],
            shell=False,
            capture_output=True,
            text=True,
            timeout=remaining,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        _LOGGER.exception("taskkill 调用失败: pid=%s", process.pid)
        fallback_error = _kill_parent_fallback(process, deadline)
        detail = fallback_error or str(exc)
        return False, f"taskkill 失败: {detail}"
    if completed.returncode != 0:
        fallback_error = _kill_parent_fallback(process, deadline)
        detail = completed.stderr.strip() or f"returncode={completed.returncode}"
        if fallback_error:
            detail = f"{detail}; parent_kill={fallback_error}"
        return False, f"taskkill 失败: {detail}"
    remaining = remaining_seconds(deadline)
    if remaining <= 0:
        return False, "taskkill 成功但无剩余预算回收父进程"
    try:
        process.communicate(timeout=remaining)
    except subprocess.TimeoutExpired:
        _LOGGER.error("taskkill 后父进程回收超时: pid=%s", process.pid)
        return False, "taskkill 后父进程回收超时"
    return True, None


def _terminate_linux_process(
    process: subprocess.Popen[str],
    deadline: float,
) -> tuple[bool, str | None]:
    """在全局期限内终止、回收并确认 Linux 进程组消失.

    Args:
        process: 已启动且拥有独立会话的父进程。
        deadline: 执行周期绝对期限。

    Returns:
        是否严格确认终止及错误说明。
    """
    if remaining_seconds(deadline) <= 0:
        fallback_error = _kill_parent_fallback(process, deadline)
        message = "无剩余预算确认 Linux 进程组终止"
        return False, f"{message}: {fallback_error}" if fallback_error else message
    try:
        process_group_id = os.getpgid(process.pid)
        os.killpg(process_group_id, signal.SIGKILL)
    except (OSError, ProcessLookupError) as exc:
        _LOGGER.exception("Linux 进程组终止失败: pid=%s", process.pid)
        fallback_error = _kill_parent_fallback(process, deadline)
        detail = fallback_error or str(exc)
        return False, f"killpg 失败: {detail}"
    remaining = remaining_seconds(deadline)
    if remaining <= 0:
        return False, "killpg 成功但无剩余预算回收父进程"
    try:
        process.communicate(timeout=remaining)
    except subprocess.TimeoutExpired:
        _LOGGER.error("killpg 后父进程回收超时: pid=%s", process.pid)
        return False, "killpg 后父进程回收超时"
    if remaining_seconds(deadline) <= 0:
        return False, "父进程已回收但无剩余预算确认进程组"
    try:
        os.killpg(process_group_id, 0)
    except ProcessLookupError:
        return True, None
    except OSError as exc:
        _LOGGER.exception("Linux 进程组确认失败: pgid=%s", process_group_id)
        return False, f"进程组确认失败: {exc}"
    return False, "进程组仍然存在"


def _terminate_process_tree(
    process: subprocess.Popen[str],
    deadline: float,
) -> tuple[bool, str | None]:
    """按当前平台执行严格的进程树终止.

    Args:
        process: 已启动的父进程。
        deadline: 执行周期绝对期限。

    Returns:
        是否严格确认终止及错误说明。
    """
    if platform.system().lower() == "windows":
        return _terminate_windows_process(process, deadline)
    return _terminate_linux_process(process, deadline)


def run_command_once(
    command: str | list[str],
    *,
    shell: bool,
    deadline: float,
    attempt_timeout: float,
    cwd: str | None = None,
) -> CommandAttemptResult:
    """在共享期限内启动一次命令并有界回收进程树.

    Args:
        command: shell 字符串或参数数组。
        shell: 是否由 shell 解释命令。
        deadline: 执行周期的单调时钟绝对期限。
        attempt_timeout: 本次命令允许占用的秒数。
        cwd: 可选工作目录。

    Returns:
        包含启动、输出、超时和终止确认信息的结果。
    """
    remaining = remaining_seconds(deadline)
    effective_timeout = min(attempt_timeout, remaining)
    if effective_timeout <= 0:
        return CommandAttemptResult(
            False, None, "", "", error="全局执行预算已耗尽，未启动命令"
        )
    popen_options: dict[str, object] = {}
    if platform.system().lower() == "windows":
        popen_options["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
    else:
        popen_options["start_new_session"] = True
    try:
        process = subprocess.Popen(
            command,
            shell=shell,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            cwd=cwd,
            **popen_options,
        )
    except OSError as exc:
        _LOGGER.exception("外部命令启动失败: %r", command)
        return CommandAttemptResult(False, None, "", "", error=str(exc))
    try:
        stdout, stderr = process.communicate(timeout=effective_timeout)
        return CommandAttemptResult(
            True, process.returncode, stdout or "", stderr or ""
        )
    except subprocess.TimeoutExpired:
        confirmed, termination_error = _terminate_process_tree(process, deadline)
        return CommandAttemptResult(
            True,
            process.returncode,
            "",
            "",
            timed_out=True,
            termination_attempted=True,
            termination_confirmed=confirmed,
            termination_error=termination_error,
            error="命令执行超时",
        )
    except Exception as exc:
        _LOGGER.exception("外部命令启动后发生异常: %r", command)
        confirmed, termination_error = _terminate_process_tree(process, deadline)
        return CommandAttemptResult(
            True,
            process.returncode,
            "",
            "",
            termination_attempted=True,
            termination_confirmed=confirmed,
            termination_error=termination_error,
            error=str(exc),
        )
