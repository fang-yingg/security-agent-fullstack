"""iptables 防火墙公共运行时工具."""

import logging
import shlex
import sqlite3
import subprocess
import threading
import time
from collections.abc import Callable
from contextlib import AbstractContextManager
from dataclasses import dataclass
from typing import Literal

from backend.services.execute_runtime import run_command_once

DbFactory = Callable[[], AbstractContextManager[sqlite3.Connection]]
RuleState = Literal["present", "absent", "unknown"]
FIREWALL_LOCK = threading.RLock()
_LOGGER = logging.getLogger(__name__)


@dataclass(frozen=True)
class CommandResult:
    """外部命令执行结果."""

    started: bool
    returncode: int | None
    stdout: str
    stderr: str
    timed_out: bool = False
    error: str | None = None
    termination_attempted: bool = False
    termination_confirmed: bool = False
    termination_error: str | None = None


class DeadlineCommandRunner:
    """记录共享 deadline 下的外部命令调用次数."""

    def __init__(
        self,
        deadline: float,
        command_runner: Callable[..., CommandResult] | None = None,
    ) -> None:
        """初始化调用计数器.

        Args:
            deadline: 执行周期绝对期限。
            command_runner: 可替换的底层命令边界。
        """
        self.deadline = deadline
        self.invocation_count = 0
        self.command_runner = command_runner or run_command

    def run(self, args: list[str]) -> CommandResult:
        """执行一次命令并累计调用次数.

        Args:
            args: 命令参数数组。

        Returns:
            完整命令结果。
        """
        self.invocation_count += 1
        return self.command_runner(args, deadline=self.deadline)


def _text(value: str | bytes | None) -> str:
    """规范化 subprocess 输出.

    Args:
        value: subprocess 返回的文本、字节或空值

    Returns:
        可用于诊断的文本
    """
    return value.decode(errors="replace") if isinstance(value, bytes) else value or ""


def run_command(
    args: list[str],
    *,
    deadline: float | None = None,
) -> CommandResult:
    """安全执行命令并保留启动与超时语义.

    Args:
        args: 命令及参数数组
        deadline: 可选的执行周期绝对期限；提供时复用 E2 进程运行时

    Returns:
        包含启动、退出、输出和异常信息的结果
    """
    if deadline is not None:
        result = run_command_once(
            args,
            shell=False,
            deadline=deadline,
            attempt_timeout=max(0.0, deadline - time.monotonic()),
        )
        return CommandResult(
            started=result.started,
            returncode=result.returncode,
            stdout=result.stdout,
            stderr=result.stderr,
            timed_out=result.timed_out,
            error=result.error,
            termination_attempted=result.termination_attempted,
            termination_confirmed=result.termination_confirmed,
            termination_error=result.termination_error,
        )
    try:
        result = subprocess.run(
            args,
            shell=False,
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        return CommandResult(True, result.returncode, result.stdout, result.stderr)
    except subprocess.TimeoutExpired as exc:
        _LOGGER.error("防火墙命令超时: %s", args)
        return CommandResult(
            True, None, _text(exc.stdout), _text(exc.stderr), True, str(exc)
        )
    except OSError as exc:
        _LOGGER.exception("防火墙命令启动失败: %s", args)
        return CommandResult(False, None, "", "", error=str(exc))
    except Exception as exc:
        _LOGGER.exception("防火墙命令启动后状态不确定: %s", args)
        return CommandResult(True, None, "", "", error=str(exc))


def check_state(result: CommandResult) -> RuleState:
    """严格解释 iptables 核对结果.

    Args:
        result: iptables ``-C`` 命令结果

    Returns:
        规则存在、不存在或状态未知
    """
    if not result.started or result.timed_out or result.returncode not in (0, 1):
        return "unknown"
    return "present" if result.returncode == 0 else "absent"


def command_summary(result: CommandResult) -> str:
    """生成完整命令诊断摘要.

    Args:
        result: 待摘要的命令结果

    Returns:
        包含启动、返回码、超时和错误信息的摘要
    """
    return (
        f"started={result.started}, returncode={result.returncode}, "
        f"timed_out={result.timed_out}, termination_attempted:"
        f"{result.termination_attempted}, termination_confirmed:"
        f"{result.termination_confirmed}, termination_error:"
        f"{result.termination_error!r}, stderr={result.stderr!r}, error={result.error!r}"
    )


def has_external_rule(saved: str, src_ip: str) -> bool:
    """判断保存结果是否含完整外部等价 token 序列.

    Args:
        saved: ``iptables-save`` 输出。
        src_ip: 目标 IPv4 地址。

    Returns:
        仅完整精确 token 序列存在时返回 True。
    """
    expected = ["-A", "INPUT", "-s", f"{src_ip}/32", "-j", "DROP"]
    for line in saved.splitlines():
        try:
            if shlex.split(line, posix=True) == expected:
                return True
        except ValueError:
            _LOGGER.warning("忽略无法解析的 iptables-save 行: %s", line)
    return False


def compensation_message(prefix: str, state: str, summary: str) -> tuple[str, str]:
    """按补偿后精确状态生成状态和诊断日志.

    Args:
        prefix: 触发补偿的原因前缀。
        state: 补偿后的规则三态。
        summary: 删除和复核命令摘要。

    Returns:
        最终快照状态与完整诊断文本。
    """
    if state == "absent":
        return "apply_failed", f"{prefix}，补偿后规则已不存在；{summary}"
    detail = "补偿删除后确认规则仍存在" if state == "present" else "补偿后规则状态无法判断"
    return "reconcile_required", f"{prefix}，{detail}；{summary}"


def compensate_rule(
    runner: DeadlineCommandRunner,
    check: list[str],
    delete: list[str],
) -> tuple[str, str]:
    """精确删除系统规则并返回删除后的核对状态.

    Args:
        runner: 共享 deadline 的命令计数器。
        check: 精确核验命令。
        delete: 精确删除命令。

    Returns:
        删除后规则状态与两条命令的完整诊断。
    """
    deleted = runner.run(delete)
    checked = runner.run(check)
    return (
        check_state(checked),
        f"-D {command_summary(deleted)}；补偿后 -C {command_summary(checked)}",
    )


def build_rule_commands(
    src_ip: str,
    comment: str,
) -> tuple[list[str], list[str], list[str]]:
    """构造精确插入、核对和删除命令.

    Args:
        src_ip: 待封禁源 IPv4 地址
        comment: iptables 规则注释

    Returns:
        插入、核对和删除命令数组
    """
    suffix = ["-s", src_ip, "-j", "DROP", "-m", "comment", "--comment", comment]
    prefix = ["iptables", "-w", "5"]
    return (
        [*prefix, "-I", "INPUT", "1", *suffix],
        [*prefix, "-C", "INPUT", *suffix],
        [*prefix, "-D", "INPUT", *suffix],
    )
