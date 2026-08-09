"""执行进度的安全通知与阶段转换工具."""

import logging

from backend.services.execute_types import ExecuteProgress, ExecuteResult, ProgressCallback

_LOGGER = logging.getLogger(__name__)


def notify_progress(
    on_progress: ProgressCallback | None,
    progress: ExecuteProgress,
) -> None:
    """向观察者发送进度且隔离观察者异常.

    Args:
        on_progress: 可选的执行进度回调。
        progress: 本次需要发送的结构化进度。
    """
    if on_progress is None:
        return
    try:
        on_progress(progress)
    except Exception:
        _LOGGER.exception(
            "执行进度回调失败: phase=%s, attempt=%s/%s",
            progress.phase,
            progress.attempt,
            progress.max_attempts,
        )


def started_progress(max_attempts: int) -> ExecuteProgress:
    """构造执行周期开始事件.

    Args:
        max_attempts: 本周期允许的最大真实尝试次数。

    Returns:
        第一次计划尝试的开始进度。
    """
    return ExecuteProgress("started", 5, 1, max_attempts, "准备执行处置动作")


def retrying_progress(snapshot_id: int | None = None) -> ExecuteProgress:
    """构造即将进入第二次真实尝试的事件.

    Args:
        snapshot_id: 当前关联的防火墙快照 ID。

    Returns:
        固定为第二次尝试的重试进度。
    """
    return ExecuteProgress(
        "retrying", 55, 2, 2, "首次执行失败，准备重试", snapshot_id
    )


def terminal_progress(result: ExecuteResult) -> ExecuteProgress:
    """把结构化执行结果映射为终态进度.

    Args:
        result: 执行层最终结果。

    Returns:
        成功、降级或失败终态进度。
    """
    phase = (
        "degraded"
        if result.status == "degraded"
        else "succeeded" if result.success else "failed"
    )
    return ExecuteProgress(
        phase,
        100,
        result.attempt_count,
        result.max_attempts,
        result.message,
        result.snapshot_id,
    )
