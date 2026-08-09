"""执行层共享的强类型业务结果."""
from dataclasses import dataclass
from typing import Callable, Literal


ExecutePhase = Literal[
    "started",
    "retrying",
    "succeeded",
    "degraded",
    "failed",
]


@dataclass(frozen=True)
class ExecuteProgress:
    """执行动作的阶段进度."""

    phase: ExecutePhase
    progress: int
    attempt: int
    max_attempts: int
    message: str
    snapshot_id: int | None = None


ProgressCallback = Callable[[ExecuteProgress], None]


@dataclass(frozen=True)
class ExecuteResult:
    """统一执行结果."""

    success: bool
    message: str
    status: str
    snapshot_id: int | None = None
    changed: bool = False
    attempt_count: int = 0
    max_attempts: int = 1
