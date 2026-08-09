"""进化训练协调器 - 短事务认领、失败栅栏与日志持久化。"""
import logging
import sqlite3
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from typing import Literal, TypeAlias

from backend.core.config import (
    DB_PATH,
    EVOLVE_MIN_TRAIN_SAMPLES,
    EVOLVE_TRAIN_THRESHOLD,
    MODEL_PATH,
)
from backend.core.database import DbFactory, get_db

Trainer: TypeAlias = Callable[[int], bool]
TrainingSource: TypeAlias = Literal["threshold", "scheduled", "manual"]
TrainingOutcome: TypeAlias = Literal[
    "success", "failed", "skipped", "busy", "not_eligible",
    "suppressed", "already_claimed",
]

_LOGGER = logging.getLogger(__name__)
_production_coordinator: "TrainingCoordinator | None" = None
_production_lock = threading.Lock()


@dataclass(frozen=True, slots=True)
class TrainingResult:
    """一次训练请求的结构化结果。"""

    log_id: int | None
    source: TrainingSource
    outcome: TrainingOutcome
    sample_max_id: int
    total_sample_count: int
    new_sample_count: int
    message: str


class TrainingCoordinator:
    """以 SQLite 短事务串行认领训练任务。"""

    def __init__(
        self,
        db_factory: DbFactory,
        trainer: Trainer,
        now_fn: Callable[[], datetime],
        monotonic_fn: Callable[[], float],
        threshold: int,
        minimum_samples: int,
    ) -> None:
        """初始化协调器。

        Args:
            db_factory: 数据库上下文工厂。
            trainer: 接受快照最大 ID 的训练函数。
            now_fn: 墙上时钟函数。
            monotonic_fn: 单调时钟函数。
            threshold: 自动训练的新样本阈值。
            minimum_samples: 任意训练的最低总样本数。
        """
        self._db_factory = db_factory
        self._trainer = trainer
        self._now_fn = now_fn
        self._monotonic_fn = monotonic_fn
        self._threshold = threshold
        self._minimum_samples = minimum_samples

    @staticmethod
    def _stats(conn: sqlite3.Connection) -> tuple[int, int, int, int, int]:
        """查询成功水位、失败栅栏和样本统计。"""
        success_id = conn.execute(
            "SELECT COALESCE(MAX(sample_max_id),0) FROM evolve_training_log WHERE status='success'"
        ).fetchone()[0]
        failed_id = conn.execute(
            "SELECT COALESCE(MAX(sample_max_id),0) FROM evolve_training_log WHERE status='failed'"
        ).fetchone()[0]
        total, max_id = conn.execute(
            "SELECT COUNT(*),COALESCE(MAX(id),0) FROM evolve_sample"
        ).fetchone()
        new_count = conn.execute(
            "SELECT COUNT(*) FROM evolve_sample WHERE id > ?", (success_id,)
        ).fetchone()[0]
        return success_id, failed_id, total, max_id, new_count

    @staticmethod
    def _result(
        source: TrainingSource,
        outcome: TrainingOutcome,
        stats: tuple[int, int, int, int, int],
        message: str,
        log_id: int | None = None,
    ) -> TrainingResult:
        """从统计数据构造结果。"""
        return TrainingResult(log_id, source, outcome, stats[3], stats[2], stats[4], message)

    def _insert_log(
        self,
        conn: sqlite3.Connection,
        source: TrainingSource,
        status: str,
        scheduled_for: str | None,
        stats: tuple[int, int, int, int, int],
        started_at: str,
        message: str,
    ) -> int:
        """插入一条训练日志并返回主键。"""
        cursor = conn.execute(
            "INSERT INTO evolve_training_log(trigger_source,status,scheduled_for,"
            "total_sample_count,new_sample_count,sample_max_id,started_at,message) "
            "VALUES(?,?,?,?,?,?,?,?)",
            (source, status, scheduled_for, stats[2], stats[4], stats[3], started_at, message),
        )
        return int(cursor.lastrowid)

    def request_training(
        self,
        source: TrainingSource,
        scheduled_for: str | None = None,
    ) -> TrainingResult:
        """认领并执行一次训练。

        Args:
            source: 触发来源。
            scheduled_for: 定时周期唯一标识。

        Returns:
            训练请求结果。
        """
        if source == "scheduled" and not scheduled_for:
            raise ValueError("scheduled 来源必须提供 scheduled_for")
        started = self._now_fn()
        with self._db_factory() as conn:
            conn.execute("BEGIN IMMEDIATE")
            if source == "scheduled":
                claimed = conn.execute(
                    "SELECT id FROM evolve_training_log WHERE scheduled_for=?", (scheduled_for,)
                ).fetchone()
                if claimed:
                    conn.commit()
                    stats = self._stats(conn)
                    return self._result(source, "already_claimed", stats, "TRAINING_BUSY: 已有训练占用")
            stats = self._stats(conn)
            running = conn.execute(
                "SELECT id FROM evolve_training_log WHERE status='running'"
            ).fetchone()
            if running:
                if source != "scheduled":
                    conn.commit()
                    return self._result(source, "busy", stats, "TRAINING_BUSY: 已有训练占用")
                log_id = self._insert_log(conn, source, "skipped", scheduled_for, stats, started.isoformat(), "TRAINING_BUSY: 已有训练占用")
                conn.commit()
                return self._result(source, "skipped", stats, "TRAINING_BUSY: 已有训练占用", log_id)
            outcome, message = self._eligibility(source, stats)
            if outcome is not None:
                if source == "scheduled" and outcome == "skipped":
                    log_id = self._insert_log(conn, source, "skipped", scheduled_for, stats, started.isoformat(), message)
                    conn.commit()
                    return self._result(source, outcome, stats, message, log_id)
                conn.commit()
                return self._result(source, outcome, stats, message)
            log_id = self._insert_log(conn, source, "running", scheduled_for, stats, started.isoformat(), "")
            conn.commit()

        start_tick = self._monotonic_fn()
        try:
            ok = self._trainer(stats[3])
            status, outcome, message = ("success", "success", "SUCCESS: 训练完成") if ok else ("failed", "failed", "TRAINER_FALSE: 训练函数返回失败")
        except Exception as exc:
            _LOGGER.exception("训练函数执行异常，日志 ID=%s", log_id)
            status, outcome = "failed", "failed"
            message = f"TRAINER_EXCEPTION: 训练函数执行异常 ({type(exc).__name__})"
        finished = self._now_fn()
        duration_ms = max(0, int(round((self._monotonic_fn() - start_tick) * 1000)))
        with self._db_factory() as conn:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                "UPDATE evolve_training_log SET status=?,finished_at=?,duration_ms=?,message=? WHERE id=?",
                (status, finished.isoformat(), duration_ms, message, log_id),
            )
            conn.commit()
        return self._result(source, outcome, stats, message, log_id)

    def _eligibility(
        self,
        source: TrainingSource,
        stats: tuple[int, int, int, int, int],
    ) -> tuple[TrainingOutcome | None, str]:
        """判断请求是否具备训练资格。"""
        _, failed_id, total, max_id, new_count = stats
        skipped: TrainingOutcome = "skipped" if source == "scheduled" else "not_eligible"
        if total < self._minimum_samples:
            return skipped, "MINIMUM_NOT_MET: 总样本数未达到最低要求"
        if new_count == 0:
            return skipped, "NO_NEW_SAMPLES: 没有未训练样本"
        if source == "threshold" and max_id <= failed_id:
            return "suppressed", "TRAINER_FALSE: 训练函数返回失败"
        if source == "threshold" and new_count < self._threshold:
            return "not_eligible", "NO_NEW_SAMPLES: 没有未训练样本"
        return None, ""

    def recover_interrupted_training(self) -> int:
        """把遗留 running 日志恢复为失败状态。"""
        now = self._now_fn().isoformat()
        with self._db_factory() as conn:
            cursor = conn.execute(
                "UPDATE evolve_training_log SET status='failed',finished_at=?,duration_ms=0,"
                "message='INTERRUPTED: 服务中断，训练未完成' WHERE status='running'",
                (now,),
            )
            conn.commit()
            return int(cursor.rowcount)


def create_training_coordinator() -> TrainingCoordinator:
    """使用生产配置组装训练协调器。"""
    from backend.services.evolve import train_increment
    db_factory: DbFactory = lambda: get_db(DB_PATH)
    trainer: Trainer = lambda max_id: train_increment(max_id, db_factory=db_factory, model_dir=MODEL_PATH)
    return TrainingCoordinator(db_factory, trainer, datetime.now, time.monotonic, EVOLVE_TRAIN_THRESHOLD, EVOLVE_MIN_TRAIN_SAMPLES)


def get_training_coordinator() -> TrainingCoordinator:
    """返回 API 与调度器共享的生产协调器。"""
    global _production_coordinator
    if _production_coordinator is None:
        with _production_lock:
            if _production_coordinator is None:
                _production_coordinator = create_training_coordinator()
    return _production_coordinator
