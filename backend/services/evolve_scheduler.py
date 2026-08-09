"""进化训练调度器 - 定时优先、通知唤醒与生命周期管理。"""
import threading
from collections.abc import Callable
from datetime import datetime, time

from backend.core.config import (
    EVOLVE_DAILY_TRAIN_TIME,
    EVOLVE_SCHEDULER_CHECK_INTERVAL_SECONDS,
)
from backend.services.evolve import (
    register_sample_commit_notifier,
    unregister_sample_commit_notifier,
)
from backend.services.evolve_training import (
    TrainingCoordinator,
    TrainingResult,
    get_training_coordinator,
)

_scheduler_lock = threading.Lock()
_scheduler: "EvolveScheduler | None" = None
_scheduler_thread: threading.Thread | None = None
_stop_requested = False


class EvolveScheduler:
    """按每日周期和样本阈值驱动训练协调器。"""

    def __init__(
        self,
        coordinator: TrainingCoordinator,
        daily_time: time,
        check_interval: float,
        now_fn: Callable[[], datetime],
        wake_event: threading.Event,
        stop_event: threading.Event,
        wait_fn: Callable[[float], bool],
    ) -> None:
        """初始化调度器。

        Args:
            coordinator: 共享训练协调器。
            daily_time: 每日训练时间。
            check_interval: 兜底检查秒数。
            now_fn: 当前时间函数。
            wake_event: 样本提交唤醒事件。
            stop_event: 停止事件。
            wait_fn: 可注入的有界等待函数。
        """
        self._coordinator = coordinator
        self._daily_time = daily_time
        self._check_interval = check_interval
        self._now_fn = now_fn
        self._wake_event = wake_event
        self._stop_event = stop_event
        self._wait_fn = wait_fn
        self._recovered = False

    def notify(self) -> None:
        """通知调度线程立即检查新样本。"""
        self._wake_event.set()

    def process_due_work(self) -> tuple[TrainingResult, ...]:
        """按恢复、定时、阈值顺序处理到期工作。

        Returns:
            本轮产生的训练请求结果。
        """
        if not self._recovered:
            self._coordinator.recover_interrupted_training()
            self._recovered = True
        now = self._now_fn()
        results: list[TrainingResult] = []
        if now.time() >= self._daily_time:
            scheduled_for = f"{now.date().isoformat()}T{self._daily_time.strftime('%H:%M')}"
            results.append(self._coordinator.request_training("scheduled", scheduled_for))
        results.append(self._coordinator.request_training("threshold"))
        return tuple(results)

    def run_forever(self) -> None:
        """持续处理调度工作直至收到停止信号。"""
        while not self._stop_event.is_set():
            self._wake_event.clear()
            self.process_due_work()
            if self._stop_event.is_set():
                break
            self._wait_fn(self._check_interval)

    def stop(self) -> None:
        """请求停止并唤醒等待中的线程。"""
        self._stop_event.set()
        self._wake_event.set()


def create_evolve_scheduler() -> EvolveScheduler:
    """使用生产配置创建调度器。"""
    wake_event = threading.Event()
    stop_event = threading.Event()
    return EvolveScheduler(
        get_training_coordinator(),
        EVOLVE_DAILY_TRAIN_TIME,
        EVOLVE_SCHEDULER_CHECK_INTERVAL_SECONDS,
        datetime.now,
        wake_event,
        stop_event,
        wake_event.wait,
    )


def _run_scheduler(scheduler: EvolveScheduler) -> None:
    """运行调度器并在退出时清理模块状态。"""
    global _scheduler, _scheduler_thread, _stop_requested
    try:
        scheduler.run_forever()
    finally:
        unregister_sample_commit_notifier(notify_sample_added)
        with _scheduler_lock:
            if _scheduler is scheduler:
                _scheduler = None
                _scheduler_thread = None
                _stop_requested = False


def start_evolve_scheduler() -> None:
    """幂等启动生产调度线程。

    Raises:
        RuntimeError: 旧训练仍在运行且已请求停止。
    """
    global _scheduler, _scheduler_thread, _stop_requested
    with _scheduler_lock:
        if _scheduler_thread is not None and _scheduler_thread.is_alive():
            if _stop_requested:
                raise RuntimeError("进化调度器正在停止，旧训练尚未退出")
            return
        scheduler = create_evolve_scheduler()
        thread = threading.Thread(
            target=_run_scheduler,
            args=(scheduler,),
            daemon=True,
            name="evolve-scheduler",
        )
        _scheduler = scheduler
        _scheduler_thread = thread
        _stop_requested = False
        register_sample_commit_notifier(notify_sample_added)
        thread.start()


def stop_evolve_scheduler(join_timeout: float = 3.0) -> None:
    """请求停止生产调度线程并有界等待。

    Args:
        join_timeout: 最长等待秒数。
    """
    global _stop_requested
    with _scheduler_lock:
        scheduler = _scheduler
        thread = _scheduler_thread
        if scheduler is None or thread is None:
            return
        _stop_requested = True
        scheduler.stop()
    thread.join(join_timeout)


def notify_sample_added() -> None:
    """唤醒当前生产调度器检查样本阈值。"""
    with _scheduler_lock:
        scheduler = _scheduler
    if scheduler is not None:
        scheduler.notify()
