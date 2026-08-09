"""单进程内共享的执行状态广播服务."""

import asyncio
from dataclasses import dataclass
from datetime import datetime, timezone
import threading
import uuid

from backend.services.execute_types import ExecutePhase, ExecuteProgress

_QUEUE_CAPACITY = 32


@dataclass(frozen=True)
class ExecutionStatusEvent:
    """可直接序列化为 WebSocket JSON 的执行状态事件."""

    execution_id: str
    attack_id: int
    decision_id: int
    src_ip: str
    action: str
    phase: ExecutePhase
    progress: int
    attempt: int
    max_attempts: int
    message: str
    snapshot_id: int | None
    timestamp: str
    type: str = "execute_status"


@dataclass(frozen=True)
class ExecuteStatusSubscription:
    """绑定事件循环和有界队列的 Broker 订阅."""

    subscription_id: str
    loop: asyncio.AbstractEventLoop
    queue: asyncio.Queue[ExecutionStatusEvent]


class ExecuteStatusBroker:
    """支持工作线程向异步连接安全广播的内存 Broker."""

    def __init__(self) -> None:
        """初始化线程锁和订阅者集合."""
        self._lock = threading.Lock()
        self._subscriptions: dict[str, ExecuteStatusSubscription] = {}

    @property
    def subscription_count(self) -> int:
        """返回当前订阅数量.

        Returns:
            受锁保护的订阅者数量。
        """
        with self._lock:
            return len(self._subscriptions)

    def subscribe(self) -> ExecuteStatusSubscription:
        """为当前事件循环创建有界订阅.

        Returns:
            可供 WebSocket 消费的订阅对象。
        """
        subscription = ExecuteStatusSubscription(
            subscription_id=str(uuid.uuid4()),
            loop=asyncio.get_running_loop(),
            queue=asyncio.Queue(maxsize=_QUEUE_CAPACITY),
        )
        with self._lock:
            self._subscriptions[subscription.subscription_id] = subscription
        return subscription

    def unsubscribe(self, subscription_id: str) -> None:
        """幂等移除指定订阅.

        Args:
            subscription_id: 待移除的订阅 UUID。
        """
        with self._lock:
            self._subscriptions.pop(subscription_id, None)

    def publish(self, event: ExecutionStatusEvent) -> None:
        """将事件按发布顺序调度到各订阅事件循环.

        Args:
            event: 需要广播的完整执行状态事件。
        """
        with self._lock:
            subscriptions = tuple(self._subscriptions.values())
        for subscription in subscriptions:
            try:
                subscription.loop.call_soon_threadsafe(
                    self._enqueue_latest,
                    subscription,
                    event,
                )
            except RuntimeError:
                self.unsubscribe(subscription.subscription_id)

    @staticmethod
    def _enqueue_latest(
        subscription: ExecuteStatusSubscription,
        event: ExecutionStatusEvent,
    ) -> None:
        """在订阅事件循环内丢弃最旧事件并写入最新事件.

        Args:
            subscription: 目标订阅。
            event: 最新状态事件。
        """
        if subscription.queue.full():
            subscription.queue.get_nowait()
        subscription.queue.put_nowait(event)


EXECUTE_STATUS_BROKER = ExecuteStatusBroker()


class ExecutionStatusReporter:
    """为执行进度补充处置上下文并广播事件."""

    def __init__(
        self,
        attack_id: int,
        decision_id: int,
        src_ip: str,
        action: str,
        *,
        broker: ExecuteStatusBroker | None = None,
        execution_id: str | None = None,
    ) -> None:
        """初始化执行上下文.

        Args:
            attack_id: 攻击日志 ID。
            decision_id: 决策记录 ID。
            src_ip: 攻击源 IP。
            action: 处置动作。
            broker: 可选的隔离 Broker；默认使用生产单例。
            execution_id: 可选的固定执行 UUID。
        """
        self._attack_id = attack_id
        self._decision_id = decision_id
        self._src_ip = src_ip
        self._action = action
        self._broker = broker or EXECUTE_STATUS_BROKER
        self._execution_id = execution_id or str(uuid.uuid4())

    @property
    def execution_id(self) -> str:
        """返回本次端到端执行的稳定 UUID.

        Returns:
            执行 UUID 文本。
        """
        return self._execution_id

    def __call__(self, progress: ExecuteProgress) -> None:
        """将执行进度转换为完整事件并广播.

        Args:
            progress: 执行层产生的阶段进度。
        """
        timestamp = datetime.now(timezone.utc).isoformat(
            timespec="milliseconds"
        ).replace("+00:00", "Z")
        self._broker.publish(
            ExecutionStatusEvent(
                execution_id=self._execution_id,
                attack_id=self._attack_id,
                decision_id=self._decision_id,
                src_ip=self._src_ip,
                action=self._action,
                phase=progress.phase,
                progress=progress.progress,
                attempt=progress.attempt,
                max_attempts=progress.max_attempts,
                message=progress.message,
                snapshot_id=progress.snapshot_id,
                timestamp=timestamp,
            )
        )
