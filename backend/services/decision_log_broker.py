"""五元闭环实时日志事件 Broker.

后台线程在 orchestrator 的每个环节（感知/认知/决策/执行/进化）调用 publish，
事件被异步分发到所有订阅的 WebSocket 客户端，用于决策处置页的实时日志大屏。
"""
import asyncio
import threading
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Literal

# 单个订阅队列容量，超过则丢弃最旧事件
_QUEUE_CAPACITY = 64

# 日志层级，对应五元闭环五个环节 + 错误/系统
LogStage = Literal["sim-gen", "perception", "cognition", "decision", "execute", "evolve", "system", "error"]

# 各环节对应的展示色（前端使用）
STAGE_META: dict[str, dict[str, str]] = {
    "sim-gen":     {"label": "感知生成", "color": "#58a6ff"},
    "perception":  {"label": "数据清洗", "color": "#2dd4bf"},
    "cognition":   {"label": "认知分析", "color": "#a78bfa"},
    "decision":    {"label": "决策处置", "color": "#f59e0b"},
    "execute":     {"label": "执行落地", "color": "#3fb950"},
    "evolve":      {"label": "进化学习", "color": "#ec4899"},
    "system":      {"label": "系统",     "color": "#8b949e"},
    "error":       {"label": "异常",     "color": "#f85149"},
}


def _now_iso() -> str:
    """UTC ISO 时间戳（毫秒精度）."""
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


@dataclass(frozen=True)
class DecisionLogEvent:
    """单条实时日志事件，可直接序列化为 JSON 推送给前端."""

    stage: str          # LogStage: sim-gen / perception / cognition / decision / execute / evolve / system / error
    level: str          # info / warning / error / success
    message: str        # 主消息文本
    timestamp: str      # ISO 时间戳
    # 可选上下文（按环节填充）
    attack_id: int | None = None
    src_ip: str | None = None
    dst_ip: str | None = None
    event_type: str | None = None
    atck_code: str | None = None
    action: str | None = None
    extra: dict[str, object] = field(default_factory=dict)
    type: str = "decision_log"


@dataclass(frozen=True)
class DecisionLogSubscription:
    """绑定事件循环和有界队列的订阅."""

    subscription_id: str
    loop: asyncio.AbstractEventLoop
    queue: asyncio.Queue[DecisionLogEvent]


class DecisionLogBroker:
    """支持后台线程向异步 WebSocket 连接安全广播的内存 Broker."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._subscriptions: dict[str, DecisionLogSubscription] = {}
        # 历史事件缓存（新连接可立即回放最近 N 条）
        self._history: list[DecisionLogEvent] = []
        self._history_max = 100

    @property
    def subscription_count(self) -> int:
        with self._lock:
            return len(self._subscriptions)

    def subscribe(self) -> DecisionLogSubscription:
        """为当前事件循环创建订阅，并立即把历史事件入队."""
        subscription = DecisionLogSubscription(
            subscription_id=str(uuid.uuid4()),
            loop=asyncio.get_running_loop(),
            queue=asyncio.Queue(maxsize=_QUEUE_CAPACITY),
        )
        with self._lock:
            self._subscriptions[subscription.subscription_id] = subscription
            history_snapshot = list(self._history)
        # 先把历史事件投递给新订阅者（实现"连接即看到最近日志"）
        for event in history_snapshot:
            try:
                subscription.queue.put_nowait(event)
            except asyncio.QueueFull:
                break
        return subscription

    def unsubscribe(self, subscription_id: str) -> None:
        with self._lock:
            self._subscriptions.pop(subscription_id, None)

    def publish(self, event: DecisionLogEvent) -> None:
        """广播事件到所有订阅者，并写入历史缓存."""
        with self._lock:
            self._history.append(event)
            if len(self._history) > self._history_max:
                self._history = self._history[-self._history_max:]
            subscriptions = tuple(self._subscriptions.values())
        for subscription in subscriptions:
            try:
                subscription.loop.call_soon_threadsafe(self._enqueue, subscription, event)
            except RuntimeError:
                # 事件循环已关闭，清理订阅
                self.unsubscribe(subscription.subscription_id)

    @staticmethod
    def _enqueue(subscription: DecisionLogSubscription, event: DecisionLogEvent) -> None:
        """在订阅事件循环内写入事件，队列满时丢弃最旧."""
        if subscription.queue.full():
            try:
                subscription.queue.get_nowait()
            except asyncio.QueueEmpty:
                pass
        subscription.queue.put_nowait(event)


# 全局单例
DECISION_LOG_BROKER = DecisionLogBroker()


def emit(
    stage: LogStage,
    message: str,
    *,
    level: str = "info",
    attack_id: int | None = None,
    src_ip: str | None = None,
    dst_ip: str | None = None,
    event_type: str | None = None,
    atck_code: str | None = None,
    action: str | None = None,
    extra: dict[str, object] | None = None,
) -> None:
    """便捷推送函数：构造事件并广播，同时打印到控制台（保留原有日志行为）.

    Args:
        stage: 环节标识（sim-gen/perception/cognition/decision/execute/evolve/system/error）。
        message: 日志主文本。
        level: 日志级别 info/warning/error/success。
        attack_id: 关联的攻击日志 ID。
        src_ip: 源 IP。
        dst_ip: 目标 IP。
        event_type: 事件类型（如 ssh_brute_force）。
        atck_code: ATT&CK 技术编号。
        action: 处置动作。
        extra: 附加字段。
    """
    event = DecisionLogEvent(
        stage=stage,
        level=level,
        message=message,
        timestamp=_now_iso(),
        attack_id=attack_id,
        src_ip=src_ip,
        dst_ip=dst_ip,
        event_type=event_type,
        atck_code=atck_code,
        action=action,
        extra=extra or {},
    )
    DECISION_LOG_BROKER.publish(event)
    # 同时保留控制台输出（便于 docker logs 查看）
    print(f"[{stage}] {message}")
