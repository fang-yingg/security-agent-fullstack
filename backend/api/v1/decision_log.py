"""五元闭环实时日志 WebSocket 路由.

连接后立即推送最近 100 条历史事件，之后持续推送新事件。
前端决策处置页通过此端点实现日志大屏实时滚动。
"""
import asyncio
import logging
from dataclasses import asdict

from fastapi import APIRouter, WebSocket, WebSocketDisconnect

from backend.services.decision_log_broker import DECISION_LOG_BROKER, DecisionLogSubscription

_LOGGER = logging.getLogger(__name__)
router = APIRouter(tags=["实时日志"])


async def _send_events(
    websocket: WebSocket,
    subscription: DecisionLogSubscription,
) -> None:
    """持续向客户端推送日志事件."""
    while True:
        event = await subscription.queue.get()
        await websocket.send_json(asdict(event))


async def _receive_until_disconnect(websocket: WebSocket) -> None:
    """持续接收客户端帧以感知断开."""
    while True:
        await websocket.receive_text()


@router.websocket("/ws/decision-log")
async def decision_log_socket(websocket: WebSocket) -> None:
    """五元闭环实时日志流.

    连接后:
    1. 立即收到最近 100 条历史事件（实现"连接即看到上下文"）
    2. 之后每条新事件实时推送
    3. 事件结构: {stage, level, message, timestamp, attack_id?, src_ip?, ...}
    """
    await websocket.accept()
    subscription = DECISION_LOG_BROKER.subscribe()
    tasks = (
        asyncio.create_task(_send_events(websocket, subscription)),
        asyncio.create_task(_receive_until_disconnect(websocket)),
    )
    try:
        await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
    finally:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        DECISION_LOG_BROKER.unsubscribe(subscription.subscription_id)
