"""执行状态 WebSocket 路由."""

import asyncio
from dataclasses import asdict
import logging

from fastapi import APIRouter, WebSocket, WebSocketDisconnect

from backend.services.execute_status import (
    EXECUTE_STATUS_BROKER,
    ExecuteStatusBroker,
    ExecuteStatusSubscription,
)

_LOGGER = logging.getLogger(__name__)
router = APIRouter(tags=["执行状态"])


async def _send_events(
    websocket: WebSocket,
    subscription: ExecuteStatusSubscription,
) -> None:
    """持续向客户端发送订阅事件.

    Args:
        websocket: 已接受的 WebSocket 连接。
        subscription: 当前连接的 Broker 订阅。
    """
    while True:
        event = await subscription.queue.get()
        await websocket.send_json(asdict(event))


async def _receive_until_disconnect(websocket: WebSocket) -> None:
    """持续接收客户端帧以尽快感知断开.

    Args:
        websocket: 已接受的 WebSocket 连接。
    """
    while True:
        await websocket.receive_text()


async def serve_execute_status(
    websocket: WebSocket,
    broker: ExecuteStatusBroker,
) -> None:
    """服务单个执行状态连接并保证资源回收.

    Args:
        websocket: FastAPI WebSocket 连接。
        broker: 本连接订阅的状态 Broker。
    """
    await websocket.accept()
    subscription = broker.subscribe()
    tasks = (
        asyncio.create_task(_send_events(websocket, subscription)),
        asyncio.create_task(_receive_until_disconnect(websocket)),
    )
    try:
        await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
    finally:
        for task in tasks:
            task.cancel()
        results = await asyncio.gather(*tasks, return_exceptions=True)
        for result in results:
            if isinstance(result, BaseException) and not isinstance(
                result,
                (asyncio.CancelledError, WebSocketDisconnect),
            ):
                _LOGGER.error(
                    "执行状态 WebSocket 任务异常",
                    exc_info=(type(result), result, result.__traceback__),
                )
        broker.unsubscribe(subscription.subscription_id)


@router.websocket("/ws/execute-status")
async def execute_status_socket(websocket: WebSocket) -> None:
    """连接生产执行状态 Broker.

    Args:
        websocket: FastAPI WebSocket 连接。
    """
    await serve_execute_status(websocket, EXECUTE_STATUS_BROKER)
