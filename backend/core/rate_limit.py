"""API 限流中间件 - 基于内存的滑动窗口限流."""
import time
from collections import defaultdict, deque

from fastapi import HTTPException, Request
from starlette.middleware.base import BaseHTTPMiddleware

# 限流参数
WINDOW_SECONDS: int = 60        # 滑动窗口时长
MAX_REQUESTS: int = 100         # 窗口内最大请求数

# 不限流的路径
EXEMPT_PATHS: set[str] = {
    "/api/health",
    "/metrics",
    "/docs",
    "/redoc",
    "/openapi.json",
}

# 每个 IP 的请求时间戳队列
_requests: dict[str, deque[float]] = defaultdict(deque)


class RateLimitMiddleware(BaseHTTPMiddleware):
    """滑动窗口限流中间件：每 IP 在 WINDOW_SECONDS 秒内最多 MAX_REQUESTS 次请求."""

    async def dispatch(self, request: Request, call_next):
        path = request.url.path

        # 不限流路径直接放行
        for exempt in EXEMPT_PATHS:
            if path.startswith(exempt):
                return await call_next(request)

        # 获取客户端 IP
        client_ip = (
            request.client.host
            if request.client
            else request.headers.get("X-Forwarded-For", "unknown")
        )
        now = time.time()

        # 清理过期记录
        q = _requests[client_ip]
        while q and q[0] < now - WINDOW_SECONDS:
            q.popleft()

        # 检查是否超限
        if len(q) >= MAX_REQUESTS:
            raise HTTPException(
                status_code=429,
                detail={
                    "error": "rate_limited",
                    "msg": f"请求过于频繁，每 {WINDOW_SECONDS} 秒内最多 {MAX_REQUESTS} 次请求，请稍后重试",
                },
            )

        q.append(now)
        return await call_next(request)
