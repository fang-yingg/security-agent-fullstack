"""API 认证中间件 - 基于环境变量的 API Key 认证."""
import hmac
import logging
import os

from fastapi import Depends, HTTPException, Request
from fastapi.security import APIKeyHeader

_LOGGER = logging.getLogger(__name__)

API_KEY_HEADER = APIKeyHeader(name="X-API-Key", auto_error=False)


def _load_api_keys() -> set[str]:
    """从环境变量和配置文件加载 API Key 列表.

    来源:
      1. 环境变量 AGENT_API_KEYS (逗号分隔, 兼容多 Key)
      2. 配置文件 ADMIN_API_KEY (config/settings.yaml, 为空时 config.py 自动生成)
    """
    keys: set[str] = set()
    # 1. 环境变量 AGENT_API_KEYS (逗号分隔)
    keys_str = os.getenv("AGENT_API_KEYS", "")
    if keys_str:
        keys.update(k.strip() for k in keys_str.split(",") if k.strip())
    # 2. 配置文件 ADMIN_API_KEY (admin 接口鉴权专用)
    try:
        from backend.core import config
        if config.ADMIN_API_KEY:
            keys.add(config.ADMIN_API_KEY)
    except Exception:
        pass
    return keys


_API_KEYS: set[str] = _load_api_keys()


async def require_api_key(request: Request) -> str:
    """强制 API Key 认证 — admin / 管理类接口必需."""
    if not _API_KEYS:
        return "dev_mode"
    api_key = request.headers.get("X-API-Key")
    if not api_key:
        raise HTTPException(
            status_code=401,
            detail={"error": "missing_api_key", "msg": "请求缺少 X-API-Key 头"},
        )
    if not any(hmac.compare_digest(api_key, k) for k in _API_KEYS):
        raise HTTPException(
            status_code=401,
            detail={"error": "invalid_api_key", "msg": "API Key 无效"},
        )
    return api_key


async def optional_api_key(request: Request) -> str | None:
    """可选认证 — 普通业务接口，有 Key 则校验，无 Key 放通."""
    if not _API_KEYS:
        return None
    api_key = request.headers.get("X-API-Key")
    if not api_key:
        return None
    if not any(hmac.compare_digest(api_key, k) for k in _API_KEYS):
        raise HTTPException(
            status_code=401,
            detail={"error": "invalid_api_key", "msg": "API Key 无效"},
        )
    return api_key
