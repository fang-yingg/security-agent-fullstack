"""输入验证器 - IP / 日志长度 / 批量大小 / 决策ID 校验."""
import ipaddress
import re

from fastapi import HTTPException

MAX_LOG_LENGTH: int = 10240       # 日志内容最大 10KB
MAX_BATCH_SIZE: int = 1000        # 批量导入上限
MAX_LOG_TYPE_LENGTH: int = 128    # 日志类型最大长度


def validate_ip(ip: str) -> str:
    """校验并标准化 IP 地址（IPv4 / IPv6）."""
    if not ip or not isinstance(ip, str):
        raise HTTPException(status_code=400, detail="缺少 IP 地址")
    try:
        return str(ipaddress.ip_address(ip.strip()))
    except (ValueError, AttributeError) as exc:
        raise HTTPException(status_code=400, detail=f"无效的 IP 地址: {ip}") from exc


def validate_log_content(content: str) -> str:
    """校验日志内容长度并过滤空字节."""
    if not content or not isinstance(content, str):
        raise HTTPException(status_code=400, detail="日志内容不能为空")
    if len(content) > MAX_LOG_LENGTH:
        raise HTTPException(
            status_code=400,
            detail=f"日志内容超过最大长度限制 {MAX_LOG_LENGTH} 字节",
        )
    return content.replace("\x00", "")


def validate_log_type(log_type: str) -> str:
    """校验日志类型."""
    if not log_type or not isinstance(log_type, str):
        raise HTTPException(status_code=400, detail="日志类型不能为空")
    if len(log_type) > MAX_LOG_TYPE_LENGTH:
        raise HTTPException(
            status_code=400,
            detail=f"日志类型超过最大长度限制 {MAX_LOG_TYPE_LENGTH} 字符",
        )
    return log_type.strip()


def validate_batch_size(count: int) -> None:
    """校验批量导入条数."""
    if not isinstance(count, int) or count < 1:
        raise HTTPException(status_code=400, detail="批量导入条数无效")
    if count > MAX_BATCH_SIZE:
        raise HTTPException(
            status_code=400,
            detail=f"单次导入上限 {MAX_BATCH_SIZE} 条，当前请求 {count} 条",
        )


def validate_decision_id(decision_id: str) -> str:
    """校验决策 ID 格式（字母/数字/下划线/连字符，最长 64）."""
    if not decision_id or not isinstance(decision_id, str):
        raise HTTPException(status_code=400, detail="缺少决策 ID")
    if not re.match(r"^[a-zA-Z0-9_-]{1,64}$", decision_id):
        raise HTTPException(status_code=400, detail="无效的决策 ID 格式")
    return decision_id


def validate_pagination(page: int = 1, page_size: int = 20) -> tuple[int, int]:
    """校验分页参数."""
    if not isinstance(page, int) or page < 1:
        raise HTTPException(status_code=400, detail="页码必须为大于 0 的整数")
    if not isinstance(page_size, int) or page_size < 1 or page_size > 200:
        raise HTTPException(status_code=400, detail="每页条数必须在 1-200 之间")
    return page, page_size
