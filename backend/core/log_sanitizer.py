"""日志脱敏处理器 - 过滤 API Key / 密码 / Token 等敏感信息."""
import logging
import re


# 敏感字段名（小写匹配）
SENSITIVE_KEYS: set[str] = {
    "password",
    "passwd",
    "secret",
    "token",
    "api_key",
    "apikey",
    "key",
    "authorization",
    "access_token",
    "refresh_token",
}

# API Key 格式脱敏正则
_PATTERN_API_KEY = re.compile(
    r"(sk-)([a-zA-Z0-9]{4})[a-zA-Z0-9]+([a-zA-Z0-9]{4})"
)
# Bearer Token 脱敏
_PATTERN_BEARER = re.compile(
    r"(Bearer\s)([a-zA-Z0-9._-]+)"
)
# AWS 风格 Key 脱敏
_PATTERN_AWS_KEY = re.compile(
    r"(AKIA|ASIA)[A-Z0-9]{16}"
)


def mask_value(key: str, value: object) -> object:
    """对敏感字段的值进行脱敏."""
    if not isinstance(value, str):
        return value
    key_lower = key.lower()
    if any(s in key_lower for s in SENSITIVE_KEYS):
        if len(value) <= 6:
            return "******"
        return value[:4] + "****" + value[-4:]
    return value


def sanitize_text(text: str) -> str:
    """对日志文本进行正则脱敏."""
    # API Key: sk-xxxx... -> sk-****xxxx
    text = _PATTERN_API_KEY.sub(r"\1****\3", text)
    # Bearer Token
    text = _PATTERN_BEARER.sub(r"\1****", text)
    # AWS Key
    text = _PATTERN_AWS_KEY.sub(r"\1****", text)
    return text


def sanitize_dict(data: dict) -> dict:
    """对字典递归脱敏."""
    result: dict = {}
    for k, v in data.items():
        if isinstance(v, dict):
            result[k] = sanitize_dict(v)
        elif isinstance(v, list):
            result[k] = [
                sanitize_dict(item) if isinstance(item, dict) else item
                for item in v
            ]
        elif isinstance(v, str):
            result[k] = mask_value(k, v)
        else:
            result[k] = v
    return result


class SanitizingFormatter(logging.Formatter):
    """带自动脱敏的日志格式化器."""

    def format(self, record: logging.LogRecord) -> str:
        msg = super().format(record)
        return sanitize_text(msg)
