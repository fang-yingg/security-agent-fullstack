"""配置管理 - 统一从 config/settings.yaml 读取, 支持 RUN_MODE 环境变量切换."""
import os
import math
import secrets
import logging
from datetime import time
import yaml

_LOGGER = logging.getLogger(__name__)

# 项目根目录
BASE_DIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

# 配置文件路径: 优先用环境变量, 否则用默认 config/settings.yaml
CONFIG_FILE = os.getenv("SETTINGS_FILE", os.path.join(BASE_DIR, "config", "settings.yaml"))

# 加载配置
_CACHE: dict = {}

def load_config() -> dict:
    """加载 YAML 配置文件(带缓存)."""
    global _CACHE
    if _CACHE:
        return _CACHE
    if not os.path.exists(CONFIG_FILE):
        _CACHE = {}
        return _CACHE
    with open(CONFIG_FILE, "r", encoding="utf-8") as f:
        _CACHE = yaml.safe_load(f) or {}
    return _CACHE

def reload_config() -> dict:
    """强制重新加载配置."""
    global _CACHE
    _CACHE = {}
    return load_config()

# ====== 运行模式 ======
RUN_MODE: str = os.getenv("RUN_MODE", "mock")  # mock | prod

# ====== 路径配置(读取 YAML, 回退默认值) ======
def _cfg(key: str, default=None):
    return load_config().get(key, default)


def _parse_positive_float(name: str, value: object) -> float:
    """解析有限正浮点配置.

    Args:
        name: 配置名称。
        value: 待解析的配置值。

    Returns:
        解析后的有限正浮点数。

    Raises:
        ValueError: 配置不是有限正数。
    """
    try:
        parsed = float(value) if not isinstance(value, bool) else math.nan
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{name} 非法值: {value!r}") from exc
    if not math.isfinite(parsed) or parsed <= 0:
        raise ValueError(f"{name} 非法值: {value!r}")
    return parsed


def _parse_attempt_count(name: str, value: object) -> int:
    """解析仅允许 1 或 2 的执行尝试次数.

    Args:
        name: 配置名称。
        value: 待解析的配置值。

    Returns:
        合法尝试次数。

    Raises:
        ValueError: 配置不是整数 1 或 2。
    """
    if isinstance(value, bool):
        raise ValueError(f"{name} 非法值: {value!r}")
    try:
        parsed = int(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{name} 非法值: {value!r}") from exc
    if parsed not in {1, 2} or str(value).strip() not in {"1", "2"}:
        raise ValueError(f"{name} 非法值: {value!r}")
    return parsed


def _parse_positive_int(name: str, value: object) -> int:
    """解析严格正整数配置。

    Args:
        name: 配置名称。
        value: 待解析值。

    Returns:
        严格正整数。

    Raises:
        ValueError: 值不是严格正整数。
    """
    if isinstance(value, bool):
        raise ValueError(f"{name} 非法值: {value!r}")
    try:
        parsed = int(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{name} 非法值: {value!r}") from exc
    if parsed <= 0 or str(value).strip() != str(parsed):
        raise ValueError(f"{name} 非法值: {value!r}")
    return parsed


def _parse_daily_time(name: str, value: object) -> time:
    """解析 HH:MM 格式的每日时间。

    Args:
        name: 配置名称。
        value: 待解析值。

    Returns:
        仅包含时分的时间对象。

    Raises:
        ValueError: 格式或时间范围非法。
    """
    text = str(value)
    if len(text) != 5 or text[2] != ":" or not text[:2].isdigit() or not text[3:].isdigit():
        raise ValueError(f"{name} 非法值: {value!r}")
    hour, minute = int(text[:2]), int(text[3:])
    if hour > 23 or minute > 59:
        raise ValueError(f"{name} 非法值: {value!r}")
    return time(hour, minute)

DB_PATH: str = os.getenv("DB_PATH", _cfg("DB_PATH", os.path.join(BASE_DIR, "db", "security.db")))
MODEL_PATH: str = _cfg("MODEL_PATH", os.path.join(BASE_DIR, "model"))
SAMPLE_PATH: str = _cfg("SAMPLE_PATH", os.path.join(BASE_DIR, "sample_data"))
REPORT_PATH: str = _cfg("REPORT_PATH", os.path.join(BASE_DIR, "report"))

# ====== 执行预算 ======
EXEC_TIMEOUT_SECONDS: float = _parse_positive_float(
    "EXEC_TIMEOUT_SECONDS",
    os.getenv("EXEC_TIMEOUT_SECONDS", _cfg("EXEC_TIMEOUT_SECONDS", 30.0)),
)
EXEC_MAX_ATTEMPTS: int = _parse_attempt_count(
    "EXEC_MAX_ATTEMPTS",
    os.getenv("EXEC_MAX_ATTEMPTS", _cfg("EXEC_MAX_ATTEMPTS", 2)),
)
ROLLBACK_WINDOW_SECONDS: int = _parse_positive_int(
    "ROLLBACK_WINDOW_SECONDS",
    os.getenv("ROLLBACK_WINDOW_SECONDS", _cfg("ROLLBACK_WINDOW_SECONDS", 30)),
)

# ====== 服务端口 ======
BACKEND_PORT: int = int(os.getenv("BACKEND_PORT", _cfg("BACKEND_PORT", 8000)))

# ====== LLM 配置 (兼容 OpenAI/DeepSeek/千问/本地模型等任意 API) ======
LLM_API_KEY: str = os.getenv("LLM_API_KEY", _cfg("LLM_API_KEY", ""))
LLM_BASE_URL: str = os.getenv("LLM_BASE_URL", _cfg("LLM_BASE_URL", "https://api.openai.com/v1"))
LLM_MODEL_NAME: str = os.getenv("LLM_MODEL_NAME", _cfg("LLM_MODEL_NAME", "gpt-3.5-turbo"))
LLM_PROVIDER_TYPE: str = os.getenv("LLM_PROVIDER_TYPE", _cfg("LLM_PROVIDER_TYPE", "openai"))
# LLM_PROVIDER_TYPE: openai | deepseek | qwen | custom
SIMULATE_LLM: bool = os.getenv("SIMULATE_LLM", str(_cfg("SIMULATE_LLM", True))).lower() in ("true", "1", "yes")

# ====== 业务参数 ======
EVOLVE_TRAIN_THRESHOLD: int = _parse_positive_int(
    "EVOLVE_TRAIN_THRESHOLD",
    os.getenv("EVOLVE_TRAIN_THRESHOLD", _cfg("EVOLVE_TRAIN_THRESHOLD", 50)),
)
EVOLVE_MIN_TRAIN_SAMPLES: int = _parse_positive_int(
    "EVOLVE_MIN_TRAIN_SAMPLES",
    os.getenv("EVOLVE_MIN_TRAIN_SAMPLES", _cfg("EVOLVE_MIN_TRAIN_SAMPLES", 20)),
)
if EVOLVE_MIN_TRAIN_SAMPLES > EVOLVE_TRAIN_THRESHOLD:
    raise ValueError("EVOLVE_MIN_TRAIN_SAMPLES 不得大于 EVOLVE_TRAIN_THRESHOLD")
EVOLVE_DAILY_TRAIN_TIME: time = _parse_daily_time(
    "EVOLVE_DAILY_TRAIN_TIME",
    os.getenv("EVOLVE_DAILY_TRAIN_TIME", _cfg("EVOLVE_DAILY_TRAIN_TIME", "02:00")),
)
EVOLVE_SCHEDULER_CHECK_INTERVAL_SECONDS: float = _parse_positive_float(
    "EVOLVE_SCHEDULER_CHECK_INTERVAL_SECONDS",
    os.getenv(
        "EVOLVE_SCHEDULER_CHECK_INTERVAL_SECONDS",
        _cfg("EVOLVE_SCHEDULER_CHECK_INTERVAL_SECONDS", 2.0),
    ),
)
if EVOLVE_SCHEDULER_CHECK_INTERVAL_SECONDS > 2.0:
    raise ValueError("EVOLVE_SCHEDULER_CHECK_INTERVAL_SECONDS 不得大于 2 秒")
LOG_GEN_INTERVAL_MIN: int = int(_cfg("LOG_GEN_INTERVAL_MIN", 8))
LOG_GEN_INTERVAL_MAX: int = int(_cfg("LOG_GEN_INTERVAL_MAX", 15))

# ====== LLM 流量生成开关 (测试控制台热切换, 默认关闭防 token 消耗) ======
# 开启后, 仿真日志生成器会按比例调用 LLM 生成多样化日志, 增强数据丰富度
LLM_TRAFFIC_ENABLED: bool = os.getenv(
    "LLM_TRAFFIC_ENABLED", str(_cfg("LLM_TRAFFIC_ENABLED", False))
).lower() in ("true", "1", "yes")
LLM_TRAFFIC_RATIO: float = float(_cfg("LLM_TRAFFIC_RATIO", 0.2))  # 生成日志中走 LLM 的比例

# ====== Admin 接口鉴权 ======
# 从配置文件或环境变量加载, 为空时自动生成随机 Key 并打印到日志 (首次启动)
ADMIN_API_KEY: str = os.getenv("ADMIN_API_KEY", _cfg("ADMIN_API_KEY", ""))
if not ADMIN_API_KEY:
    ADMIN_API_KEY = secrets.token_hex(16)
    _LOGGER.info(
        "ADMIN_API_KEY 未配置, 已自动生成随机 Key: %s "
        "(请妥善保存, 客户端需在请求头携带 X-API-Key)", ADMIN_API_KEY
    )

# ====== 根据 RUN_MODE 确定各模块数据源 ======
if RUN_MODE == "prod":
    DATA_SOURCE = "scapy"
    LLM_PROVIDER = "qwen_api"
    DECISION_MODE = "dqn"
    EXEC_MODE = "prod"
elif RUN_MODE == "semi":
    DATA_SOURCE = "mock"
    LLM_PROVIDER = "simulate"
    DECISION_MODE = "rule"
    EXEC_MODE = "semi"
else:
    DATA_SOURCE = "mock"
    LLM_PROVIDER = "simulate"
    DECISION_MODE = "rule"
    EXEC_MODE = "simulate"

# 确保必要目录存在
os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
os.makedirs(MODEL_PATH, exist_ok=True)
os.makedirs(SAMPLE_PATH, exist_ok=True)
os.makedirs(REPORT_PATH, exist_ok=True)

# ====== 运行时可变配置（测试控制台动态切换，无需重启） ======
# SIMULATE_LLM / EVOLVE_TRAIN_THRESHOLD 等参数可通过 admin API 热更新
# 消费方必须通过 getter 函数读取，不能再用 from import 值拷贝


def get_simulate_llm() -> bool:
    """获取当前 LLM 模式（运行时可变）."""
    return SIMULATE_LLM


def set_simulate_llm(value: bool) -> None:
    """运行时切换 LLM 模式（true=仿真, false=真实API）."""
    global SIMULATE_LLM
    SIMULATE_LLM = bool(value)


def get_evolve_train_threshold() -> int:
    """获取当前训练触发阈值（运行时可变）."""
    return EVOLVE_TRAIN_THRESHOLD


def set_evolve_train_threshold(value: int) -> None:
    """运行时修改训练触发阈值，并同步到训练协调器."""
    global EVOLVE_TRAIN_THRESHOLD
    validated = _parse_positive_int("EVOLVE_TRAIN_THRESHOLD", value)
    if validated > 100000:
        raise ValueError("EVOLVE_TRAIN_THRESHOLD 过大")
    EVOLVE_TRAIN_THRESHOLD = validated
    # 同步更新训练协调器实例
    try:
        from backend.services.evolve_training import get_training_coordinator
        coordinator = get_training_coordinator()
        coordinator._threshold = validated
    except Exception:
        pass  # 协调器未初始化时忽略


def get_llm_traffic_enabled() -> bool:
    """获取 LLM 流量生成开关状态（运行时可变）."""
    return LLM_TRAFFIC_ENABLED


def set_llm_traffic_enabled(value: bool) -> None:
    """运行时切换 LLM 流量生成开关."""
    global LLM_TRAFFIC_ENABLED
    LLM_TRAFFIC_ENABLED = bool(value)


# ====== LLM Provider 动态切换 (测试控制台热切换) ======
# 预置 Provider 配置模板, 测试控制台可一键切换
# API Key 从 settings.yaml 的 LLM_PROVIDER_KEYS 区读取, 持久化不丢失
_PROVIDER_KEYS: dict = _cfg("LLM_PROVIDER_KEYS", {})

LLM_PROVIDER_PRESETS: dict[str, dict] = {
    "local": {
        "label": "本地GPU推理",
        "llm_api_key": _PROVIDER_KEYS.get("local", "local"),
        "llm_base_url": "http://host.docker.internal:8002/v1",
        "llm_model_name": "qwen2-1.5b-security",
        "llm_provider_type": "custom",
    },
    "deepseek": {
        "label": "DeepSeek",
        "llm_api_key": _PROVIDER_KEYS.get("deepseek", ""),
        "llm_base_url": "https://api.deepseek.com/v1",
        "llm_model_name": "deepseek-chat",
        "llm_provider_type": "deepseek",
    },
    "openai": {
        "label": "OpenAI",
        "llm_api_key": _PROVIDER_KEYS.get("openai", ""),
        "llm_base_url": "https://api.openai.com/v1",
        "llm_model_name": "gpt-4o-mini",
        "llm_provider_type": "openai",
    },
    "qwen": {
        "label": "通义千问",
        "llm_api_key": _PROVIDER_KEYS.get("qwen", ""),
        "llm_base_url": "https://dashscope.aliyuncs.com/compatible-mode/v1",
        "llm_model_name": "qwen-turbo",
        "llm_provider_type": "qwen",
    },
}


def save_provider_key(provider: str, api_key: str) -> None:
    """将 Provider 的 API Key 持久化到 settings.yaml (仅更新对应行, 保留注释).

    Args:
        provider: Provider 名称 (local/deepseek/openai/qwen).
        api_key: 要保存的 API Key.
    """
    try:
        with open(CONFIG_FILE, "r", encoding="utf-8") as f:
            lines = f.readlines()

        in_section = False
        updated = False
        for i, line in enumerate(lines):
            stripped = line.strip()
            if stripped.startswith("LLM_PROVIDER_KEYS:"):
                in_section = True
                continue
            if in_section:
                # 离开 LLM_PROVIDER_KEYS 区段 (非缩进行且非注释)
                if line and not line[0].isspace() and not line.startswith("#"):
                    break
                if stripped.startswith(f"{provider}:"):
                    indent = line[:len(line) - len(line.lstrip())]
                    lines[i] = f'{indent}{provider}: "{api_key}"\n'
                    updated = True
                    break

        if updated:
            with open(CONFIG_FILE, "w", encoding="utf-8") as f:
                f.writelines(lines)
            # 同步更新内存中的预设
            if provider in LLM_PROVIDER_PRESETS:
                LLM_PROVIDER_PRESETS[provider]["llm_api_key"] = api_key
            _LOGGER.info("Provider %s 的 API Key 已持久化到 settings.yaml", provider)
        else:
            _LOGGER.warning("未在 settings.yaml 中找到 LLM_PROVIDER_KEYS.%s, 跳过持久化", provider)
    except Exception as e:
        _LOGGER.warning("保存 Provider Key 失败: %s", e)


def get_llm_config() -> dict:
    """获取当前 LLM 完整配置 (运行时可变)."""
    return {
        "llm_api_key": LLM_API_KEY,
        "llm_base_url": LLM_BASE_URL,
        "llm_model_name": LLM_MODEL_NAME,
        "llm_provider_type": LLM_PROVIDER_TYPE,
        "simulate_llm": SIMULATE_LLM,
    }


def set_llm_config(
    api_key: str | None = None,
    base_url: str | None = None,
    model_name: str | None = None,
    provider_type: str | None = None,
) -> None:
    """运行时切换 LLM Provider 配置 (无需重启).

    传入 None 的字段保持不变. 切换后自动清除认知层 LLM 缓存.
    """
    global LLM_API_KEY, LLM_BASE_URL, LLM_MODEL_NAME, LLM_PROVIDER_TYPE
    if api_key is not None:
        LLM_API_KEY = api_key
    if base_url is not None:
        LLM_BASE_URL = base_url
    if model_name is not None:
        LLM_MODEL_NAME = model_name
    if provider_type is not None:
        LLM_PROVIDER_TYPE = provider_type
    # 清除认知层 LLM 缓存, 避免旧 Provider 的结果被复用
    try:
        from backend.services.cognition import _LLM_CACHE
        _LLM_CACHE.clear()
    except Exception:
        pass


# ====== 场景适配配置 (通用智能体多场景兼容) ======
SCENARIO: dict = _cfg("SCENARIO", {})


def get_scenario() -> dict:
    """获取当前场景适配配置.

    场景配置包括: 名称, 网络类型, 信任网段, 重点资产,
    高发威胁类型, 灵敏度, 默认处置策略等.
    用于通用智能体适配校园网/企业内网/云服务器/工控环境等不同场景.

    Returns:
        场景配置字典, 为空时表示使用默认配置.
    """
    return SCENARIO
