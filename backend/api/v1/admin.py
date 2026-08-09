"""测试控制台接口 - 运行时配置切换 + 训练日志 + 环境重置.

仅用于测试/验收阶段，提供以下能力:
  1. 查看当前运行配置 (LLM 模式、阈值、模型状态)
  2. 运行时热切换 SIMULATE_LLM (无需重启)
  3. 运行时调整训练阈值
  4. 查看训练日志历史 (evolve_training_log)
  5. 危险操作: 清空样本库 / 删除模型文件
  6. 日志清理: 按表清除指定类型的日志数据
"""
import os
from datetime import datetime

from fastapi import APIRouter, Depends
from pydantic import BaseModel

from backend.core import config
from backend.core.auth import require_api_key
from backend.core.config import (
    RUN_MODE,
    EVOLVE_TRAIN_THRESHOLD, EVOLVE_MIN_TRAIN_SAMPLES,
    EVOLVE_DAILY_TRAIN_TIME, EVOLVE_SCHEDULER_CHECK_INTERVAL_SECONDS,
    MODEL_PATH,
)
from backend.core.database import get_db
from backend.services.evolve import get_model_status

# 所有 admin 接口强制 API Key 鉴权 (X-API-Key 请求头)
# WebSocket 端点不在此路由内, 不受影响
router = APIRouter(
    prefix="/api/v1/admin",
    tags=["测试控制台"],
    dependencies=[Depends(require_api_key)],
)


# ====== 请求模型 ======

class ConfigUpdate(BaseModel):
    """配置更新请求（所有字段可选，只传需要改的）."""
    simulate_llm: bool | None = None
    evolve_train_threshold: int | None = None
    llm_traffic_enabled: bool | None = None
    llm_api_key: str | None = None
    llm_base_url: str | None = None
    llm_model_name: str | None = None
    llm_provider_type: str | None = None

    class Config:
        json_schema_extra = {
            "example": {"simulate_llm": True, "evolve_train_threshold": 50, "llm_traffic_enabled": False}
        }


class ResetRequest(BaseModel):
    """危险操作确认请求."""
    confirm: bool = False

    class Config:
        json_schema_extra = {"example": {"confirm": True}}


# 可清除的日志表映射
CLEARABLE_TABLES = {
    "raw_log": "原始日志",
    "clean_data": "清洗日志",
    "decision_record": "决策记录",
    "decision_audit": "决策审计",
    "execute_log": "执行日志",
    "firewall_rule_snapshot": "防火墙快照",
    "evolve_sample": "进化样本",
    "evolve_training_log": "训练日志",
}


class ClearLogsRequest(BaseModel):
    """日志清理请求."""
    targets: list[str] = []
    confirm: bool = False

    class Config:
        json_schema_extra = {
            "example": {"targets": ["raw_log", "clean_data"], "confirm": True}
        }


# ====== 配置管理 ======

@router.get("/config", summary="获取运行配置", description="获取当前运行模式、LLM配置、训练阈值和模型状态。\n\n**错误码**: 200=成功")
async def get_runtime_config() -> dict:
    """获取当前运行配置（含模型状态）."""
    model_status = get_model_status()
    model_file = os.path.join(MODEL_PATH, "detect_model.pkl")
    model_mtime = ""
    if os.path.exists(model_file):
        model_mtime = datetime.fromtimestamp(
            os.path.getmtime(model_file)
        ).strftime("%Y-%m-%d %H:%M:%S")

    return {"code": 200, "data": {
        "run_mode": RUN_MODE,
        "simulate_llm": config.SIMULATE_LLM,
        "llm_mode_label": "内置模式" if config.SIMULATE_LLM else "在线API",
        "llm_traffic_enabled": config.LLM_TRAFFIC_ENABLED,
        "llm_traffic_ratio": config.LLM_TRAFFIC_RATIO,
        "llm_traffic_hint": "LLM流量生成独立于认知层SIMULATE_LLM, 只要有API Key即可生成真实日志" if config.LLM_API_KEY else "未配置LLM_API_KEY, 开启后仍会回退模板",
        "llm_provider": config.LLM_BASE_URL,
        "llm_model_name": config.LLM_MODEL_NAME,
        "llm_provider_type": config.LLM_PROVIDER_TYPE,
        "llm_api_key_configured": bool(config.LLM_API_KEY),
        "llm_api_key_masked": _mask_key(config.LLM_API_KEY),
        "evolve_train_threshold": config.EVOLVE_TRAIN_THRESHOLD,
        "evolve_min_train_samples": EVOLVE_MIN_TRAIN_SAMPLES,
        "evolve_daily_train_time": EVOLVE_DAILY_TRAIN_TIME.strftime("%H:%M"),
        "evolve_scheduler_interval": EVOLVE_SCHEDULER_CHECK_INTERVAL_SECONDS,
        "model_ready": model_status.get("ready", False),
        "model_samples": model_status.get("samples", 0),
        "model_last_trained": model_mtime,
    }}


def _mask_key(key: str) -> str:
    """API Key 脱敏显示 (仅保留前4后4位)."""
    if not key or len(key) <= 8:
        return "***" if key else ""
    return f"{key[:4]}***{key[-4:]}"


@router.post("/config")
async def update_runtime_config(body: ConfigUpdate) -> dict:
    """运行时热更新配置（无需重启后端）.

    可切换字段:
      - simulate_llm: true=仿真LLM / false=真实API
      - evolve_train_threshold: 训练触发阈值（正整数）
      - llm_traffic_enabled: true=开启LLM流量生成 / false=关闭
    """
    changed: list[str] = []

    if body.simulate_llm is not None:
        config.set_simulate_llm(body.simulate_llm)
        changed.append(f"simulate_llm→{'内置模式' if body.simulate_llm else '在线API'}")

    if body.evolve_train_threshold is not None:
        try:
            config.set_evolve_train_threshold(body.evolve_train_threshold)
            changed.append(f"evolve_train_threshold→{body.evolve_train_threshold}")
        except ValueError as e:
            return {"code": 400, "data": None, "msg": f"阈值修改失败: {e}"}

    if body.llm_traffic_enabled is not None:
        config.set_llm_traffic_enabled(body.llm_traffic_enabled)
        if body.llm_traffic_enabled and not config.LLM_API_KEY:
            changed.append(f"llm_traffic→开启(警告:未配置API Key,将回退模板)")
        else:
            changed.append(f"llm_traffic→{'开启' if body.llm_traffic_enabled else '关闭'}")

    # LLM Provider 配置热切换 (API Key / Base URL / Model Name / Provider Type)
    llm_changed = []
    if body.llm_api_key is not None:
        llm_changed.append("api_key")
    if body.llm_base_url is not None:
        llm_changed.append("base_url")
    if body.llm_model_name is not None:
        llm_changed.append("model_name")
    if body.llm_provider_type is not None:
        llm_changed.append("provider_type")
    if llm_changed:
        config.set_llm_config(
            api_key=body.llm_api_key,
            base_url=body.llm_base_url,
            model_name=body.llm_model_name,
            provider_type=body.llm_provider_type,
        )
        changed.append(f"llm_config→更新({', '.join(llm_changed)})")

    return {"code": 200, "data": {"changed": changed}, "msg": f"已更新: {', '.join(changed)}" if changed else "无变更"}


# ====== LLM Provider 预置模板切换 ======

@router.get("/llm-presets", summary="获取LLM Provider预置模板")
async def get_llm_presets() -> dict:
    """返回所有预置 LLM Provider 配置模板, 供测试控制台一键切换.

    API Key 脱敏返回 (仅前4后4位), 并标记是否已配置.
    """
    safe_presets = {}
    for name, preset in config.LLM_PROVIDER_PRESETS.items():
        raw_key = preset.get("llm_api_key", "")
        safe_presets[name] = {
            "label": preset["label"],
            "llm_base_url": preset["llm_base_url"],
            "llm_model_name": preset["llm_model_name"],
            "llm_provider_type": preset["llm_provider_type"],
            "llm_api_key_masked": _mask_key(raw_key),
            "llm_api_key_configured": bool(raw_key),
        }
    current = config.get_llm_config()
    current["llm_api_key_masked"] = _mask_key(current.get("llm_api_key", ""))
    return {"code": 200, "data": {
        "presets": safe_presets,
        "current": current,
    }}


class ProviderSwitchRequest(BaseModel):
    """LLM Provider 一键切换请求."""
    provider: str  # local | deepseek | openai | qwen
    api_key: str | None = None  # 可选: 覆盖预置模板中的 api_key

    class Config:
        json_schema_extra = {"example": {"provider": "deepseek", "api_key": "sk-xxx"}}


@router.post("/llm-switch-provider", summary="一键切换LLM Provider")
async def switch_llm_provider(body: ProviderSwitchRequest) -> dict:
    """一键切换 LLM Provider (本地/DeepSeek/OpenAI/千问).

    切换后自动:
      1. 更新 LLM_API_KEY / LLM_BASE_URL / LLM_MODEL_NAME / LLM_PROVIDER_TYPE
      2. 清除认知层 LLM 缓存
      3. 自动切到在线API模式 (simulate_llm=false)
      4. 若请求体传入新 api_key, 持久化到 settings.yaml (重启不丢失)
    """
    preset = config.LLM_PROVIDER_PRESETS.get(body.provider)
    if not preset:
        return {"code": 400, "data": None,
                "msg": f"未知 Provider: {body.provider}, 可选: {list(config.LLM_PROVIDER_PRESETS.keys())}"}

    # api_key 优先使用请求体传入的, 其次预置模板(从 settings.yaml 加载)
    api_key = body.api_key if body.api_key else preset["llm_api_key"]

    # 若用户传入了新 api_key, 持久化到 settings.yaml
    if body.api_key:
        config.save_provider_key(body.provider, body.api_key)

    config.set_llm_config(
        api_key=api_key,
        base_url=preset["llm_base_url"],
        model_name=preset["llm_model_name"],
        provider_type=preset["llm_provider_type"],
    )
    # 自动切换到在线API模式
    config.set_simulate_llm(False)

    return {"code": 200, "data": {
        "provider": body.provider,
        "label": preset["label"],
        "llm_base_url": preset["llm_base_url"],
        "llm_model_name": preset["llm_model_name"],
        "llm_api_key_masked": _mask_key(api_key),
        "simulate_llm": False,
    }, "msg": f"已切换到 {preset['label']}, 模式: 在线API"}


class LLMTestRequest(BaseModel):
    """LLM 连接测试请求."""
    test_prompt: str = "你好, 请回复'LLM连接正常'"

    class Config:
        json_schema_extra = {"example": {"test_prompt": "你好"}}


@router.post("/llm-test", summary="测试LLM连接")
async def test_llm_connection(body: LLMTestRequest) -> dict:
    """测试当前 LLM 配置是否可用 (发送一条简单消息验证连接)."""
    import requests as _req
    _llm_key = config.LLM_API_KEY
    _llm_url = config.LLM_BASE_URL
    _llm_model = config.LLM_MODEL_NAME

    if not _llm_key or not _llm_url:
        return {"code": 400, "data": None, "msg": "LLM_API_KEY 或 LLM_BASE_URL 未配置"}

    try:
        resp = _req.post(
            f"{_llm_url}/chat/completions",
            headers={"Authorization": f"Bearer {_llm_key}", "Content-Type": "application/json"},
            json={
                "model": _llm_model,
                "messages": [{"role": "user", "content": body.test_prompt}],
                "max_tokens": 64,
                "temperature": 0.1,
            },
            timeout=(5, 15),
        )
        data = resp.json()
        if resp.status_code == 200 and "choices" in data:
            reply = data["choices"][0]["message"]["content"]
            return {"code": 200, "data": {
                "status": "ok",
                "model": _llm_model,
                "reply": reply[:200],
                "latency_ms": int(resp.elapsed.total_seconds() * 1000),
            }, "msg": "LLM 连接正常"}
        else:
            return {"code": 502, "data": {"status": "error", "detail": str(data)[:300]},
                    "msg": f"LLM 返回异常: HTTP {resp.status_code}"}
    except Exception as e:
        return {"code": 502, "data": {"status": "error", "detail": str(e)[:300]},
                "msg": f"LLM 连接失败: {e}"}


# ====== 训练日志 ======

@router.get("/training-logs")
async def training_logs(limit: int = 50) -> dict:
    """查询训练日志历史（evolve_training_log 表）."""
    with get_db() as conn:
        rows = conn.execute(
            "SELECT id, trigger_source, status, scheduled_for, "
            "total_sample_count, new_sample_count, sample_max_id, "
            "started_at, finished_at, duration_ms, message "
            "FROM evolve_training_log ORDER BY id DESC LIMIT ?",
            (min(limit, 200),),
        ).fetchall()

    logs = []
    for r in rows:
        logs.append({
            "id": r["id"],
            "source": r["trigger_source"],
            "status": r["status"],
            "scheduled_for": r["scheduled_for"] or "",
            "total_samples": r["total_sample_count"],
            "new_samples": r["new_sample_count"],
            "sample_max_id": r["sample_max_id"],
            "started_at": r["started_at"],
            "finished_at": r["finished_at"] or "",
            "duration_ms": r["duration_ms"] or 0,
            "message": r["message"],
        })

    # 统计汇总
    stats = {"success": 0, "failed": 0, "skipped": 0, "running": 0}
    total_duration = 0
    for log in logs:
        if log["status"] in stats:
            stats[log["status"]] += 1
        if log["status"] == "success" and log["duration_ms"]:
            total_duration += log["duration_ms"]

    return {"code": 200, "data": {
        "logs": logs,
        "total": len(logs),
        "stats": stats,
        "avg_duration_ms": round(total_duration / stats["success"], 1) if stats["success"] else 0,
    }}


# ====== 危险操作 ======

@router.post("/reset-samples", summary="清空样本库(危险)",
             description="清空进化样本库和训练日志。需confirm=true确认。\n\n**错误码**: 200=已清空, 400=未确认")
async def reset_samples(body: ResetRequest) -> dict:
    """清空进化样本库（危险操作，需 confirm=true）."""
    if not body.confirm:
        return {"code": 400, "data": None, "msg": "需要 confirm=true 才能执行清空"}

    with get_db() as conn:
        count = conn.execute("SELECT count(*) FROM evolve_sample").fetchone()[0]
        conn.execute("DELETE FROM evolve_sample")
        conn.execute("DELETE FROM evolve_training_log")
        conn.commit()

    return {"code": 200, "data": {"deleted_samples": count}, "msg": f"已清空 {count} 条样本及训练日志"}


@router.post("/reset-model", summary="删除模型文件(危险)",
             description="删除进化模型文件(detect_model.pkl/vec.pkl)。需confirm=true确认。\n\n**错误码**: 200=已删除, 400=未确认")
async def reset_model(body: ResetRequest) -> dict:
    """删除进化模型文件（危险操作，需 confirm=true）."""
    if not body.confirm:
        return {"code": 400, "data": None, "msg": "需要 confirm=true 才能执行删除"}

    deleted = []
    for fname in ("detect_model.pkl", "vec.pkl"):
        fpath = os.path.join(MODEL_PATH, fname)
        if os.path.exists(fpath):
            os.remove(fpath)
            deleted.append(fname)

    return {"code": 200, "data": {"deleted_files": deleted}, "msg": f"已删除模型文件: {', '.join(deleted)}" if deleted else "无模型文件可删"}


# ====== 日志清理 ======

@router.get("/log-stats", summary="查看各表数据量",
            description="返回所有可清理表的数据量和总大小，用于评估清理前后的效果。")
async def log_stats() -> dict:
    """查看各日志表的记录数."""
    result = {}
    total = 0
    with get_db() as conn:
        for table, label in CLEARABLE_TABLES.items():
            try:
                count = conn.execute(f"SELECT count(*) FROM {table}").fetchone()[0]
            except Exception:
                count = 0
            result[table] = {"label": label, "count": count}
            total += count
    return {"code": 200, "data": {"tables": result, "total": total}}


@router.post("/clear-logs", summary="清除指定日志(危险)",
             description="按表清除指定类型的日志数据。需confirm=true确认。\n\n**错误码**: 200=已清除, 400=未确认或目标无效")
async def clear_logs(body: ClearLogsRequest) -> dict:
    """清除指定类型的日志数据."""
    if not body.confirm:
        return {"code": 400, "data": None, "msg": "需要 confirm=true 才能执行清除"}

    invalid = [t for t in body.targets if t not in CLEARABLE_TABLES]
    if invalid:
        return {"code": 400, "data": None, "msg": f"未知的日志类型: {', '.join(invalid)}"}

    deleted = {}
    with get_db() as conn:
        for table in body.targets:
            try:
                count = conn.execute(f"SELECT count(*) FROM {table}").fetchone()[0]
                conn.execute(f"DELETE FROM {table}")
                deleted[table] = {"label": CLEARABLE_TABLES[table], "count": count}
            except Exception as e:
                deleted[table] = {"label": CLEARABLE_TABLES[table], "error": str(e)}
        conn.commit()

    total_deleted = sum(d.get("count", 0) for d in deleted.values())
    return {"code": 200, "data": {"deleted": deleted, "total": total_deleted},
            "msg": f"已清除 {total_deleted} 条记录"}
