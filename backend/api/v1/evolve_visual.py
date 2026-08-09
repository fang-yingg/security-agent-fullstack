"""进化模型训练曲线可视化接口 - 训练历史与指标变化曲线."""
from fastapi import APIRouter

from backend.services.evolve import get_training_history

router = APIRouter(prefix="/api/v1/evolve", tags=["进化模型可视化"])


@router.get("/train-history")
async def evolve_train_history():
    """返回进化模型训练历史数据, 用于前端绘制准确率/F1/样本数变化曲线.

    每条记录包含: 时间戳、训练样本数、测试集大小、准确率、F1、标签数.
    """
    history = get_training_history(limit=200)
    return {
        "code": 200,
        "msg": "ok",
        "data": {
            "history": history,
            "count": len(history),
        },
    }


@router.get("/metrics-summary")
async def evolve_metrics_summary():
    """返回最新一次训练的指标摘要 + 历史最佳指标.

    用于前端顶部 KPI 卡片展示.
    """
    history = get_training_history(limit=200)
    if not history:
        return {"code": 200, "msg": "ok", "data": {
            "latest": None,
            "best_accuracy": None,
            "best_f1": None,
            "total_trainings": 0,
        }}

    latest = history[-1]
    best_acc = max(history, key=lambda r: r.get("accuracy", 0))
    best_f1 = max(history, key=lambda r: r.get("f1_score", 0))
    return {"code": 200, "msg": "ok", "data": {
        "latest": latest,
        "best_accuracy": best_acc,
        "best_f1": best_f1,
        "total_trainings": len(history),
    }}
