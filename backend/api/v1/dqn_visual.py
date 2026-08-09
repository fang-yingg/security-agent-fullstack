"""DQN 决策过程可视化接口 - Q值/经验池/奖励历史.

为比赛演示和答辩提供 DQN 决策过程的可视化数据支持.
"""
import os
from fastapi import APIRouter

from backend.core.config import MODEL_PATH
from backend.core.database import get_db

router = APIRouter(prefix="/api/v1/dqn", tags=["DQN可视化"])

# DQN 动作名称 (与 ai/rl/reward.py ACTION_TO_INDEX 对齐)
ACTION_NAMES = ["封禁IP", "隔离主机", "限流监控/巡检", "仅记录"]


@router.get("/q-values")
async def dqn_q_values():
    """返回当前 DQN 模型对典型状态的 Q 值分布.

    遍历 3 种典型威胁等级 × 2 种已知/未知状态, 共 6 个典型场景,
    返回每个场景下 4 个动作的 Q 值, 用于前端柱状图对比.
    """
    try:
        from ai.rl.dqn_agent import DQNAgent, HAS_TORCH
    except Exception as exc:
        return {"code": 500, "msg": f"DQN 模块加载失败: {exc}", "data": None}

    if not HAS_TORCH:
        return {"code": 200, "msg": "PyTorch 不可用, 返回空数据",
                "data": {"scenes": [], "action_names": ACTION_NAMES}}

    model_path = os.path.join(MODEL_PATH, "dqn_model.pth")
    if not os.path.exists(model_path):
        return {"code": 200, "msg": "DQN 模型未训练, 返回空数据",
                "data": {"scenes": [], "action_names": ACTION_NAMES}}

    try:
        import torch
        agent = DQNAgent.load(model_path)
        if agent is None or agent.model is None:
            return {"code": 200, "msg": "DQN 模型加载失败",
                    "data": {"scenes": [], "action_names": ACTION_NAMES}}

        # 6 个典型场景: (label, state_vector)
        # state = [threat_level(1-3), attack_type(0-4, 4=未知), src_ip_reputation, asset_value]
        scenes_def = [
            ("高危-暴力破解", [3, 0, 0.3, 0.8]),
            ("高危-未知威胁", [3, 4, 0.5, 0.8]),
            ("中危-端口扫描", [2, 1, 0.5, 0.5]),
            ("中危-未知事件", [2, 4, 0.5, 0.5]),
            ("低危-服务探测", [1, 1, 0.7, 0.3]),
            ("低危-未知事件", [1, 4, 0.7, 0.3]),
        ]
        scenes = []
        with torch.no_grad():
            for label, state_vec in scenes_def:
                state = torch.tensor(state_vec, dtype=torch.float32).unsqueeze(0)
                q = agent.model(state).squeeze(0).tolist()
                scenes.append({
                    "label": label,
                    "state": state_vec,
                    "q_values": [round(float(v), 4) for v in q],
                    "best_action_idx": int(max(range(len(q)), key=lambda i: q[i])),
                    "best_action_name": ACTION_NAMES[int(max(range(len(q)), key=lambda i: q[i]))],
                })
        return {"code": 200, "msg": "ok",
                "data": {"scenes": scenes, "action_names": ACTION_NAMES}}
    except Exception as exc:
        return {"code": 500, "msg": f"Q 值计算失败: {exc}", "data": None}


@router.get("/experience-stats")
async def dqn_experience_stats():
    """返回 DQN 经验池统计: 经验总数、回放次数、平均 loss、动作分布."""
    memory_size = 0
    online_exp_count = 0
    try:
        from backend.services import dqn_feedback
        agent = dqn_feedback._get_online_dqn_agent()
        if agent and hasattr(agent, "memory"):
            memory_size = len(agent.memory)
        online_exp_count = getattr(dqn_feedback, "_online_exp_count", 0)
    except Exception:
        pass

    # 从数据库查询经验统计
    total_exp = 0
    success_count = 0
    avg_reward = 0.0
    action_dist = []
    recent_reward_values = []
    with get_db() as conn:
        try:
            total_exp = conn.execute(
                "SELECT COUNT(*) FROM dqn_experience_log"
            ).fetchone()[0]
            success_count = conn.execute(
                "SELECT COUNT(*) FROM dqn_experience_log WHERE success=1"
            ).fetchone()[0]
            avg_reward_row = conn.execute(
                "SELECT COALESCE(AVG(reward), 0) FROM dqn_experience_log"
            ).fetchone()
            avg_reward = float(avg_reward_row[0]) if avg_reward_row else 0.0

            # 动作分布
            action_rows = conn.execute(
                "SELECT action, COUNT(*) as cnt FROM dqn_experience_log "
                "GROUP BY action ORDER BY cnt DESC"
            ).fetchall()
            action_dist = [{"action": r["action"], "count": r["cnt"]}
                           for r in action_rows]

            # 最近 100 条奖励 (旧→新顺序, 便于前端绘制曲线)
            recent_rows = conn.execute(
                "SELECT reward FROM dqn_experience_log "
                "ORDER BY id DESC LIMIT 100"
            ).fetchall()
            recent_reward_values = [float(r["reward"]) for r in reversed(recent_rows)]
        except Exception:
            pass

    return {"code": 200, "msg": "ok", "data": {
        "memory_size": memory_size,
        "total_experiences": total_exp,
        "success_count": success_count,
        "success_rate": round(success_count / total_exp, 4) if total_exp > 0 else 0.0,
        "avg_reward": round(avg_reward, 4),
        "action_distribution": action_dist,
        "online_exp_count_since_save": online_exp_count,
        "recent_rewards": recent_reward_values,
    }}


@router.get("/reward-history")
async def dqn_reward_history():
    """返回最近 100 次 DQN 奖励记录, 用于前端奖励曲线图."""
    with get_db() as conn:
        try:
            rows = conn.execute(
                "SELECT id, event_type, risk_level, action, reward, success, "
                "threat_eliminated, create_time "
                "FROM dqn_experience_log ORDER BY id DESC LIMIT 100"
            ).fetchall()
        except Exception:
            rows = []

    # 反转为时间正序 (旧→新), 便于前端绘制曲线
    history = []
    for r in reversed(rows):
        history.append({
            "id": int(r["id"]),
            "event_type": r["event_type"] or "",
            "risk_level": r["risk_level"] or "",
            "action": r["action"] or "",
            "reward": round(float(r["reward"]), 4),
            "success": bool(r["success"]),
            "threat_eliminated": bool(r["threat_eliminated"]),
            "create_time": r["create_time"] or "",
        })
    return {"code": 200, "msg": "ok", "data": {"history": history, "count": len(history)}}
