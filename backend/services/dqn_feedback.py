"""DQN 在线反馈服务 - 连接执行层与强化学习.

DQN-进化闭环融合的关键枢纽:
  执行层处置完成 → 本服务计算奖励 → 存储经验 → 触发在线回放 → DQN 模型持续优化

数据流:
  execute_result → compute_reward → build_experience → dqn_agent.online_update
                                                    ↓
  evolve.add_sample (进化模型同步学习) ←─────── 共享执行结果
"""
import os
import logging
import threading
from datetime import datetime

import numpy as np

from backend.core.config import MODEL_PATH
from backend.core.database import get_db

_LOGGER = logging.getLogger(__name__)
RL_MODEL_PATH = os.path.join(MODEL_PATH, "dqn_model.pth")

# 在线经验回放触发阈值: 积累 N 条经验后触发一次批量回放
ONLINE_REPLAY_THRESHOLD = 10
# 在线经验计数器
_online_exp_count = 0
_online_lock = threading.Lock()
# 已加载的 DQN agent 单例 (用于在线更新)
_online_dqn_agent = None


def _get_online_dqn_agent():
    """获取用于在线更新的 DQN agent 单例.

    与 decision.py 中的 _try_load_dqn 不同:
    - decision.py 的 agent 用于推理 (epsilon=0, eval 模式)
    - 本处的 agent 用于在线训练 (epsilon 衰减, train 模式)

    当模型文件不存在时, 创建全新 agent 从零开始在线学习,
    确保 DQN-进化闭环在未预训练时也能正常运转.

    Returns:
        DQNAgent 实例或 None (PyTorch 不可用时).
    """
    global _online_dqn_agent
    if _online_dqn_agent is not None:
        return _online_dqn_agent
    try:
        from ai.rl.dqn_agent import DQNAgent, HAS_TORCH
        if not HAS_TORCH:
            _LOGGER.warning("[dqn-feedback] PyTorch 不可用, DQN 在线学习禁用")
            return None

        if os.path.exists(RL_MODEL_PATH):
            # 加载已有模型, 但恢复 epsilon 以支持在线探索
            import torch
            checkpoint = torch.load(RL_MODEL_PATH, weights_only=False)
            agent = DQNAgent(
                state_dim=checkpoint["state_dim"],
                action_dim=checkpoint["action_dim"],
                epsilon=0.15,  # 在线探索率, 低于训练初始值但非零
                epsilon_min=0.02,
                epsilon_decay=0.999,
            )
            agent.model.load_state_dict(checkpoint["model_state"])
            _LOGGER.info("[dqn-feedback] DQN 在线更新 agent 已加载 (从已有模型)")
        else:
            # 模型不存在: 创建全新 agent, 从零开始在线学习
            agent = DQNAgent(
                state_dim=4,
                action_dim=4,
                epsilon=0.3,  # 较高探索率, 鼓励新 agent 尝试不同动作
                epsilon_min=0.02,
                epsilon_decay=0.998,
            )
            _LOGGER.info("[dqn-feedback] DQN 在线更新 agent 已创建 (全新模型, 从零学习)")

        # 切换到训练模式
        agent.model.train()
        _online_dqn_agent = agent
        return agent
    except Exception as exc:
        _LOGGER.warning("[dqn-feedback] DQN 在线 agent 加载失败: %s", exc)
        return None


def build_state_vector(level: str, event_type: str,
                       src_ip_reputation: float = 0.5,
                       asset_value: float = 0.5) -> np.ndarray:
    """构建 DQN 状态向量.

    状态 (4 维): [威胁等级(1-3), 攻击类型(0-3), 源IP信誉(0-1), 目标资产价值(0-1)]

    Args:
        level: 风险等级.
        event_type: 事件类型.
        src_ip_reputation: 源 IP 信誉分 (0=恶意, 1=可信), 默认 0.5.
        asset_value: 目标资产价值 (0=低, 1=高), 默认 0.5.

    Returns:
        4 维 float32 状态向量.
    """
    risk_map = {"高危": 3, "中危": 2, "低危": 1}
    risk = risk_map.get(level, 2)

    # 攻击类型映射 (与 environment.py / decision.py 对齐)
    # 未知事件使用独立索引 4, 避免与暴力破解(0)碰撞导致状态向量错误
    evt_map = {
        "暴力破解": 0, "密码喷射": 0, "凭证窃取": 0,
        "端口扫描": 1, "漏洞扫描": 1, "服务探测": 1, "网络拓扑发现": 1,
        "恶意外联": 2, "C2通信": 2, "DNS隧道": 2, "代理通道": 2,
        "异常登录": 3, "横向移动": 3, "RDP会话劫持": 3,
        "未知事件": 4,  # 零日威胁独立索引, 与 decision._ATTACK_TYPE_IDX 对齐
    }
    evt_idx = evt_map.get(event_type, 4)  # 未知类型统一用索引 4

    return np.array([risk, evt_idx, src_ip_reputation, asset_value],
                    dtype=np.float32)


def feed_dqn(
    level: str,
    event_type: str,
    action_name: str,
    success: bool,
    threat_eliminated: bool = False,
    false_positive: bool = False,
    src_ip_reputation: float = 0.5,
    asset_value: float = 0.5,
) -> float | None:
    """将执行结果反馈给 DQN 进行在线学习.

    DQN-进化闭环核心: 执行层每次处置后调用此方法,
    将 (s, a, r, s') 经验存入 DQN 经验池并触发回放训练.

    Args:
        level: 风险等级.
        event_type: 事件类型.
        action_name: 执行的处置动作名称.
        success: 执行是否成功.
        threat_eliminated: 威胁是否被消除.
        false_positive: 是否为误报.
        src_ip_reputation: 源 IP 信誉分.
        asset_value: 目标资产价值.

    Returns:
        本次在线回放的 loss 值, 未触发回放时返回 None.
    """
    global _online_exp_count

    from ai.rl.reward import compute_reward_from_execution, action_to_dqn_index

    agent = _get_online_dqn_agent()
    if agent is None:
        return None

    # 1. 构建状态向量
    state = build_state_vector(level, event_type, src_ip_reputation, asset_value)

    # 2. 计算奖励
    reward = compute_reward_from_execution(
        level, action_name, success, threat_eliminated, false_positive
    )

    # 3. 构建动作索引
    action_idx = action_to_dqn_index(action_name)

    # 4. next_state: 处置后状态 (单步决策, next_state ≈ state 但风险降低)
    next_state = state.copy()
    if success and threat_eliminated:
        next_state[0] = max(1, next_state[0] - 2)  # 威胁降级
    elif success:
        next_state[0] = max(1, next_state[0] - 1)  # 部分降级

    # 5. 存储经验并触发回放
    loss = agent.online_update(state, action_idx, reward, next_state,
                               done=threat_eliminated)

    # 6. 计数器: 积累一定经验后保存模型
    with _online_lock:
        _online_exp_count += 1
        should_save = _online_exp_count >= ONLINE_REPLAY_THRESHOLD
        if should_save:
            _online_exp_count = 0

    if should_save:
        try:
            agent.save_online(RL_MODEL_PATH)
            _LOGGER.info("[dqn-feedback] DQN 模型已在线保存 (reward=%.2f, loss=%s)",
                        reward, f"{loss:.4f}" if loss else "N/A")
        except Exception as exc:
            _LOGGER.warning("[dqn-feedback] DQN 模型在线保存失败: %s", exc)

    # 7. 记录到数据库 (供审计追踪)
    try:
        _record_dqn_experience(level, event_type, action_name, reward,
                               success, threat_eliminated, false_positive)
    except Exception:
        pass  # 审计记录失败不影响主流程

    return loss


def _record_dqn_experience(level: str, event_type: str, action_name: str,
                            reward: float, success: bool,
                            threat_eliminated: bool, false_positive: bool) -> None:
    """记录 DQN 在线经验到数据库, 供审计追踪."""
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with get_db() as conn:
        conn.execute(
            "INSERT INTO dqn_experience_log"
            "(event_type, risk_level, action, reward, success, "
            "threat_eliminated, false_positive, create_time) "
            "VALUES (?,?,?,?,?,?,?,?)",
            (event_type, level, action_name, round(reward, 4),
             int(success), int(threat_eliminated), int(false_positive), now_str),
        )
        conn.commit()


def inject_evolve_samples_to_dqn(max_samples: int = 200) -> dict:
    """将进化模型积累的样本注入 DQN 经验池.

    进化模型 → DQN 策略注入:
      从 evolve_sample 表读取历史决策案例,
      转化为 (state, action, reward, next_state, done) 四元组,
      填充 DQN 经验池, 加速在线学习收敛.

    应在进化模型增量训练完成后调用此函数.

    Args:
        max_samples: 最大注入样本数.

    Returns:
        {injected, losses, avg_loss} 注入结果统计.
    """
    agent = _get_online_dqn_agent()
    if agent is None:
        return {"injected": 0, "losses": [], "avg_loss": None}

    # 从 evolve_sample 表读取样本
    with get_db() as conn:
        rows = conn.execute(
            "SELECT sample_content, sample_label FROM evolve_sample "
            "WHERE sample_label NOT IN ('噪声', '非有效案例') "
            "ORDER BY id DESC LIMIT ?",
            (max_samples,),
        ).fetchall()

    if not rows:
        return {"injected": 0, "losses": [], "avg_loss": None}

    # 解析样本: content 格式为 "事件类型 | 攻击描述 | 风险等级"
    samples = []
    for row in rows:
        content = row["sample_content"] or ""
        label = row["sample_label"] or ""
        parts = [p.strip() for p in content.split("|")]
        event_type = parts[0] if len(parts) > 0 else ""
        level = parts[2] if len(parts) > 2 else "中危"
        samples.append((event_type, label, level))

    # 注入 DQN 经验池
    losses = agent.inject_policy_from_samples(samples)

    # 保存注入后的模型
    if losses:
        try:
            agent.save_online(RL_MODEL_PATH)
        except Exception as exc:
            _LOGGER.warning("[dqn-feedback] 策略注入后模型保存失败: %s", exc)

    avg_loss = sum(losses) / len(losses) if losses else None
    _LOGGER.info("[dqn-feedback] 进化样本注入 DQN: %d 条, %d 轮回放, avg_loss=%s",
                 len(samples), len(losses),
                 f"{avg_loss:.4f}" if avg_loss else "N/A")

    return {
        "injected": len(samples),
        "losses": losses,
        "avg_loss": round(avg_loss, 4) if avg_loss else None,
    }
