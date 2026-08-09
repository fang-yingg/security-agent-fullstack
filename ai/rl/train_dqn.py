"""D2: DQN 仿真训练脚本 — 生成数据 → 训练 → 验证 → 保存.

训练目标:
  - 3 级风险 × 5 种攻击类型 (含未知事件) → 学习最优动作匹配奖励矩阵
  - 高危=封禁IP(0), 中危=限流监控(2), 低危=仅记录(3)
  - 高危未知威胁必须封禁(0)/隔离(1), 禁止限流监控(2)
  - 5000 episodes, 准确率 ≥ 75%
"""
import os
import sys
import random
import numpy as np

# 确保项目根目录在 sys.path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))

from ai.rl.dqn_agent import DQNAgent, HAS_TORCH
from ai.rl.environment import SecurityEnv
from ai.rl.reward import REWARD_MATRIX, get_reward


# ── 最优动作表 (来自奖励矩阵) ──
# 威胁等级 → argmax(奖励) → 最优动作索引
OPTIMAL_ACTION = {
    1: int(np.argmax(REWARD_MATRIX[1])),  # 低危 → 仅记录(3)
    2: int(np.argmax(REWARD_MATRIX[2])),  # 中危 → 限流监控(2)
    3: int(np.argmax(REWARD_MATRIX[3])),  # 高危 → 封禁IP(0)
}

# 未知事件在攻击类型索引中的位置 (与 environment.py 对齐)
UNKNOWN_ATK_IDX = 4


def generate_training_data(n_samples: int = 5000) -> list:
    """D2-1: 生成仿真训练数据.

    数据构成:
      - 80% 随机采样: 3 级风险 × 5 种攻击 × 随机 ip_reputation 和 asset_value
      - 20% 未知威胁定向样本: 攻击类型=未知事件(idx=4), 高危占比高,
        使用最优动作 (高危→封禁/隔离, 中危→限流, 低危→记录),
        确保模型学会零日威胁的正确处置策略.

    Returns:
        [(state, action, reward, next_state, done), ...]
    """
    env = SecurityEnv()
    data = []

    # === 80% 随机采样数据 ===
    n_random = int(n_samples * 0.8)
    for _ in range(n_random):
        state = env.reset()
        action = random.randint(0, 3)
        next_state, reward, done, info = env.step(action)
        data.append((state, action, reward, next_state, done))

    # === 20% 未知威胁定向样本 (确保模型学会零日威胁处置) ===
    # 未知事件状态: threat_level=3(高危)/2(中危), attack_type=4(未知)
    # 高危未知威胁正确动作: 封禁IP(0) 或 隔离主机(1), 禁止限流监控(2)
    n_unknown = n_samples - n_random
    for _ in range(n_unknown):
        # 未知威胁以高危为主 (70%), 中危次之 (30%), 不允许低危 (零日威胁不应降级)
        risk = 3 if random.random() < 0.7 else 2
        rep = round(random.uniform(0.1, 1.0), 2)
        asset = round(random.uniform(0.3, 1.0), 2)
        state = np.array([risk, UNKNOWN_ATK_IDX, rep, asset], dtype=np.float32)
        # 使用最优动作 (基于奖励矩阵), 高危→封禁(0), 中危→限流(2)
        optimal = OPTIMAL_ACTION[risk]
        # 高危未知威胁: 在封禁(0)和隔离(1)之间随机选择 (均为正向奖励)
        if risk == 3:
            action = random.choice([0, 1]) if random.random() < 0.5 else optimal
        else:
            action = optimal
        reward = get_reward(risk, action)
        next_state = state.copy()
        data.append((state, action, reward, next_state, True))

    return data


def print_q_table(agent: DQNAgent) -> None:
    """打印 DQN 模型对所有 (风险等级, 攻击类型) 组合的 Q 值表."""
    if not HAS_TORCH or agent.model is None:
        print("[Q-Table] PyTorch 不可用, 跳过")
        return
    import torch
    attack_names = ["暴力破解", "端口扫描", "恶意外联", "异常登录", "未知事件"]
    action_names = ["封禁IP", "隔离主机", "限流监控", "仅记录"]
    print("\n" + "=" * 80)
    print("DQN Q 值表 (state=[risk, atk_type, 0.5, 0.5])")
    print("=" * 80)
    print(f"{'风险':<6}{'攻击类型':<12}{'封禁IP':>10}{'隔离主机':>10}{'限流监控':>10}{'仅记录':>10}{'最优':>8}")
    print("-" * 80)
    for risk in [1, 2, 3]:
        for atk in range(5):
            state = torch.tensor([risk, atk, 0.5, 0.5], dtype=torch.float32)
            with torch.no_grad():
                q = agent.model(state.unsqueeze(0)).squeeze(0).tolist()
            best = int(np.argmax(q))
            risk_label = {1: "低危", 2: "中危", 3: "高危"}[risk]
            q_str = "".join(f"{v:>10.3f}" for v in q)
            print(f"{risk_label:<6}{attack_names[atk]:<12}{q_str}{action_names[best]:>8}")
    print("=" * 80)


def pre_train_with_data(agent: DQNAgent, data: list, batch_size: int = 64) -> list:
    """用预生成数据做经验回放训练, 加速收敛."""
    losses = []
    for state, action, reward, next_state, done in data:
        agent.remember(state, action, reward, next_state, done)
    # 多轮 replay
    for _ in range(300):
        loss = agent.replay(batch_size)
        if loss is not None:
            losses.append(loss)
    return losses


def train(episodes: int = 5000):
    """D2-2: 训练 DQN 模型."""
    if not HAS_TORCH:
        print("[D2] PyTorch 不可用, 终止训练")
        return None

    # ── 超参数 (优化收敛) ──
    agent = DQNAgent(
        state_dim=4, action_dim=4,
        lr=0.0005,            # 稍低学习率, 稳定收敛
        gamma=0.95,
        epsilon=1.0,
        epsilon_min=0.02,
        epsilon_decay=0.998,  # 更慢衰减, 充分探索
        memory_size=5000,     # 更大缓冲区
    )

    # ── D2-1: 预生成训练数据 ──
    print(f"[D2-1] 生成 5000 条仿真训练数据...")
    train_data = generate_training_data(5000)

    # 验证分布 (含未知威胁占比统计)
    risk_counts = {1: 0, 2: 0, 3: 0}
    atk_counts = {0: 0, 1: 0, 2: 0, 3: 0, 4: 0}
    for state, _, _, _, _ in train_data:
        risk_counts[int(state[0])] += 1
        atk_counts[int(state[1])] += 1
    unknown_ratio = atk_counts.get(4, 0) / len(train_data)
    print(f"[D2-1] 风险分布: {risk_counts}")
    print(f"[D2-1] 攻击类型分布: {atk_counts}")
    print(f"[D2-1] 未知威胁样本占比: {unknown_ratio:.1%} (要求≥20%)")

    # ── 预训练: 用数据填满经验池 ──
    print(f"[D2-2] 预训练 (填经验池 + 300 轮 replay)...")
    pre_train_with_data(agent, train_data, batch_size=64)

    # ── 在线训练: 5000 episodes ──
    print(f"[D2-2] 开始在线训练 {episodes} episodes...")
    env = SecurityEnv()
    all_losses = []

    for ep in range(episodes):
        state = env.reset()
        action = agent.act(state)
        next_state, reward, done, info = env.step(action)
        agent.remember(state, action, reward, next_state, done)
        loss = agent.replay(batch_size=32)
        if loss is not None:
            all_losses.append(loss)

        if (ep + 1) % 500 == 0:
            acc = evaluate_agent(agent, n_tests=100)
            recent_loss = np.mean(all_losses[-100:]) if all_losses else 0
            print(f"  Episode {ep + 1}/{episodes}, "
                  f"epsilon={agent.epsilon:.4f}, "
                  f"loss={recent_loss:.4f}, "
                  f"accuracy={acc:.2%}")

    print(f"\n[D2-2] 训练完成, {len(all_losses)} 步, 最终 epsilon={agent.epsilon:.4f}")
    # 保存 loss 曲线数据供 main() 输出
    agent._last_losses = all_losses
    return agent


def evaluate_agent(agent: DQNAgent, n_tests: int = 100) -> float:
    """D2-3: 验证准确率.

    生成 n_tests 个测试状态, 对比 DQN 动作 vs 奖励矩阵最优动作.
    """
    import torch
    env = SecurityEnv()
    correct = 0
    for _ in range(n_tests):
        state = env.reset()
        risk = int(state[0])
        optimal_act = OPTIMAL_ACTION[risk]

        # 推理时不探索 (epsilon=0 临时)
        saved_eps = agent.epsilon
        agent.epsilon = 0.0
        dqn_act = agent.act(state)
        agent.epsilon = saved_eps

        if dqn_act == optimal_act:
            correct += 1

    return correct / n_tests


def per_risk_accuracy(agent: DQNAgent, n_per_risk: int = 50) -> dict:
    """分风险等级的准确率."""
    import torch
    env = SecurityEnv()
    results = {}
    for risk_level, risk_val in [("低危", 1), ("中危", 2), ("高危", 3)]:
        correct = 0
        for _ in range(n_per_risk):
            state = env.reset()
            state[0] = risk_val
            optimal = OPTIMAL_ACTION[risk_val]
            saved_eps = agent.epsilon
            agent.epsilon = 0.0
            act = agent.act(state)
            agent.epsilon = saved_eps
            if act == optimal:
                correct += 1
        results[risk_level] = correct / n_per_risk
    return results


def save_and_verify(agent: DQNAgent, path: str = "model/dqn_model.pth") -> None:
    """D2-4: 保存模型并验证加载."""
    os.makedirs(os.path.dirname(path), exist_ok=True)
    agent.save(path)

    # 验证加载
    loaded = DQNAgent.load(path)
    if loaded is None:
        raise RuntimeError(f"DQN 模型加载失败: {path}")

    # 对比推理结果
    import torch
    env = SecurityEnv()
    matches = 0
    for _ in range(50):
        state = env.reset()
        state_t = torch.tensor(state, dtype=torch.float32)
        with torch.no_grad():
            act1 = int(torch.argmax(agent.model(state_t.unsqueeze(0))).item())
            act2 = int(torch.argmax(loaded.model(state_t.unsqueeze(0))).item())
        if act1 == act2:
            matches += 1

    print(f"[D2-4] 模型保存: {path}")
    print(f"[D2-4] 加载验证: 50 次推理, {matches}/50 一致")


def main():
    root = os.path.join(os.path.dirname(__file__), "..", "..")
    model_path = os.path.join(root, "model", "dqn_model.pth")
    sys.path.insert(0, root)

    # === 删除旧模型, 避免加载历史权重干扰重新训练 ===
    if os.path.exists(model_path):
        os.remove(model_path)
        print(f"[D2-0] 已删除旧模型: {model_path}")

    # 训练
    agent = train(episodes=5000)
    if agent is None:
        return

    # 验证
    acc = evaluate_agent(agent, n_tests=200)
    per_risk = per_risk_accuracy(agent, n_per_risk=100)
    print(f"\n[D2-3] 综合准确率: {acc:.2%} (200 测试)")
    for level, a in per_risk.items():
        status = "✓" if a >= 0.75 else "✗"
        print(f"  {level}: {a:.2%} {status}")
    print(f"  验收: {'PASS' if acc >= 0.75 else 'FAIL'} (>= 75%)")

    # === 输出 Q 值表 (用于验证未知威胁处置策略) ===
    print_q_table(agent)

    # === 输出 loss 曲线数据 (保存到文件供可视化) ===
    loss_curve_path = os.path.join(root, "model", "dqn_loss_curve.json")
    try:
        import json
        with open(loss_curve_path, "w", encoding="utf-8") as f:
            json.dump({"losses": agent._last_losses if hasattr(agent, "_last_losses") else []}, f)
        print(f"[D2-5] loss 曲线已保存: {loss_curve_path}")
    except Exception as e:
        print(f"[D2-5] loss 曲线保存失败: {e}")

    # 保存
    save_and_verify(agent, model_path)
    return agent


if __name__ == "__main__":
    main()
