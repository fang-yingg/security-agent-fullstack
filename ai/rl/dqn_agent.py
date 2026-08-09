"""DQN 智能体 - 2 层 MLP + 经验回放 + ε-greedy."""
import os
import random
from collections import deque

import numpy as np

# PyTorch 可选: 不可用时降级为随机策略
try:
    import torch
    import torch.nn as nn
    import torch.optim as optim
    HAS_TORCH = True
except ImportError:
    HAS_TORCH = False


if HAS_TORCH:
    class DQNNetwork(nn.Module):
        """DQN 网络: 2 层 MLP (4→64→64→4)."""

        def __init__(self, state_dim: int = 4, action_dim: int = 4):
            super().__init__()
            self.net = nn.Sequential(
                nn.Linear(state_dim, 64),
                nn.ReLU(),
                nn.Linear(64, 64),
                nn.ReLU(),
                nn.Linear(64, action_dim),
            )

        def forward(self, x):
            return self.net(x)
else:
    DQNNetwork = None


class DQNAgent:
    """DQN 智能体: 训练 + 推理 + 保存/加载."""

    def __init__(self, state_dim: int = 4, action_dim: int = 4,
                 lr: float = 0.001, gamma: float = 0.95,
                 epsilon: float = 1.0, epsilon_min: float = 0.01,
                 epsilon_decay: float = 0.995, memory_size: int = 2000):
        self.state_dim = state_dim
        self.action_dim = action_dim
        self.gamma = gamma
        self.epsilon = epsilon
        self.epsilon_min = epsilon_min
        self.epsilon_decay = epsilon_decay
        self.memory = deque(maxlen=memory_size)

        if HAS_TORCH:
            self.model = DQNNetwork(state_dim, action_dim)
            self.optimizer = optim.Adam(self.model.parameters(), lr=lr)
            self.criterion = nn.MSELoss()
        else:
            self.model = None
            print("[DQN] PyTorch 不可用, 使用随机策略")

    def act(self, state) -> int:
        """ε-greedy 选择动作."""
        if not HAS_TORCH or self.model is None:
            return random.randint(0, self.action_dim - 1)

        if random.random() < self.epsilon:
            return random.randint(0, self.action_dim - 1)

        if not isinstance(state, torch.Tensor):
            state = torch.tensor(state, dtype=torch.float32)
        with torch.no_grad():
            q_values = self.model(state.unsqueeze(0))
        return int(torch.argmax(q_values).item())

    def act_with_q(self, state) -> tuple[int, float]:
        """以确定性策略选择动作并返回归一化 Q 置信度.

        Args:
            state: 四维安全状态向量.

        Returns:
            最优动作索引及其 softmax Q 置信度.
        """
        if not HAS_TORCH or self.model is None:
            return random.randint(0, self.action_dim - 1), 0.0
        if not isinstance(state, torch.Tensor):
            state = torch.tensor(state, dtype=torch.float32)
        with torch.no_grad():
            q_values = self.model(state.unsqueeze(0)).squeeze(0)
            action = int(torch.argmax(q_values).item())
            confidence = float(torch.softmax(q_values, dim=0)[action].item())
        return action, confidence

    def remember(self, state, action: int, reward: float, next_state, done: bool):
        """存储经验."""
        self.memory.append((state, action, reward, next_state, done))

    def replay(self, batch_size: int = 32):
        """经验回放训练."""
        if not HAS_TORCH or self.model is None or len(self.memory) < batch_size:
            return None

        batch = random.sample(self.memory, batch_size)
        states = torch.stack([self._to_tensor(s) for s, a, r, ns, d in batch])
        next_states = torch.stack([self._to_tensor(ns) for s, a, r, ns, d in batch])
        actions = torch.tensor([a for s, a, r, ns, d in batch], dtype=torch.long)
        rewards = torch.tensor([r for s, a, r, ns, d in batch], dtype=torch.float32)
        dones = torch.tensor([d for s, a, r, ns, d in batch], dtype=torch.float32)

        q_values = self.model(states).gather(1, actions.unsqueeze(1)).squeeze()
        with torch.no_grad():
            next_q = self.model(next_states).max(1)[0]
        target = rewards + self.gamma * next_q * (1 - dones)

        loss = self.criterion(q_values, target)
        self.optimizer.zero_grad()
        loss.backward()
        self.optimizer.step()

        if self.epsilon > self.epsilon_min:
            self.epsilon *= self.epsilon_decay

        return float(loss.item())

    def train_episodes(self, episodes: int = 1000, batch_size: int = 32) -> list:
        """训练指定轮数."""
        from ai.rl.environment import SecurityEnv
        env = SecurityEnv()
        losses = []

        for ep in range(episodes):
            state = env.reset()
            done = False
            ep_losses = []

            while not done:
                action = self.act(state)
                next_state, reward, done, info = env.step(action)
                self.remember(state, action, reward, next_state, done)
                loss = self.replay(batch_size)
                if loss is not None:
                    ep_losses.append(loss)
                state = next_state

            if ep_losses:
                losses.append(np.mean(ep_losses))
            if (ep + 1) % 200 == 0:
                avg_loss = np.mean(ep_losses[-50:]) if ep_losses else 0
                print(f"[DQN] Episode {ep + 1}/{episodes}, epsilon={self.epsilon:.3f}, avg_loss={avg_loss:.4f}")

        return losses

    def save(self, path: str):
        """保存模型."""
        if HAS_TORCH and self.model is not None:
            torch.save({
                "model_state": self.model.state_dict(),
                "epsilon": self.epsilon,
                "state_dim": self.state_dim,
                "action_dim": self.action_dim,
            }, path)
            print(f"[DQN] 模型已保存: {path}")

    @classmethod
    def load(cls, path: str) -> "DQNAgent | None":
        """加载模型并返回用于确定性推理的智能体.

        Args:
            path: 模型检查点路径.

        Returns:
            模型存在且 PyTorch 可用时返回智能体, 否则返回 None.
        """
        if not HAS_TORCH:
            print("[DQN] PyTorch 不可用, 无法加载模型")
            return None
        if not os.path.exists(path):
            print(f"[DQN] 模型文件不存在: {path}")
            return None
        checkpoint = torch.load(path, weights_only=False)
        agent = cls(
            state_dim=checkpoint["state_dim"],
            action_dim=checkpoint["action_dim"],
            epsilon=0.0,
        )
        agent.model.load_state_dict(checkpoint["model_state"])
        agent.model.eval()
        print(f"[DQN] 模型已加载: {path}")
        return agent

    def online_update(self, state, action: int, reward: float,
                      next_state, done: bool, batch_size: int = 32) -> float | None:
        """在线经验回放: 存储真实经验并立即微调模型.

        DQN-进化闭环核心接口: 每次真实处置后调用此方法,
        将 (s, a, r, s') 存入经验池并触发一次回放训练,
        实现 DQN 从真实运营数据中持续学习.

        Args:
            state: 处置前的安全状态向量.
            action: 实际执行的 DQN 动作索引.
            reward: 从执行结果计算的奖励值.
            next_state: 处置后的安全状态向量.
            done: 威胁是否已终结.
            batch_size: 经验回放批量大小.

        Returns:
            本次回放的 loss 值, 经验不足时返回 None.
        """
        self.remember(state, action, reward, next_state, done)
        loss = self.replay(batch_size)
        if loss is not None:
            # 在线更新后降低 epsilon, 逐步从探索转向利用
            if self.epsilon > self.epsilon_min:
                self.epsilon = max(self.epsilon_min, self.epsilon * 0.999)
        return loss

    def save_online(self, path: str) -> None:
        """保存在线微调后的模型 (覆盖原模型文件).

        Args:
            path: 模型保存路径.
        """
        self.save(path)

    def inject_policy_from_samples(self, samples: list[tuple],
                                    batch_size: int = 32) -> list[float]:
        """从进化模型积累的决策案例注入 DQN 经验池.

        进化模型 → DQN 策略注入桥接:
          进化模型积累了大量 (事件特征, 处置动作) 样本,
          将其转化为 (state, action, reward, next_state, done) 四元组,
          填充 DQN 经验池, 加速在线学习收敛.

        Args:
            samples: 进化样本列表, 每项为 (event_type, action_name, level).
            batch_size: 回放批量大小.

        Returns:
            每轮回放的 loss 列表.
        """
        from ai.rl.reward import action_to_dqn_index, get_reward

        losses = []
        risk_map = {"高危": 3, "中危": 2, "低危": 1}
        evt_map = {"暴力破解": 0, "端口扫描": 1, "恶意外联": 2, "异常登录": 3}

        for event_type, action_name, level in samples:
            risk = risk_map.get(level, 2)
            action_idx = action_to_dqn_index(action_name)
            reward = get_reward(risk, action_idx)
            # 构造状态向量: [威胁等级, 攻击类型, 源IP信誉, 目标资产价值]
            evt_idx = evt_map.get(event_type, 0)
            state = np.array([risk, evt_idx, 0.5, 0.5], dtype=np.float32)
            next_state = state.copy()  # 单步决策, next_state ≈ state
            self.remember(state, action_idx, reward, next_state, True)

        # 批量回放训练
        for _ in range(min(len(samples) // batch_size + 1, 10)):
            loss = self.replay(batch_size)
            if loss is not None:
                losses.append(loss)
        return losses

    def _to_tensor(self, arr):
        if isinstance(arr, torch.Tensor):
            return arr.float()
        return torch.tensor(arr, dtype=torch.float32)


def train_and_save(episodes: int = 1000, save_path: str = "model/dqn_model.pth"):
    """训练 DQN 并保存模型."""
    if not HAS_TORCH:
        print("[DQN] PyTorch 不可用, 跳过训练")
        return None
    agent = DQNAgent()
    agent.train_episodes(episodes)
    os.makedirs(os.path.dirname(save_path), exist_ok=True)
    agent.save(save_path)
    return agent


if __name__ == "__main__":
    train_and_save()
