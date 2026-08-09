"""安全仿真环境 - DQN 训练用 Gym 风格环境."""
import random
import numpy as np


class SecurityEnv:
    """安全决策仿真环境.
    状态 (4 维): [威胁等级(1-3), 攻击类型(0-4), 源IP信誉(0-1), 目标资产价值(0-1)]
    动作 (4 种): 0=封禁IP, 1=隔离主机, 2=限流监控, 3=仅记录
    攻击类型 0-3 为已知类型, 4 为未知事件 (零日威胁)
    """

    ACTION_NAMES = ["封禁IP", "隔离主机", "限流监控", "仅记录"]
    ATTACK_TYPES = ["暴力破解", "端口扫描", "恶意外联", "异常登录", "未知事件"]

    def __init__(self):
        self.state = np.zeros(4, dtype=np.float32)
        self.done = False

    def reset(self):
        """重置环境, 生成随机攻击事件."""
        risk = random.randint(1, 3)
        # 0-4: 包含未知事件索引, 未知事件占比约 20%
        atk_idx = random.randint(0, 4)
        # 未知事件默认中危 (零日威胁不应降级)
        if atk_idx == 4 and risk == 1:
            risk = 2
        rep = round(random.uniform(0.1, 1.0), 2)
        asset = round(random.uniform(0.1, 1.0), 2)
        self.state = np.array([risk, atk_idx, rep, asset], dtype=np.float32)
        self.done = False
        return self.state

    def step(self, action: int):
        """执行动作, 返回 (next_state, reward, done, info)."""
        from ai.rl.reward import get_reward
        risk = int(self.state[0])
        reward = get_reward(risk, action)
        self.done = True
        info = {
            "risk": risk,
            "attack_type": self.ATTACK_TYPES[int(self.state[1])],
            "action": self.ACTION_NAMES[action],
            "reward": reward,
        }
        return self.state, reward, self.done, info

    @property
    def state_dim(self) -> int:
        return 4

    @property
    def action_dim(self) -> int:
        return 4