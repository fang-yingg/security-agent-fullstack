"""奖励函数 - DQN 训练 + 在线反馈.

DQN-进化闭环融合核心:
  离线训练阶段使用 REWARD_MATRIX 启发式奖励
  在线运行阶段使用 compute_reward_from_execution 从真实执行结果计算奖励
  两者共同驱动 DQN 经验回放, 实现"越用越准"的自主迭代.

状态 (4 维): [威胁等级(1-3), 攻击类型(0-4), 源IP信誉(0-1), 目标资产价值(0-1)]
  - 攻击类型 0-3 为已知类型, 4 为未知事件 (零日威胁独立索引, 避免与已知类型碰撞)
动作 (4 种): 0=封禁IP, 1=隔离主机, 2=限流监控, 3=仅记录
"""
# 状态: [威胁等级, 攻击类型, 源IP信誉, 目标资产价值]
# 动作: 0=封禁IP, 1=隔离主机, 2=限流监控, 3=仅记录

# 奖励矩阵: reward[威胁等级][动作] → 奖励值
# 设计原则: 高危重阻断, 中危重监控, 低危重观测, 误伤重惩罚
REWARD_MATRIX = {
    # 高危威胁(3): 必须主动阻断, 不处置重罚
    #   封禁IP(0)=10  : 高危攻击源立即封禁, 阻断后续攻击, 最优
    #   隔离主机(1)=8  : 受害主机隔离, 防止横向扩散, 次优
    #   限流/巡检(2)=2: 被动响应, 高危威胁下不够积极, 低奖励
    #   仅记录(3)=-10 : 高危威胁不处置=失职, 重罚
    3: [10, 8, 2, -10],

    # 中危威胁(2): 监控类动作最优, 避免过度处置
    #   封禁IP(0)=5  : 中危封禁可接受但可能误伤, 中等奖励
    #   隔离主机(1)=5: 中危隔离可接受, 中等奖励
    #   限流/巡检(2)=10: 限流监控+漏洞巡检, 收集更多信息再决策, 最优
    #   仅记录(3)=0  : 中危仅记录偏被动, 零奖励
    2: [5, 5, 10, 0],

    # 低危威胁(1): 观测为主, 过度处置惩罚
    #   封禁IP(0)=-5  : 低危封禁=误伤正常业务, 惩罚
    #   隔离主机(1)=-10: 低危隔离=严重误伤, 重罚
    #   限流/巡检(2)=0 : 低危限流可接受, 零奖励
    #   仅记录(3)=10  : 低危仅记录+持续观测, 最优
    1: [-5, -10, 0, 10],
}

# 动作名称 (与 environment.py ACTION_NAMES 对齐)
ACTION_NAMES = ["封禁IP", "隔离主机", "限流监控", "仅记录"]

# 处置动作 → DQN 动作索引的语义映射
# 用于从真实处置动作反推 DQN 动作空间
# 注: "漏洞一键巡检"映射到索引2(限流监控), 因巡检属于监控类被动响应动作,
#     与限流同属"收集信息+持续观察"语义, 归入同一动作空间维度
ACTION_TO_INDEX = {
    "封禁攻击源IP": 0, "阻断恶意域名": 0, "流量清洗引流": 0,
    "隔离受害主机": 1, "隔离恶意文件": 1, "下线受害服务器": 1,
    "终止恶意进程": 1,
    "临时黑名单限流": 2, "持续监控行为": 2, "蜜罐诱捕引流": 2,
    "更新WAF规则": 2, "告警通知安全团队": 2,
    "锁定可疑账号": 1, "重置用户会话": 1,
    "漏洞一键巡检": 2,  # 巡检=被动监控类, 与限流同属索引2
    "仅记录告警, 持续观测": 3,
}


def get_reward(risk_score: int, action: int) -> float:
    """根据风险等级和动作计算奖励."""
    row = REWARD_MATRIX.get(risk_score, REWARD_MATRIX[1])
    return float(row[action % len(row)])


def get_reward_detail(risk_score: int, action: int) -> str:
    """获取奖励的解释文本."""
    reward = get_reward(risk_score, action)
    return f"{ACTION_NAMES[action]}: {reward:+.0f}"


def action_to_dqn_index(action_name: str) -> int:
    """将真实处置动作映射为 DQN 动作索引.

    Args:
        action_name: 执行层的处置动作名称.

    Returns:
        DQN 动作索引 (0-3), 默认降级为 2 (限流监控).
    """
    for key, idx in ACTION_TO_INDEX.items():
        if key in action_name:
            return idx
    return 2  # 默认: 限流监控


def compute_reward_from_execution(
    level: str,
    action_name: str,
    success: bool,
    threat_eliminated: bool = False,
    false_positive: bool = False,
) -> float:
    """从真实执行结果计算 DQN 在线奖励.

    奖励设计原则:
      1. 成功处置 (threat_eliminated) → 正奖励, 越高危奖励越高
      2. 处置失败 → 负奖励
      3. 误报 (false_positive) → 重罚, 鼓励精准决策
      4. 仅执行成功但威胁未消除 → 小幅正奖励

    Args:
        level: 风险等级 ("高危"/"中危"/"低危").
        action_name: 执行的处置动作名称.
        success: 执行是否成功.
        threat_eliminated: 威胁是否被消除 (可选, 默认 False).
        false_positive: 是否为误报 (可选, 默认 False).

    Returns:
        浮点奖励值.
    """
    risk_map = {"高危": 3, "中危": 2, "低危": 1}
    risk = risk_map.get(level, 2)
    action_idx = action_to_dqn_index(action_name)

    # 误报重罚: 鼓励 DQN 学会区分真实威胁与误报
    if false_positive:
        return -8.0 - risk * 2.0

    # 基础奖励: 从启发式矩阵取值
    base_reward = get_reward(risk, action_idx)

    if not success:
        # 执行失败: 基础奖励的负值 + 惩罚
        return -abs(base_reward) - 3.0

    # 执行成功但威胁未消除: 小幅正奖励
    if not threat_eliminated:
        return base_reward * 0.3

    # 完全成功: 基础奖励 + 额外成功率奖励
    bonus = risk * 1.5  # 越高危, 成功处置的额外奖励越大
    return base_reward + bonus