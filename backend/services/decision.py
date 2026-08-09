"""决策层服务 - 浅层规则 + 深层 LLM 推理 + 强化学习 分层决策.

分层机制:
  浅层: 规则引擎快速处置已知威胁 (策略表匹配)
  深层: LLM 推理未知威胁策略 + DQN 学习最优动作
  兜底: 进化模型从历史样本学习
"""
import os
import json
from datetime import datetime

from backend.core import config
from backend.core.config import DB_PATH, MODEL_PATH, DECISION_MODE, LLM_API_KEY, LLM_BASE_URL, LLM_MODEL_NAME
from backend.core.database import get_db

# === 风险等级 → 数值 ===
LEVEL_SCORE = {"高危": 3, "中危": 2, "低危": 1}

# === 处置动作库 (覆盖实际安全运营场景) ===
ACTION_LIB = {
    3: [
        "封禁攻击源IP", "隔离受害主机", "漏洞一键巡检", "告警通知安全团队",
        "阻断恶意域名", "锁定可疑账号", "终止恶意进程", "隔离恶意文件",
        "流量清洗引流", "下线受害服务器",
    ],
    2: [
        "临时黑名单限流", "持续监控行为", "告警通知安全团队",
        "重置用户会话", "更新WAF规则", "蜜罐诱捕引流",
    ],
    1: ["仅记录告警, 持续观测", "持续监控行为", "告警通知安全团队"],
}

# === 浅层策略表 (已知威胁快速匹配) ===
LIGHTWEIGHT_POLICY = {
    "高危": {
        # 网络层攻击
        "暴力破解": "封禁攻击源IP", "密码喷射": "封禁攻击源IP",
        "DDoS攻击": "流量清洗引流", "C2通信": "阻断恶意域名",
        "DNS隧道": "阻断恶意域名", "恶意外联": "阻断恶意域名",
        # 主机层攻击
        "漏洞利用": "漏洞一键巡检", "命令注入": "终止恶意进程",
        "权限提升": "终止恶意进程", "横向移动": "隔离受害主机",
        # Web应用攻击
        "SQL注入":  "更新WAF规则", "XSS": "更新WAF规则",
        # 恶意软件
        "恶意脚本": "终止恶意进程", "WebShell": "隔离恶意文件",
        "后门植入": "隔离恶意文件", "勒索软件": "隔离恶意文件",
        # 数据安全
        "数据外传": "隔离受害主机", "钓鱼邮件": "告警通知安全团队",
        "凭证窃取": "重置用户会话",
        # 严重故障
        "default": "漏洞一键巡检",
        # 未知高危威胁 → 隔离阻断
        "未知事件": "隔离受害主机",
    },
    "中危": {
        "端口扫描": "蜜罐诱捕引流", "漏洞扫描": "蜜罐诱捕引流",
        "异常登录": "锁定可疑账号", "计划任务": "持续监控行为",
        "日志清除": "持续监控行为",
        "未知事件": "持续监控行为",
        "default": "持续监控行为",
    },
    "低危": {
        "服务探测": "仅记录告警, 持续观测",
        "未知事件": "持续监控行为",
        "default": "仅记录告警, 持续观测",
    },
}

# === DQN 模型路径 ===
RL_MODEL_PATH = os.path.join(MODEL_PATH, "dqn_model.pth")
_dqn_agent = None

# === 静态攻击类型编码 (DQN 状态向量用) ===
# 已知类型 0-3, 未知事件 4 (独立索引, 避免与暴力破解碰撞)
# 5+ 为动态扩展 (由 rule_feedback.extend_attack_type_idx 注册)
_ATTACK_TYPE_IDX_MAP = {
    "暴力破解": 0, "端口扫描": 1, "恶意外联": 2, "异常登录": 3,
    "未知事件": 4,
    # 其他已知类型归入相近类别
    "密码喷射": 0, "凭证窃取": 0, "SQL注入": 0, "命令注入": 0,
    "XSS": 0, "WebShell": 0, "漏洞利用": 0, "后门植入": 0,
    "恶意脚本": 0, "C2通信": 2, "DNS隧道": 2, "横向移动": 2,
    "钓鱼邮件": 3, "权限提升": 0, "数据外传": 2,
}


def _try_load_dqn() -> object | None:
    """尝试加载 DQN 模型."""
    global _dqn_agent
    if _dqn_agent is not None:
        return _dqn_agent
    try:
        from ai.rl.dqn_agent import DQNAgent
        if os.path.exists(RL_MODEL_PATH):
            agent = DQNAgent.load(RL_MODEL_PATH)
            print("[decision] DQN 模型已加载")
        else:
            agent = None
        _dqn_agent = agent
        return agent
    except Exception as exc:
        print(f"[decision] DQN 模型加载失败: {exc}")
        return None


def _lightweight_decision(event_type: str, level: str) -> tuple[str, bool]:
    """浅层: 查策略表, 返回 (动作, 是否命中)."""
    level_policy = LIGHTWEIGHT_POLICY.get(level, LIGHTWEIGHT_POLICY["中危"])
    action = level_policy.get(event_type)
    if action:
        return action, True  # 命中策略表
    return level_policy["default"], False  # 未命中, 走深层


def _deep_llm_decision(event_type: str, level: str, src_ip: str, dst_ip: str,
                       attack_desc: str, atck_code: str, candidate_actions: list[str]) -> dict:
    """深层: LLM 推理未知威胁的处置策略.

    当浅层策略表未命中(即 event_type 不在已知策略表中)时,
    调用 LLM 根据攻击链描述和候选动作进行推理, 生成最优处置方案.

    Args:
        event_type: 事件类型
        level: 风险等级
        src_ip: 攻击源 IP
        dst_ip: 目标 IP
        attack_desc: LLM 认知层输出的攻击链描述
        atck_code: ATT&CK 技术编号
        candidate_actions: 候选动作列表

    Returns:
        {action, reasoning, confidence}
    """
    if config.SIMULATE_LLM or not LLM_API_KEY:
        return _simulate_deep_decision(event_type, level, candidate_actions)

    prompt = (
        f"你是一个网络安全防御智能体, 当前面临以下安全威胁, 请做出最优处置决策。\n\n"
        f"=== 威胁信息 ===\n"
        f"事件类型: {event_type}\n"
        f"威胁等级: {level}\n"
        f"ATT&CK 技术: {atck_code}\n"
        f"攻击源 IP: {src_ip}\n"
        f"目标主机: {dst_ip}\n"
        f"攻击链描述: {attack_desc}\n\n"
        f"=== 可用处置动作 ===\n"
        + "\n".join(f"- {a}" for a in candidate_actions)
        + "\n\n"
        f"请以 JSON 格式回复, 包含三个字段:\n"
        f'{{"action": "选择的处置动作", "reasoning": "选择理由(50字内)", "confidence": 0.0~1.0}}\n'
        f"只输出 JSON, 不要其他内容。"
    )

    try:
        import requests
        resp = requests.post(
            f"{LLM_BASE_URL}/chat/completions",
            headers={
                "Authorization": f"Bearer {LLM_API_KEY}",
                "Content-Type": "application/json",
            },
            json={
                "model": LLM_MODEL_NAME,
                "messages": [{"role": "user", "content": prompt}],
                "temperature": 0.3,
                "max_tokens": 512,
            },
            timeout=180,  # 本地微调模型 CPU 推理, 需要较长超时
        )
        content = resp.json()["choices"][0]["message"]["content"]
        # 提取 JSON
        content = content.strip()
        if content.startswith("```"):
            content = content.split("\n", 1)[1].rsplit("\n", 1)[0]
        result = json.loads(content)
        return {
            "action": result.get("action", candidate_actions[0]),
            "reasoning": result.get("reasoning", "LLM 推理"),
            "confidence": float(result.get("confidence", 0.7)),
        }
    except Exception as e:
        print(f"[decision] LLM 深层推理失败, 降级仿真: {e}")
        return _simulate_deep_decision(event_type, level, candidate_actions)


def _simulate_deep_decision(event_type: str, level: str,
                            candidate_actions: list[str]) -> dict:
    """仿真深层决策: 基于风险等级和事件类型的启发式推理."""
    # 高危未知威胁 → 优先隔离
    if level == "高危":
        if "隔离受害主机" in candidate_actions:
            return {"action": "隔离受害主机", "reasoning": "高危未知威胁, 优先隔离阻断, 防止扩散", "confidence": 0.85}
        if "封禁攻击源IP" in candidate_actions:
            return {"action": "封禁攻击源IP", "reasoning": "高危攻击源, 立即封禁阻断", "confidence": 0.80}
    # 中危未知威胁 → 优先限流监控
    if "临时黑名单限流" in candidate_actions:
        return {"action": "临时黑名单限流", "reasoning": "中危未知威胁, 限流+监控收集更多信息", "confidence": 0.75}
    if "持续监控行为" in candidate_actions:
        return {"action": "持续监控行为", "reasoning": "中危未知威胁, 持续监控分析行为模式", "confidence": 0.70}
    # 低危 → 仅记录
    return {"action": candidate_actions[-1], "reasoning": "低危未知威胁, 仅记录观测", "confidence": 0.90}


def _dqn_decision(score: int, event_type: str, candidate_actions: list[str]) -> tuple[str, str]:
    """DQN 强化学习决策.

    DQN 动作空间: [封禁IP, 隔离主机, 限流监控, 仅记录]
    映射到候选动作列表时按语义匹配，找不到则用取模降级。
    攻击类型编码: 0-3 为已知类型, 4 为未知事件 (零日威胁独立索引),
    5+ 为动态扩展类型 (由 rule_feedback.extend_attack_type_idx 注册)。
    """
    import random as _random
    evt_idx = _get_attack_type_idx(event_type)  # 静态+动态编码统一查询
    try:
        import torch
    except ImportError:
        return candidate_actions[_random.randint(0, len(candidate_actions) - 1)], "DQN(随机)"
    state = torch.tensor([score, evt_idx, 0.5, 0.5], dtype=torch.float32)
    agent = _try_load_dqn()
    if agent is None:
        return candidate_actions[_random.randint(0, len(candidate_actions) - 1)], "DQN(随机)"
    from ai.rl.dqn_agent import DQNAgent
    if not isinstance(agent, DQNAgent):
        action_idx = agent.act(state)
        return candidate_actions[action_idx % len(candidate_actions)], "DQN"
    action_idx, q_confidence = agent.act_with_q(state)
    # DQN 动作 → 候选动作语义映射
    # 0=封禁IP → 封禁攻击源IP
    # 1=隔离主机 → 隔离受害主机
    # 2=限流监控 → 临时黑名单限流 / 持续监控行为
    # 3=仅记录 → 仅记录告警
    dqn_action_semantics = ["封禁", "隔离", "限流", "监控"]
    semantic = dqn_action_semantics[action_idx % 4]
    # 在候选动作中查找语义匹配
    for cand in candidate_actions:
        if semantic in cand:
            return cand, f"DQN: q={q_confidence:.2f}"
    # 降级：取模映射
    return (
        candidate_actions[action_idx % len(candidate_actions)],
        f"DQN: q={q_confidence:.2f}",
    )


def _evolved_decision(event_type: str, attack_desc: str, level: str) -> tuple[str, float]:
    """进化模型决策."""
    try:
        from backend.services.evolve import predict_action
        action, confidence = predict_action(event_type, attack_desc, level)
        return action, confidence
    except Exception:
        return None, 0.0


# === 动态攻击类型编码扩展 (零日威胁闭环) ===
# 静态映射: 已知类型 0-4 (4=未知事件)
# 动态扩展: 新事件类型使用 5+ 的索引, 由 rule_feedback.add_dynamic_rule() 调用
_DYNAMIC_ATTACK_TYPE_IDX: dict[str, int] = {}
_NEXT_ATTACK_TYPE_IDX = 5  # 5 起为动态分配, 避免与静态 0-4 冲突


def extend_attack_type_idx(event_type: str) -> None:
    """动态扩展攻击类型编码, 供 DQN 状态向量使用.

    零日威胁闭环: 当 rule_feedback 创建新规则时调用,
    将新事件类型加入动态编码表, 避免 DQN 状态向量碰撞.

    Args:
        event_type: 新的事件类型名称.
    """
    global _NEXT_ATTACK_TYPE_IDX
    if event_type in _ATTACK_TYPE_IDX_MAP or event_type in _DYNAMIC_ATTACK_TYPE_IDX:
        return
    _DYNAMIC_ATTACK_TYPE_IDX[event_type] = _NEXT_ATTACK_TYPE_IDX
    _NEXT_ATTACK_TYPE_IDX += 1


def _get_attack_type_idx(event_type: str) -> int:
    """获取事件类型的 DQN 编码 (静态 + 动态).

    Args:
        event_type: 事件类型名称.

    Returns:
        编码索引 (0-N).
    """
    # 1. 查静态映射
    if event_type in _ATTACK_TYPE_IDX_MAP:
        return _ATTACK_TYPE_IDX_MAP[event_type]
    # 2. 查动态映射
    if event_type in _DYNAMIC_ATTACK_TYPE_IDX:
        return _DYNAMIC_ATTACK_TYPE_IDX[event_type]
    # 3. 未知类型统一用索引 4
    return 4


def _parse_dqn_confidence(dqn_mode: str) -> float:
    """从 DQN 返回的策略信息中解析 Q 置信度.

    Args:
        dqn_mode: DQN 决策返回的字符串, 格式如 "DQN: q=0.64".

    Returns:
        置信度浮点值 (0.0-1.0).
    """
    try:
        if "q=" in dqn_mode:
            q_str = dqn_mode.split("q=")[-1].strip()
            return float(q_str)
    except (ValueError, IndexError):
        pass
    return 0.5  # 默认中等置信度


def make_decision(
    attack_id: int, src_ip: str, level: str, event_type: str,
    attack_desc: str = "", atck_code: str = "", dst_ip: str = "",
) -> dict:
    """分层自主决策 - 四通道并行评估, 最优通道胜出.

    决策流程:
      1. 浅层: 策略表查表 → 快速匹配已知威胁 (毫秒级)
      2. 深层: LLM 推理 → 分析未知威胁并生成策略 (秒级, 浅层未命中时触发)
      3. 进化: 历史样本模型 → 从过往案例学习最优动作 (置信度 >= 0.6 时采纳)
      4. DQN: 强化学习 → 探索最优长期策略 (DECISION_MODE=dqn 时启用)
      5. 兜底: 策略表默认值

    关键改进: 浅层命中时仍会咨询进化模型, 若进化模型置信度更高则采纳进化建议.

    Args:
        attack_id: 告警 ID
        src_ip: 攻击源 IP
        level: 风险等级
        event_type: 事件类型
        dst_ip: 目标 IP
        attack_desc: 认知层攻击链描述
        atck_code: ATT&CK 技术编号

    Returns:
        {decision_id, action, src_ip, policy_info}
    """
    candidates, score = get_risk_actions(level)
    final_act = None
    policy_info = ""
    final_layer = "fallback"

    # ── 审计追踪标记 ──
    shallow_hit = False
    deep_used = False
    dqn_used = False
    evolved_used = False

    # === 0. 正常流量短路: 跳过所有深层通道, 避免误入 LLM/DQN 路径 ===
    if event_type == "正常":
        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        with get_db() as conn:
            cur = conn.execute(
                "INSERT INTO decision_record(attack_id, risk_level, suggest_action, policy_info, create_time) "
                "VALUES (?,?,?,?,?)",
                (attack_id, level, "仅记录告警, 持续观测",
                 f"正常流量基线 (level={level}, evt=正常)", now),
            )
            try:
                conn.execute(
                    "INSERT INTO decision_audit(attack_id, src_ip, event_type, risk_level, "
                    "shallow_hit, deep_used, dqn_used, evolved_used, final_layer, final_action, create_time) "
                    "VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                    (attack_id, src_ip, event_type, level, 1, 0, 0, 0,
                     "shallow", "仅记录告警, 持续观测", now),
                )
            except Exception:
                pass
            conn.commit()
            return {
                "decision_id": cur.lastrowid,
                "action": "仅记录告警, 持续观测",
                "src_ip": src_ip,
                "policy_info": f"正常流量基线 (level={level}, evt=正常)",
            }

    # === 1. 浅层: 策略表查表 (已知威胁, 始终执行) ===
    rule_action, hit = _lightweight_decision(event_type, level)
    shallow_hit = hit

    # === 2. 进化模型: 始终尝试, 从历史学习 ===
    evo_action = None
    evo_conf = 0.0
    if attack_desc:
        evo_action, evo_conf = _evolved_decision(event_type, attack_desc, level)

    # === 3. 深层 LLM: 未知威胁时触发 (策略表未命中) ===
    deep_action = None
    deep_conf = 0.0
    if not hit and attack_desc:
        deep_used = True
        deep = _deep_llm_decision(
            event_type, level, src_ip, dst_ip, attack_desc, atck_code, candidates
        )
        if deep["action"] in candidates:
            deep_action = deep["action"]
            deep_conf = deep["confidence"]

    # === 4. DQN: 始终参与决策 (模型存在时, 与浅层/深层并行评估) ===
    # 改进: DQN 不再仅在浅层未命中时参与, 而是始终并行运行
    # DQN 从进化模型获取增量训练数据, 应作为核心决策通道
    dqn_action = None
    dqn_mode = ""
    if os.path.exists(RL_MODEL_PATH):
        dqn_used = True
        dqn_action, dqn_mode = _dqn_decision(score, event_type, candidates)

    # === 5. 决策仲裁: 四通道并行评估, 置信度加权仲裁 ===
    # 改进: 不再串行 elif (导致 DQN 几乎不被选中),
    #       改为并行收集所有通道结果, 按置信度+优先级加权仲裁.
    #
    # 仲裁规则:
    #   a) 浅层命中且进化模型置信度 < 0.75 → 采纳浅层 (快速已知威胁处置)
    #   b) 浅层命中且进化模型置信度 >= 0.75 且建议不同 → 采纳进化 (在线学习覆盖)
    #   c) 浅层未命中: 在深层LLM/DQN/进化中选置信度最高者
    #   d) DQN 置信度 >= 0.7 时可覆盖 LLM (强化学习策略优于启发式)
    #   e) 所有通道均无有效输出 → 兜底
    candidates_set = set(candidates)
    if hit and rule_action in candidates_set:
        # === 高危未知威胁特殊处理: 零日威胁/未知高危威胁必须优先隔离阻断, 防止扩散 ===
        # 业务约束: 高危+未知事件时浅层策略"隔离受害主机"为最终处置,
        #           禁止 DQN/进化模型覆盖, 避免错误选择"漏洞一键巡检"等被动动作.
        # 中危/低危未知威胁仍走正常 DQN 覆盖逻辑, 不受此约束影响.
        force_shallow_high_risk_unknown = (level == "高危" and event_type == "未知事件")

        # 浅层命中: 评估是否被进化模型或 DQN 覆盖
        # 收集所有并行通道结果, 按置信度仲裁
        if force_shallow_high_risk_unknown:
            # 高危未知威胁: 强制使用浅层隔离策略, 提升置信度确保胜出, 禁止 DQN 覆盖
            channel_results = [
                ("shallow", rule_action, 0.99,
                 f"高危未知威胁强制隔离阻断 (零日威胁优先, evt={event_type}, 禁止DQN覆盖, 防止扩散)")
            ]
        else:
            channel_results = [
                ("shallow", rule_action, 0.65, f"浅层规则 (level={level}, evt={event_type})")
            ]
            if evo_action and evo_conf >= 0.75 and evo_action in candidates_set and evo_action != rule_action:
                channel_results.append(("evolved", evo_action, evo_conf, f"进化模型覆盖浅层 (confidence={evo_conf:.2f}, 浅层建议={rule_action})"))
            if dqn_action and dqn_action in candidates_set:
                dqn_conf = _parse_dqn_confidence(dqn_mode)
                if dqn_conf >= 0.75 and dqn_action != rule_action:
                    channel_results.append(("dqn", dqn_action, dqn_conf, f"DQN覆盖浅层 (q={dqn_conf:.2f}, 浅层建议={rule_action})"))
                elif dqn_action == rule_action:
                    # DQN 与浅层一致, 增强置信度
                    channel_results[0] = ("shallow", rule_action, 0.65 + dqn_conf * 0.2,
                                          f"浅层规则+DQN一致 (level={level}, evt={event_type}, DQN q={dqn_conf:.2f})")

        # 选置信度最高的通道
        best = max(channel_results, key=lambda r: r[2])
        final_act = best[1]
        final_layer = best[0]
        policy_info = best[3]
        if best[0] == "evolved":
            evolved_used = True
        elif best[0] == "dqn":
            pass  # dqn_used 已在上面设置
    elif not hit:
        # 浅层未命中: 并行收集深层通道结果, 置信度仲裁
        channel_results = []
        if deep_action and deep_action in candidates_set:
            channel_results.append(("deep", deep_action, deep_conf, f"深层LLM推理 (confidence={deep_conf:.2f})"))
        if dqn_action and dqn_action in candidates_set:
            # DQN 置信度从 Q 值 softmax 获取
            dqn_conf = _parse_dqn_confidence(dqn_mode)
            channel_results.append(("dqn", dqn_action, dqn_conf, dqn_mode))
        if evo_action and evo_conf >= 0.6 and evo_action in candidates_set:
            channel_results.append(("evolved", evo_action, evo_conf, f"进化模型 (confidence={evo_conf:.2f})"))

        if channel_results:
            # 按置信度排序, 选最高者
            # DQN 置信度 >= 0.7 时优先 (强化学习策略已验证有效)
            dqn_result = next((r for r in channel_results if r[0] == "dqn" and r[2] >= 0.7), None)
            if dqn_result:
                final_act = dqn_result[1]
                final_layer = "dqn"
                policy_info = dqn_result[3]
            else:
                best = max(channel_results, key=lambda r: r[2])
                final_act = best[1]
                final_layer = best[0]
                policy_info = best[3]
                if best[0] == "evolved":
                    evolved_used = True
        else:
            final_act = rule_action if rule_action in candidates_set else candidates[0]
            final_layer = "fallback"
            policy_info = f"兜底策略 (level={level}, evt={event_type})"
    else:
        final_act = rule_action if rule_action in candidates_set else candidates[0]
        final_layer = "fallback"
        policy_info = f"兜底策略 (level={level}, evt={event_type})"

    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with get_db() as conn:
        # 写入决策记录
        cur = conn.execute(
            "INSERT INTO decision_record(attack_id, risk_level, suggest_action, policy_info, create_time) "
            "VALUES (?,?,?,?,?)",
            (attack_id, level, final_act, policy_info, now),
        )
        # 写入审计记录 (表不存在时降级，不阻塞决策)
        try:
            conn.execute(
                "INSERT INTO decision_audit(attack_id, src_ip, event_type, risk_level, "
                "shallow_hit, deep_used, dqn_used, evolved_used, final_layer, final_action, create_time) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                (attack_id, src_ip, event_type, level,
                 int(shallow_hit), int(deep_used), int(dqn_used), int(evolved_used),
                 final_layer, final_act, now),
            )
        except Exception:
            pass  # 审计表不存在时降级，不影响决策主流程
        conn.commit()
        return {
            "decision_id": cur.lastrowid,
            "action": final_act,
            "src_ip": src_ip,
            "policy_info": policy_info,
        }


def get_risk_actions(level: str) -> tuple:
    """根据风险等级获取候选动作列表和评分."""
    score = LEVEL_SCORE.get(level, 1)
    return ACTION_LIB[score], score


def get_decision_list(
    page: int = 1, page_size: int = 50
) -> list[dict[str, object]]:
    """获取决策记录列表，支持分页.

    联查 decision_audit 表, 返回 DQN/进化模型等结构化决策依据.

    Args:
        page: 从 1 开始的页码。
        page_size: 每页记录数。

    Returns:
        包含派生撤销状态和审计字段的决策记录列表。
    """
    offset = (page - 1) * page_size
    with get_db() as conn:
        has_snapshot_table = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' "
            "AND name='firewall_rule_snapshot'"
        ).fetchone() is not None
        status_sql = (
            "CASE WHEN (SELECT s.status FROM firewall_rule_snapshot s "
            "WHERE s.decision_id=d.id ORDER BY s.attempt_no DESC, s.id DESC LIMIT 1) "
            "= 'rolled_back' THEN '已撤销' ELSE '未撤销' END"
            if has_snapshot_table else "'未撤销'"
        )
        # 检查 decision_audit 表是否存在
        has_audit = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='decision_audit'"
        ).fetchone() is not None

        if has_audit:
            rows = conn.execute(
                "SELECT d.id, c.src_ip, d.risk_level, d.suggest_action, "
                f"d.policy_info, d.create_time, {status_sql} AS status, "
                "a.final_layer, a.dqn_used, a.evolved_used, a.shallow_hit, a.deep_used "
                "FROM decision_record d "
                "LEFT JOIN clean_data c ON d.attack_id = c.id "
                "LEFT JOIN decision_audit a ON a.attack_id = d.attack_id "
                "ORDER BY d.id DESC LIMIT ? OFFSET ?",
                (page_size, offset),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT d.id, c.src_ip, d.risk_level, d.suggest_action, "
                f"d.policy_info, d.create_time, {status_sql} AS status "
                "FROM decision_record d LEFT JOIN clean_data c ON d.attack_id = c.id "
                "ORDER BY d.id DESC LIMIT ? OFFSET ?",
                (page_size, offset),
            ).fetchall()
    return [dict(r) for r in rows]


def get_audit_list(page: int = 1, page_size: int = 50) -> list:
    """获取决策审计记录列表，支持分页."""
    offset = (page - 1) * page_size
    with get_db() as conn:
        rows = conn.execute(
            "SELECT id, attack_id, src_ip, event_type, risk_level, "
            "shallow_hit, deep_used, dqn_used, evolved_used, "
            "final_layer, final_action, create_time "
            "FROM decision_audit "
            "ORDER BY id DESC LIMIT ? OFFSET ?",
            (page_size, offset),
        ).fetchall()
    return [dict(r) for r in rows]
