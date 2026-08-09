"""执行结果仿真文本与进化层反馈."""
import random


def _infer_feedback(event_type: str, level: str, action: str,
                    success: bool, threat_eliminated: bool,
                    false_positive: bool) -> tuple[bool, bool, bool]:
    """根据事件上下文自动推断 DQN 反馈信号.

    当调用方未显式指定 success/threat_eliminated/false_positive 时,
    基于动作-威胁匹配度自动推断, 确保 DQN 获得正负双向反馈:

    匹配矩阵:
      高危 + 封禁/隔离 → threat_eliminated=True
      中危 + 限流/监控 → threat_eliminated=True
      低危 + 仅记录/监控 → threat_eliminated=True
      低危 + 封禁/隔离 → false_positive=True (过度处置)
      高危 + 仅记录 → threat_eliminated=False (处置不足)
      仿真模式随机 8% 失败率 → success=False

    Args:
        event_type: 事件类型.
        level: 风险等级.
        action: 处置动作.
        success: 调用方指定的成功标志.
        threat_eliminated: 调用方指定的威胁消除标志.
        false_positive: 调用方指定的误报标志.

    Returns:
        (success, threat_eliminated, false_positive) 推断后的三元组.
    """
    # 执行失败时, 威胁必然未消除 (无论动作-风险匹配度如何)
    if not success:
        return False, False, false_positive

    # 调用方已显式指定 threat_eliminated=True → 直接使用
    if threat_eliminated:
        return success, threat_eliminated, false_positive

    # 调用方已显式指定 false_positive=True → 直接使用
    if false_positive:
        return success, threat_eliminated, false_positive

    # 正常流量 + 任何强制处置 → 误报
    if event_type == "正常" and any(k in action for k in ("封禁", "隔离", "阻断", "下线", "终止", "锁定")):
        return True, False, True

    # 动作分类
    aggressive = any(k in action for k in ("封禁", "隔离", "阻断", "下线", "终止", "锁定", "重置"))
    moderate = any(k in action for k in ("限流", "监控", "观测", "蜜罐", "WAF", "告警", "巡检"))
    passive = any(k in action for k in ("仅记录", "记录告警"))

    risk = {"高危": 3, "中危": 2, "低危": 1}.get(level, 2)

    # 推断 threat_eliminated
    if risk >= 2 and aggressive:
        # 中/高危 + 封禁/隔离 → 威胁消除
        threat_eliminated = True
    elif risk == 2 and moderate:
        # 中危 + 限流/监控 → 威胁消除
        threat_eliminated = True
    elif risk == 1 and (passive or moderate):
        # 低危 + 记录/监控 → 威胁消除 (温和处置足够)
        threat_eliminated = True
    elif risk == 1 and aggressive:
        # 低危 + 强力处置 = 过度反应 → 误报
        false_positive = True
    elif risk == 3 and passive:
        # 高危 + 仅记录 = 处置不足 → 威胁未消除 (保持 False)
        pass
    # 其他组合保持 threat_eliminated=False

    # 仿真模式: 随机引入少量失败经验 (15%), 确保 DQN 获得负向反馈
    if success and not false_positive:
        if random.random() < 0.15:
            success = False
            threat_eliminated = False

    return success, threat_eliminated, false_positive


def get_simulate_result(src_ip: str, action: str) -> str:
    """获取仿真处置结果文本.

    Args:
        src_ip: 攻击源 IP。
        action: 处置动作。

    Returns:
        不触发外部命令的仿真业务结果。
    """
    mapping = {
        "封禁": f"成功仿真封禁 IP: {src_ip}",
        "隔离受害": f"仿真完成主机隔离, 源IP: {src_ip}",
        "隔离恶意文件": f"仿真完成恶意文件隔离 Quarantine, 源IP: {src_ip}",
        "巡检": "仿真漏洞巡检任务下发成功",
        "限流": f"已对 {src_ip} 加入临时黑名单限流",
        "监控": f"已对 {src_ip} 启动持续监控",
        "观测": f"已对 {src_ip} 启动持续观测",
        "阻断恶意域名": f"仿真完成 DNS 拉黑解析阻断, 关联IP: {src_ip}",
        "锁定可疑账号": f"仿真完成可疑账号锁定, 来源IP: {src_ip}",
        "终止恶意进程": f"仿真完成恶意进程 Kill, 目标IP: {src_ip}",
        "流量清洗引流": f"仿真完成 BGP 引流至清洗中心, 攻击源: {src_ip}",
        "下线受害服务器": f"仿真完成服务器摘流量下线, IP: {src_ip}",
        "重置用户会话": f"仿真完成会话 Token 全量吊销, 来源IP: {src_ip}",
        "更新WAF规则": f"仿真完成 WAF 规则热更新, 拦截源: {src_ip}",
        "蜜罐诱捕引流": f"仿真完成攻击流量引流至蜜罐, 源IP: {src_ip}",
        "告警通知": f"仿真完成告警工单派发, 关联IP: {src_ip}",
    }
    for key, text in mapping.items():
        if key in action:
            return text
    return f"仅日志留存, 无强制处置 ({action})"


def feed_evolve(src_ip: str, action: str, result_text: str,
                event_type: str = "", attack_desc: str = "", level: str = "",
                success: bool = True, threat_eliminated: bool = False,
                false_positive: bool = False) -> None:
    """将一次最终执行结果反馈给进化模型和 DQN.

    DQN-进化闭环核心: 执行结果同时驱动两个模型在线学习:
      - 进化模型 (TF-IDF + LR): 文本分类级策略积累
      - DQN (PyTorch MLP): 序贯决策级策略优化

    当调用方未显式指定 success/threat_eliminated/false_positive 时,
    自动基于动作-威胁匹配度推断, 确保 DQN 获得正负双向反馈.

    Args:
        src_ip: 攻击源 IP。
        action: 处置动作。
        result_text: 最终执行或降级结果。
        event_type: 事件类型 (用于对齐 predict_action 特征格式)。
        attack_desc: 攻击链描述 (可选)。
        level: 风险等级 (可选)。
        success: 执行是否成功 (DQN 在线奖励计算用)。
        threat_eliminated: 威胁是否被消除。
        false_positive: 是否为误报。
    """
    # 0. 统一推断反馈信号 (只调用一次, 避免随机因素导致进化模型与 DQN 反馈不一致)
    success, threat_eliminated, false_positive = _infer_feedback(
        event_type, level or "中危", action,
        success, threat_eliminated, false_positive,
    )

    # 1. 反馈进化模型 (文本分类级学习)
    # 仅当处置有效时才提交样本, 避免进化模型学习到错误的动作-威胁映射
    # (如: 高危+仅记录 → threat_eliminated=False, 不应作为正样本)
    try:
        from backend.services.evolve import add_sample
        # 特征格式与 predict_action 保持一致
        if event_type or attack_desc or level:
            content = f"{event_type} | {attack_desc[:200]} | {level}"
        else:
            content = f"{src_ip}|{action}|{result_text[:100]}"
        # 处置有效 (威胁消除) 或 正常流量 → 提交正样本
        # 误报 → 提交但标签标记为"噪声" (进化模型不应学习误报模式)
        # 处置不足 (threat_eliminated=False 且非误报) → 跳过, 不污染进化模型
        if false_positive:
            add_sample(content, "噪声")
        elif threat_eliminated or event_type == "正常":
            add_sample(content, action)
        else:
            print(f"[execute] 跳过进化样本 (处置不足): evt={event_type}, level={level}, action={action}")
    except Exception as exc:
        print(f"[execute] 进化样本写入失败: {exc}")

    # 2. 反馈 DQN (序贯决策级学习) — DQN-进化闭环融合
    try:
        from backend.services.dqn_feedback import feed_dqn
        feed_dqn(
            level=level or "中危",
            event_type=event_type,
            action_name=action,
            success=success,
            threat_eliminated=threat_eliminated,
            false_positive=false_positive,
        )
    except Exception as exc:
        # DQN 反馈失败不影响进化模型和主流程
        print(f"[execute] DQN 在线反馈失败: {exc}")
