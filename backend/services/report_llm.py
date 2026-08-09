"""复盘报告 LLM 建议项生成.

复用认知层 LLM 配置 (LLM_API_KEY/LLM_BASE_URL/LLM_MODEL_NAME),
对安全运营统计数据生成改进建议. LLM 不可用时降级为规则建议.
"""
import logging
from typing import Any

from backend.core import config

_LOGGER = logging.getLogger(__name__)

# 规则兜底建议模板 (LLM 不可用时使用)
def _rule_based_suggestions(stats: dict) -> list[str]:
    """基于统计数据的规则建议."""
    suggestions: list[str] = []
    unknown_pct = stats.get("unknown_pct", 0)
    success_rate = stats.get("success_rate", 100)
    high_count = stats.get("high", 0)
    unknown_count = stats.get("unknown", 0)

    if unknown_pct > 10:
        suggestions.append(
            f"未知事件占比 {unknown_pct:.1f}% 偏高, 建议补充正则规则覆盖新出现的安全日志模式, "
            f"重点关注以下样本: {', '.join(stats.get('unknown_samples', [])[:3]) or '无'}"
        )
    elif unknown_count > 0:
        suggestions.append(
            f"存在 {unknown_count} 条未知事件, 建议定期回顾并扩展 CLEAN_RULES 覆盖范围"
        )

    if success_rate < 80:
        suggestions.append(
            f"处置成功率 {success_rate:.1f}% 低于 80%, 建议检查决策层策略匹配度, "
            f"重点关注高危事件的处置动作选择"
        )

    if high_count > 0:
        suggestions.append(
            f"本次报告包含 {high_count} 条高危事件, 建议确认相关 IP 是否已加入黑名单, "
            f"并检查防火墙规则是否持续生效"
        )

    if not suggestions:
        suggestions.append("当前系统运行状态良好, 各项指标正常, 建议继续保持监控")

    return suggestions


def generate_llm_suggestions(stats: dict) -> tuple[list[str], bool]:
    """生成复盘建议.

    Args:
        stats: 运营统计数据字典, 含 total/attack_count/unknown_count/unknown_pct/
               high/mid/low/success_rate/unknown_samples/rolled_back

    Returns:
        (suggestions, llm_used): 建议列表 + 是否使用了 LLM
    """
    # LLM 未配置或仿真模式, 直接降级规则建议
    if config.SIMULATE_LLM or not config.LLM_API_KEY or not config.LLM_BASE_URL:
        _LOGGER.info("[复盘报告] LLM 未启用, 使用规则建议")
        return _rule_based_suggestions(stats), False

    # 构造 prompt
    samples_text = "\n".join(f"- {s}" for s in stats.get("unknown_samples", [])[:5]) or "- (无)"
    prompt = f"""你是安全运营专家, 基于以下系统运行数据, 生成 3-5 条具体可操作的改进建议.

## 系统运行数据
- 日志总量: {stats.get('total', 0)}
- 攻击事件: {stats.get('attack_count', 0)}
- 未知事件: {stats.get('unknown_count', 0)} ({stats.get('unknown_pct', 0):.1f}%)
- 风险分布: 高危 {stats.get('high', 0)} / 中危 {stats.get('mid', 0)} / 低危 {stats.get('low', 0)}
- 处置成功率: {stats.get('success_rate', 0):.1f}%
- 误报撤销数: {stats.get('rolled_back', 0)}

## 未知事件样本
{samples_text}

## 要求
1. 每条建议一行, 以 "1. " "2. " 编号开头
2. 建议必须具体可操作 (如补充某类规则、调整某策略)
3. 不要复述数据, 直接给建议
4. 最多 5 条, 最少 3 条
"""
    headers = {
        "Authorization": f"Bearer {config.LLM_API_KEY}",
        "Content-Type": "application/json",
    }
    try:
        import requests
        # 复盘报告 LLM 建议非实时场景, 但为避免阻塞用户, 超时控制在 15s 内
        # 本地模型也用 15s, 超时直接降级规则建议
        req_timeout = (5, 15)
        resp = requests.post(
            f"{config.LLM_BASE_URL}/chat/completions",
            headers=headers,
            json={
                "model": config.LLM_MODEL_NAME,
                "messages": [{"role": "user", "content": prompt}],
                "max_tokens": 400,
                "temperature": 0.4,
            },
            timeout=req_timeout,
        )
        if resp.status_code != 200:
            _LOGGER.warning("[复盘报告] LLM API 返回 %d, 降级规则建议", resp.status_code)
            return _rule_based_suggestions(stats), False

        content = resp.json()["choices"][0]["message"]["content"].strip()
        # 解析编号列表
        lines = [l.strip() for l in content.split("\n") if l.strip()]
        suggestions: list[str] = []
        for line in lines:
            # 去掉编号前缀 "1. " "2. " 等
            if line[0:1].isdigit() and "." in line[:3]:
                line = line[3:].strip()
            if line:
                suggestions.append(line)
            if len(suggestions) >= 5:
                break

        if not suggestions:
            _LOGGER.warning("[复盘报告] LLM 返回内容解析为空, 降级规则建议")
            return _rule_based_suggestions(stats), False

        _LOGGER.info("[复盘报告] LLM 建议生成成功, 共 %d 条", len(suggestions))
        return suggestions[:5], True

    except Exception as e:
        _LOGGER.warning("[复盘报告] LLM 调用失败, 降级规则建议: %s", e)
        return _rule_based_suggestions(stats), False
