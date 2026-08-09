"""LLM 安全提示词模板库 — 8个模板, 支持资产上下文/历史关联/异常分数/JSON输出."""

# ==============================
# 1. 系统角色设定
# ==============================
SYSTEM_PROMPT = (
    "你是一个资深网络安全分析师, 精通 MITRE ATT&CK 框架。"
    "请基于提供的安全日志、资产上下文、历史攻击关联和异常检测分数, "
    "做出准确的安全威胁分析。输出须为严格 JSON 格式, 不做额外解释。"
)

# ==============================
# 2. 攻击链还原
# ==============================
ATTACK_CHAIN_PROMPT = """## 输入
- 攻击类型: {attack_type}
- 源IP: {src_ip}
- 目标IP: {dst_ip}
- ATT&CK技术: {atck_code}
- 异常分数: {anomaly_score}
- 原始日志: {log_content}

## 资产上下文
{asset_context}

## 历史攻击关联
{historical_events}

## 输出格式 (严格JSON)
{{"attack_chain": "攻击链路(中文,包含完整攻击步骤和技术细节,不限字数)", "confidence": 0.0~1.0, "technique_validation": true/false, "impact_assessment": "影响评估(100字内)", "affected_assets": "受影响资产列表", "recommendation": "优先处置建议(100字内)"}}
"""

# ==============================
# 3. 威胁评估
# ==============================
THREAT_ASSESSMENT_PROMPT = """## 输入
- 攻击类型: {attack_type}
- 源IP: {src_ip}
- 目标IP: {dst_ip}
- 异常分数: {anomaly_score}
- 资产价值: {asset_value}
- 攻击链: {attack_chain}

## 输出格式 (严格JSON)
{{
  "threat_level": "低危/中危/高危/严重",
  "threat_score": 0.0~1.0,
  "data_loss_risk": "none/low/medium/high",
  "business_impact": "影响描述(50字内)",
  "urgency": "immediate/within_1h/within_24h/monitor"
}}
"""

# ==============================
# 4. 处置建议
# ==============================
DECISION_SUGGESTION_PROMPT = """## 输入
- 攻击类型: {attack_type}
- 威胁等级: {threat_level}
- 源IP: {src_ip}
- 目标IP: {dst_ip}
- ATT&CK技术: {atck_code}
- 异常分数: {anomaly_score}

## 可用处置动作: {candidate_actions}

## 输出格式 (严格JSON)
{{"action": "选择的处置动作", "reasoning": "选择理由(50字内)", "confidence": 0.0~1.0}}
"""

# ==============================
# 5. 资产上下文关联
# ==============================
ASSET_CONTEXT_PROMPT = """## 输入
- 目标IP: {dst_ip}
- 资产信息: {asset_info}
- 开放服务: {open_services}
- 资产价值: {asset_value}

## 任务
分析目标资产的安全暴露面, 评估该资产遭受攻击后的潜在影响。

## 输出格式 (严格JSON)
{{"exposure_risk": "low/medium/high", "critical_services": ["服务列表"], "blast_radius": "影响范围描述"}}
"""

# ==============================
# 6. 历史攻击关联
# ==============================
HISTORICAL_CORRELATION_PROMPT = """## 输入
- 当前事件: {attack_type} from {src_ip} to {dst_ip}
- 异常分数: {anomaly_score}
- 近期攻击记录: {recent_attacks}

## 任务
关联当前攻击与历史事件, 判断是否为多阶段APT攻击的一部分。

## 输出格式 (严格JSON)
{{"correlated": true/false, "same_campaign": true/false, "attack_stage": "侦察/初始访问/持久化/横向移动/数据窃取", "related_ips": ["关联IP列表"]}}
"""

# ==============================
# 7. 异常解释
# ==============================
ANOMALY_EXPLANATION_PROMPT = """## 输入
- 异常分数: {anomaly_score}
- 攻击类型: {attack_type}
- 日志内容: {log_content}
- 模型: 1D-CNN 异常检测

## 任务
解释 1D-CNN 模型为何将该日志判定为异常(分数>{threshold}), 分析关键特征。

## 输出格式 (严格JSON)
{{"is_anomaly": true/false, "key_features": ["关键特征1", "关键特征2"], "explanation": "异常原因(100字内)", "recommendation": "建议行动"}}
"""

# ==============================
# 8. 报告生成
# ==============================
REPORT_GENERATION_PROMPT = """## 输入
- 当日告警总数: {total_alerts}
- 高危告警: {high_count}
- 封禁IP: {ban_count}
- 异常检测命中: {anomaly_hits}
- 攻击链列表: {chains}

## 任务
生成简洁的安全态势总结, 含关键指标和趋势分析。

## 输出格式 (严格JSON)
{{"summary": "安全态势总结(200字内)", "key_metrics": {{"总告警": 0, "高危": 0, "封禁": 0}}, "trend": "上升/下降/持平", "top_threats": ["威胁1", "威胁2"]}}
"""


# ==============================
# 模板工具函数
# ==============================
def format_prompt(template: str, **kwargs) -> str:
    """安全格式化模板, 缺失变量用默认值填充."""
    defaults = {
        "attack_type": "未知",
        "src_ip": "0.0.0.0",
        "dst_ip": "0.0.0.0",
        "atck_code": "UNKNOWN",
        "anomaly_score": 0.5,
        "log_content": "",
        "asset_context": "无资产信息",
        "asset_info": "未知资产",
        "asset_value": "低",
        "open_services": "未知",
        "historical_events": "无历史攻击记录",
        "recent_attacks": "无",
        "threat_level": "中危",
        "candidate_actions": "封禁IP, 隔离主机, 限流监控, 仅记录",
        "attack_chain": "未知",
        "total_alerts": 0,
        "high_count": 0,
        "ban_count": 0,
        "anomaly_hits": 0,
        "chains": "无",
        "threshold": 0.7,
        "exposure_risk": "medium",
    }
    for k, v in defaults.items():
        kwargs.setdefault(k, v)
    return template.format(**kwargs)
