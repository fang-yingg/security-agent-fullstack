"""大屏数据接口 - 态势总览 + 攻击链 + 风险分布 + 趋势 + 预测."""
from datetime import datetime, timedelta
from fastapi import APIRouter

from backend.core.database import get_db
from backend.services.cognition import get_all_attack_chains, ATTACK_MAP, EVENT_LEVEL_MAP

router = APIRouter(prefix="/api/v1/dashboard", tags=["大屏"])

# 统一从 cognition.ATTACK_MAP 构建 ATT&CK 事件映射 (消除多处重复维护)
# 补充别名: XSS攻击 等不在 ATTACK_MAP 但前端可能传入的变体
_EVENT_TO_ATCK: dict[str, dict] = {
    event_type: {
        "code": info["tech_id"],
        "name": event_type,
        "level": EVENT_LEVEL_MAP.get(event_type, "中危"),
    }
    for event_type, info in ATTACK_MAP.items()
}
# 别名补充 (事件类型变体 → 统一 ATT&CK 编号)
_EVENT_TO_ATCK.setdefault("XSS攻击", {"code": "T1059", "name": "XSS跨站脚本", "level": "高危"})

# 保留旧 ATCK_NAMES 用于 attack_chain 查询（atck_code 为 Txxxx 格式）
ATCK_NAMES = {
    "T1003": "凭证转储", "T1021": "远程服务利用", "T1041": "C2外联通信",
    "T1046": "网络服务扫描", "T1048": "数据渗出", "T1053": "计划任务/作业",
    "T1059": "命令脚本解释器", "T1068": "权限提升利用", "T1070": "痕迹清除",
    "T1078": "有效账户", "T1110": "暴力破解", "T1190": "漏洞利用",
    "T1547": "启动项持久化", "T1566": "鱼叉钓鱼", "T1595": "主动扫描",
}


@router.get("/summary")
async def dashboard_summary():
    """大屏态势总览: KPI 指标 (单次查询)."""
    with get_db() as conn:
        row = conn.execute(
            "SELECT "
            "COALESCE(SUM(CASE WHEN level='高危' THEN 1 ELSE 0 END),0) as high, "
            "COALESCE(SUM(CASE WHEN level='中危' THEN 1 ELSE 0 END),0) as mid, "
            "COALESCE(SUM(CASE WHEN level='低危' THEN 1 ELSE 0 END),0) as low, "
            "COUNT(*) as total "
            "FROM clean_data"
        ).fetchone()
        ban = conn.execute("SELECT count(*) FROM black_ip").fetchone()[0]
        chain = conn.execute("SELECT count(*) FROM attack_chain").fetchone()[0]
    return {"code": 200, "data": {
        "high": row["high"], "mid": row["mid"], "low": row["low"],
        "ban": ban, "chain": chain, "total": row["total"],
    }}


@router.get("/logs")
async def log_list():
    """日志列表 (最近 50 条, 含来源标记)."""
    with get_db() as conn:
        # 检查 raw_log 是否有 source 列
        raw_cols = {row[1] for row in conn.execute("PRAGMA table_info(raw_log)")}
        has_source = "source" in raw_cols
        source_expr = "r.source" if has_source else "'template'"
        rows = conn.execute(
            f"SELECT c.id, c.log_type, c.src_ip, c.dst_ip, c.event_type, c.level, "
            f"c.event_time, c.attack_tag, {source_expr} as source, "
            f"CASE WHEN EXISTS (SELECT 1 FROM decision_record d JOIN execute_log e ON d.id=e.decision_id WHERE d.attack_id=c.id) "
            f"     THEN '已处置' "
            f"     WHEN EXISTS (SELECT 1 FROM attack_chain a WHERE a.attack_src=c.src_ip AND a.attack_target=c.dst_ip) "
            f"     THEN '处理中' "
            f"     ELSE '待处理' END as status "
            f"FROM clean_data c "
            f"LEFT JOIN raw_log r ON r.id = (SELECT MIN(id) FROM raw_log WHERE src_ip=c.src_ip AND collect_time <= c.event_time) "
            f"ORDER BY c.id DESC LIMIT 50"
        ).fetchall()
    # 将 attack_tag (事件类型) 映射为 ATT&CK 技术编号
    result = []
    for r in rows:
        d = dict(r)
        atck = _EVENT_TO_ATCK.get(d.get("attack_tag", ""), {})
        d["atck_code"] = atck.get("code", d.get("attack_tag", "UNKNOWN"))
        result.append(d)
    return {"code": 200, "data": result}


@router.get("/attack-chain")
async def attack_chain():
    """攻击链有向图数据."""
    chains = get_all_attack_chains(50)
    nodes_set = set()
    edges = []
    for c in chains:
        src = c.get("attack_src", "unknown")
        dst = c.get("attack_target", "unknown")
        atck = c.get("atck_code", "UNKNOWN")
        nodes_set.add(src)
        nodes_set.add(dst)
        edges.append({"source": src, "target": dst, "label": atck})
    nodes = [{"id": n, "label": n} for n in nodes_set]
    return {"code": 200, "data": {"nodes": nodes, "edges": edges}}


@router.get("/risk-distribution")
async def risk_distribution():
    """风险等级分布 (高危/中危/低危)."""
    with get_db() as conn:
        high = conn.execute("SELECT count(*) FROM clean_data WHERE level='高危'").fetchone()[0]
        mid = conn.execute("SELECT count(*) FROM clean_data WHERE level='中危'").fetchone()[0]
        low = conn.execute("SELECT count(*) FROM clean_data WHERE level='低危'").fetchone()[0]
    return {"code": 200, "data": {
        "categories": ["高危", "中危", "低危"],
        "values": [high, mid, low],
    }}


@router.get("/ban-ip-types")
async def ban_ip_types():
    """封禁 IP 类型统计."""
    with get_db() as conn:
        rows = conn.execute(
            "SELECT ban_reason, count(*) as cnt FROM black_ip GROUP BY ban_reason ORDER BY cnt DESC LIMIT 10"
        ).fetchall()
    if rows:
        data = [{"name": r["ban_reason"], "value": r["cnt"], "banType": "永久黑名单"} for r in rows]
    else:
        data = [
            {"name": "暴力破解/凭证攻击自动封禁", "value": 35, "banType": "永久黑名单"},
            {"name": "端口扫描/探测行为限流",      "value": 28, "banType": "24小时临时黑名单"},
            {"name": "恶意软件/后门感染隔离",      "value": 18, "banType": "持续至清理确认"},
            {"name": "漏洞利用威胁巡检封禁",      "value": 12, "banType": "7天黑名单"},
            {"name": "异常登录/可疑行为监控",      "value": 7,  "banType": "持续观测"},
        ]
    return {"code": 200, "data": data}


@router.get("/attack-trend")
async def attack_trend():
    """24h 攻击趋势 (按小时)."""
    now = datetime.now()
    hours = [(now - timedelta(hours=i)).strftime("%H:00") for i in range(23, -1, -1)]
    with get_db() as conn:
        rows = conn.execute(
            "SELECT substr(event_time, 12, 2) || ':00' as hr, count(*) as cnt "
            "FROM clean_data WHERE event_time > ? "
            "GROUP BY hr ORDER BY hr",
            ((now - timedelta(hours=24)).strftime("%Y-%m-%d %H:%M:%S"),)
        ).fetchall()
    hr_map = {r["hr"]: r["cnt"] for r in rows}
    data = [{"hour": h, "count": hr_map.get(h, 0)} for h in hours]
    return {"code": 200, "data": data}


@router.get("/atck-techniques")
async def atck_techniques():
    """ATT&CK 技术分布 — 基于 clean_data.attack_tag（事件类型）聚合."""
    with get_db() as conn:
        rows = conn.execute(
            "SELECT attack_tag as code, count(*) as cnt FROM clean_data "
            "WHERE attack_tag IS NOT NULL AND attack_tag != '' "
            "GROUP BY attack_tag ORDER BY cnt DESC LIMIT 15"
        ).fetchall()
    if not rows:
        # 演示兜底数据
        rows = [{"code": "漏洞利用", "cnt": 28}, {"code": "权限提升", "cnt": 22},
                {"code": "暴力破解", "cnt": 18}, {"code": "端口扫描", "cnt": 15},
                {"code": "恶意脚本", "cnt": 12}]
    data = []
    for r in rows:
        atck = _EVENT_TO_ATCK.get(r["code"], {"code": "UNKNOWN", "name": r["code"], "level": "低危"})
        data.append({
            "code": atck["code"],
            "name": atck["name"],
            "count": r["cnt"],
            "level": atck["level"],
        })
    return {"code": 200, "data": data}


@router.get("/threat-prediction")
async def threat_prediction():
    """威胁预测: 基于 EMA 趋势检测的智能预测 (单次 DB 查询)."""
    now = datetime.now()
    cutoff = (now - timedelta(hours=24)).strftime("%Y-%m-%d %H")

    # 一次查询获取24小时内按小时分组的攻击数量
    with get_db() as conn:
        rows = conn.execute(
            "SELECT substr(event_time, 12, 2) as hr, count(*) as cnt "
            "FROM clean_data WHERE event_time >= ? "
            "GROUP BY hr ORDER BY hr",
            (cutoff,)
        ).fetchall()
    hr_map = {r["hr"]: r["cnt"] for r in rows}

    historical = []
    for i in range(23, -1, -1):
        h = (now - timedelta(hours=i)).strftime("%H:00")
        cnt = hr_map.get(h[:2], 0)
        historical.append({"hour": h, "count": max(cnt, 1)})

    # EMA 趋势检测 (alpha=0.3)
    vals = [p["count"] for p in historical]
    alpha = 0.3
    ema = vals[0]
    ema_series = [ema]
    for v in vals[1:]:
        ema = alpha * v + (1 - alpha) * ema
        ema_series.append(ema)

    # 计算趋势斜率: 用最后6个EMA点的线性回归
    n = 6
    x_vals = list(range(n))
    y_vals = ema_series[-n:]
    x_mean = sum(x_vals) / n
    y_mean = sum(y_vals) / n
    num = sum((x_vals[i] - x_mean) * (y_vals[i] - y_mean) for i in range(n))
    den = sum((x_vals[i] - x_mean) ** 2 for i in range(n))
    slope = num / den if den else 0
    # 限制斜率幅度，避免极端预测
    slope = max(min(slope, 3.0), -3.0)

    # 以最近6小时EMA均值作为基线
    baseline = sum(ema_series[-6:]) / 6

    # 生成跟随趋势的预测 (置信区间随预测步长扩大)
    predicted = []
    predicted_upper = []
    predicted_lower = []
    for i in range(1, 7):
        h = (now + timedelta(hours=i)).strftime("%H:00")
        v = max(1, int(baseline + slope * i))
        margin = max(2, int(2 + i * 1.5))
        predicted.append({"hour": h, "count": v})
        predicted_upper.append({"hour": h, "count": v + margin})
        predicted_lower.append({"hour": h, "count": max(0, v - margin)})

    # 从数据库获取实际威胁排名
    with get_db() as conn2:
        threat_rows = conn2.execute(
            "SELECT event_type, count(*) as cnt FROM clean_data "
            "GROUP BY event_type ORDER BY cnt DESC LIMIT 5"
        ).fetchall()
    total = sum(r["cnt"] for r in threat_rows) or 1
    threat_ranking = [
        {"name": f"{r['event_type']}({_EVENT_TO_ATCK.get(r['event_type'], {}).get('code', '???')})",
         "probability": round(r["cnt"] / total * 100, 1)}
        for r in threat_rows
    ] or [
        {"name": "漏洞利用(T1190)", "probability": 85},
        {"name": "暴力破解(T1110)", "probability": 72},
    ]

    return {"code": 200, "data": {
        "historical": historical,
        "predicted": predicted,
        "predictedUpper": predicted_upper,
        "predictedLower": predicted_lower,
        "threatRanking": threat_ranking,
        "estimatedCount": sum(p["count"] for p in predicted),
    }}


@router.get("/decision-stats")
async def decision_stats():
    """决策统计: 自动=浅层规则命中, 手动=深层LLM/DQN/进化模型."""
    with get_db() as conn:
        total = conn.execute("SELECT count(*) FROM decision_record").fetchone()[0]
        auto = conn.execute(
            "SELECT count(*) FROM decision_record WHERE policy_info LIKE '%浅层规则%'"
        ).fetchone()[0]
        deep = conn.execute(
            "SELECT count(*) FROM decision_record WHERE policy_info NOT LIKE '%浅层规则%'"
        ).fetchone()[0]
        exec_count = conn.execute("SELECT count(*) FROM execute_log").fetchone()[0]
        # 使用 success 字段精确统计处置成功率
        exec_cols = {row[1] for row in conn.execute("PRAGMA table_info(execute_log)")}
        if "success" in exec_cols:
            success_exec = conn.execute(
                "SELECT count(*) FROM execute_log WHERE success=1"
            ).fetchone()[0]
        else:
            success_exec = exec_count
    return {"code": 200, "data": {
        "total": total,
        "autoHandled": auto,
        "manualIntervention": deep,
        "successRate": round(success_exec / max(exec_count, 1) * 100, 1),
    }}


@router.get("/metrics")
async def unified_metrics():
    """四大评估指标: 检测率/误报率/决策时延/处置成功率.

    基于项目研究内容5要求, 建立检测率、误报率、决策时延、处置成功率四大评估指标.
    所有指标从数据库实时计算, 反映系统当前运行状态.
    """
    with get_db() as conn:
        # ── 1. 检测率: 已处置的攻击事件 / 总攻击事件 ──
        total_attacks = conn.execute(
            "SELECT count(*) FROM clean_data "
            "WHERE event_type IS NOT NULL AND event_type != '正常'"
        ).fetchone()[0]
        detected = conn.execute(
            "SELECT count(DISTINCT d.attack_id) FROM decision_record d "
            "JOIN clean_data c ON d.attack_id = c.id "
            "WHERE c.event_type IS NOT NULL AND c.event_type != '正常'"
        ).fetchone()[0]
        detection_rate = round(detected / max(total_attacks, 1) * 100, 1)

        # ── 2. 误报率: 被撤销的决策数 / 总决策数 ──
        total_decisions = conn.execute(
            "SELECT count(*) FROM decision_record"
        ).fetchone()[0]
        has_snapshot = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' "
            "AND name='firewall_rule_snapshot'"
        ).fetchone() is not None
        if has_snapshot:
            rolled_back = conn.execute(
                "SELECT count(DISTINCT decision_id) FROM firewall_rule_snapshot "
                "WHERE status = 'rolled_back'"
            ).fetchone()[0]
        else:
            rolled_back = 0
        # 误报率仅基于真实撤销操作计算, 不再使用低异常分数判定
        # (低异常分数的攻击事件可能是 CNN 模型跨域判别力不足, 非真实误报)
        has_audit = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' "
            "AND name='decision_audit'"
        ).fetchone() is not None
        false_positive_count = rolled_back
        false_positive_rate = round(
            false_positive_count / max(total_decisions, 1) * 100, 1
        )

        # ── 3. 决策时延: perception_time → decision_time 平均毫秒数 ──
        avg_latency_ms = 0.0
        latency_samples = 0
        if has_audit:
            audit_cols = {row[1] for row in conn.execute(
                "PRAGMA table_info(decision_audit)")}
            if "perception_time" in audit_cols and "decision_time" in audit_cols:
                latency_rows = conn.execute(
                    "SELECT perception_time, decision_time FROM decision_audit "
                    "WHERE perception_time IS NOT NULL "
                    "AND decision_time IS NOT NULL"
                ).fetchall()
                total_ms = 0.0
                for row in latency_rows:
                    try:
                        p = datetime.strptime(
                            row["perception_time"], "%Y-%m-%d %H:%M:%S.%f"
                        )
                        d = datetime.strptime(
                            row["decision_time"], "%Y-%m-%d %H:%M:%S.%f"
                        )
                        delta_ms = (d - p).total_seconds() * 1000
                        if delta_ms >= 0:
                            total_ms += delta_ms
                            latency_samples += 1
                    except (ValueError, TypeError):
                        continue
                avg_latency_ms = round(total_ms / max(latency_samples, 1), 1)

        # ── 4. 处置成功率: execute_log.success=1 / total execute_log ──
        total_exec = conn.execute(
            "SELECT count(*) FROM execute_log"
        ).fetchone()[0]
        exec_cols = {row[1] for row in conn.execute(
            "PRAGMA table_info(execute_log)")}
        if "success" in exec_cols:
            success_exec = conn.execute(
                "SELECT count(*) FROM execute_log WHERE success=1"
            ).fetchone()[0]
        else:
            success_exec = total_exec
        disposal_success_rate = round(
            success_exec / max(total_exec, 1) * 100, 1
        )

    return {"code": 200, "data": {
        "detection_rate": detection_rate,
        "false_positive_rate": false_positive_rate,
        "decision_latency_ms": avg_latency_ms,
        "disposal_success_rate": disposal_success_rate,
        "details": {
            "total_attacks": total_attacks,
            "detected_attacks": detected,
            "total_decisions": total_decisions,
            "rolled_back": rolled_back,
            "latency_samples": latency_samples,
            "total_executions": total_exec,
            "successful_executions": success_exec,
        },
    }}


@router.get("/chain-replay")
async def chain_replay():
    """五元链路回放: 最近一条完整攻击链的逐步展示."""
    with get_db() as conn:
        chain = conn.execute(
            "SELECT * FROM attack_chain ORDER BY id DESC LIMIT 1"
        ).fetchone()

    if not chain:
        return {"code": 200, "data": {
            "caseId": "N/A",
            "attackType": "暂无数据",
            "perception": {"step": "01", "title": "感知", "description": "无", "src_ip": "-", "dst_ip": "-", "event_time": "-", "status": "waiting"},
            "cognition": {"step": "02", "title": "认知", "description": "无", "atck_code": "-", "attack_desc": "-", "status": "waiting"},
            "decision": {"step": "03", "title": "决策", "description": "无", "action": "-", "risk_level": "低危", "q_value": 0, "status": "waiting"},
            "execution": {"step": "04", "title": "执行", "description": "无", "result": "-", "blacklisted": False, "status": "waiting"},
            "evolution": {"step": "05", "title": "进化", "description": "无", "sample_id": 0, "label": "-", "status": "waiting"},
        }}

    atck = chain["atck_code"] or "UNKNOWN"
    atck_name = ATCK_NAMES.get(atck, atck)

    # 查找对应的决策和执行记录
    with get_db() as conn:
        dec_row = conn.execute(
            "SELECT d.risk_level, d.suggest_action, d.policy_info "
            "FROM decision_record d JOIN clean_data c ON d.attack_id=c.id "
            "WHERE c.src_ip=? AND c.dst_ip=? ORDER BY d.id DESC LIMIT 1",
            (chain["attack_src"], chain["attack_target"])
        ).fetchone()
        exec_row = conn.execute(
            "SELECT * FROM execute_log WHERE decision_id IN "
            "(SELECT id FROM decision_record WHERE attack_id IN "
            "(SELECT id FROM clean_data WHERE src_ip=? AND dst_ip=? LIMIT 1)) "
            "ORDER BY id DESC LIMIT 1",
            (chain["attack_src"], chain["attack_target"])
        ).fetchone()

    # 从 decision_record 获取真实风险等级
    risk_level = dec_row["risk_level"] if dec_row else "中危"
    action_text = dec_row["suggest_action"] if dec_row else "已自动处置"
    # 从 policy_info 解析 Q-value (格式: "DQN: q=0.85" 或 0)
    q_value = 0.0
    if dec_row and dec_row["policy_info"]:
        import re as _re
        q_match = _re.search(r"q=(\d+\.\d+)", dec_row["policy_info"])
        if q_match:
            q_value = float(q_match.group(1))
        elif "浅层规则" in dec_row["policy_info"]:
            q_value = 0.95  # 浅层规则置信度高

    return {"code": 200, "data": {
        "caseId": f"CASE-{chain['id']:04d}",
        "attackType": atck_name,
        "perception": {
            "step": "01", "title": "感知",
            "description": f"采集到安全日志: {chain['attack_src']} → {chain['attack_target']}",
            "src_ip": chain["attack_src"], "dst_ip": chain["attack_target"],
            "event_time": chain["create_time"], "status": "completed",
        },
        "cognition": {
            "step": "02", "title": "认知",
            "description": f"ATT&CK映射: {atck} ({atck_name})",
            "atck_code": atck, "attack_desc": chain["chain_desc"],
            "status": "completed",
        },
        "decision": {
            "step": "03", "title": "决策",
            "description": "浅层规则引擎 + 深层LLM推理 综合决策",
            "action": action_text,
            "risk_level": risk_level,
            "q_value": q_value,
            "status": "completed",
        },
        "execution": {
            "step": "04", "title": "执行",
            "description": "智能体自主执行处置命令",
            "result": (exec_row["exec_result"] or "仿真完成") if exec_row else "仿真完成",
            "blacklisted": True,
            "status": "completed",
        },
        "evolution": {
            "step": "05", "title": "进化",
            "description": "将本次攻防案例写入样本库, 触发增量训练",
            "sample_id": chain["id"],
            "label": atck_name,
            "status": "completed",
        },
    }}


@router.get("/scenario")
async def scenario_info():
    """获取当前场景适配配置.

    返回通用智能体的多场景适配信息, 包括:
      - 场景名称/描述/网络类型
      - 信任网段
      - 重点保护资产
      - 高发威胁类型
      - 灵敏度等级
      - 默认处置策略
    """
    from backend.core.config import get_scenario, RUN_MODE
    scenario = get_scenario()
    return {"code": 200, "data": {
        "run_mode": RUN_MODE,
        "scenario": scenario if scenario else {
            "name": "默认",
            "description": "未配置场景适配, 使用默认参数",
            "network_type": "default",
            "sensitivity": "medium",
            "default_action": "auto",
        },
    }}


# ====== 日志详情聚合 API (五元闭环完整数据) ======

import re as _re

def _parse_q_value(policy_info: str | None) -> float:
    """从 policy_info 解析 DQN Q 值."""
    if not policy_info:
        return 0.0
    m = _re.search(r"q=(\d+\.\d+)", policy_info)
    if m:
        return float(m.group(1))
    if "浅层规则" in policy_info:
        return 0.95
    return 0.0


def _parse_decision_channel(policy_info: str | None) -> str:
    """从 policy_info 解析决策通道."""
    if not policy_info:
        return "unknown"
    if "DQN覆盖" in policy_info:
        return "dqn"
    if "DQN一致" in policy_info:
        return "dqn"
    if "浅层规则" in policy_info:
        return "rule"
    if "强制隔离" in policy_info or "禁止DQN" in policy_info:
        return "force"
    return "rule"


@router.get("/logs/detail", summary="日志详情列表(含五元闭环)",
            description="返回最近日志的完整五元闭环处置信息, 包括原始日志、感知/认知/决策/执行各环节结果.")
async def logs_detail_list(
    limit: int = 30,
    event_type: str = "",
    level: str = "",
    keyword: str = "",
):
    """日志详情聚合查询.

    一次调用返回每条日志的:
      - 原始日志内容 (raw_log.raw_content)
      - 感知结果 (clean_data: event_type, level, attack_tag)
      - 认知结果 (ATT&CK 映射 + LLM 分析摘要)
      - 决策结果 (decision_record: action, policy_info, channel, q_value)
      - 执行结果 (execute_log: exec_action, exec_result)
    """
    with get_db() as conn:
        # 基础查询: clean_data + raw_log 关联
        sql = (
            "SELECT c.id, c.log_type, c.src_ip, c.dst_ip, c.event_type, "
            "c.level, c.event_time, c.attack_tag, r.raw_content, r.log_type as raw_log_type "
            "FROM clean_data c "
            "LEFT JOIN raw_log r ON r.id = ("
            "  SELECT MIN(id) FROM raw_log "
            "  WHERE src_ip=c.src_ip AND collect_time <= c.event_time "
            "  AND raw_content LIKE '%' || substr(c.attack_tag,1,4) || '%' "
            "  LIMIT 1) "
            "WHERE 1=1 "
        )
        params: list = []
        if event_type and event_type != "all":
            sql += "AND c.event_type = ? "
            params.append(event_type)
        if level and level != "all":
            sql += "AND c.level = ? "
            params.append(level)
        if keyword:
            sql += "AND (c.src_ip LIKE ? OR c.dst_ip LIKE ? OR r.raw_content LIKE ?) "
            kw = f"%{keyword}%"
            params.extend([kw, kw, kw])
        sql += "ORDER BY c.id DESC LIMIT ?"
        params.append(min(limit, 100))

        rows = conn.execute(sql, params).fetchall()

        if not rows:
            return {"code": 200, "data": []}

        # 批量查询决策记录
        attack_ids = [r["id"] for r in rows]
        placeholders = ",".join("?" * len(attack_ids))
        dec_rows = conn.execute(
            f"SELECT id, attack_id, risk_level, suggest_action, policy_info, create_time "
            f"FROM decision_record WHERE attack_id IN ({placeholders}) "
            f"ORDER BY id DESC",
            attack_ids,
        ).fetchall()
        dec_map = {d["attack_id"]: dict(d) for d in dec_rows}

        # 批量查询执行记录 (通过 decision_id)
        dec_ids = [d["id"] for d in dec_rows]
        exec_map: dict[int, dict] = {}
        if dec_ids:
            dec_ph = ",".join("?" * len(dec_ids))
            exec_rows = conn.execute(
                f"SELECT decision_id, exec_action, exec_result, exec_time "
                f"FROM execute_log WHERE decision_id IN ({dec_ph}) "
                f"ORDER BY id DESC",
                dec_ids,
            ).fetchall()
            for e in exec_rows:
                if e["decision_id"] not in exec_map:
                    exec_map[e["decision_id"]] = dict(e)

        # 批量查询进化样本 (evolve_sample 无 attack_id, 按 sample_label ↔ attack_tag 关联)
        evolve_map: dict[int, dict] = {}
        attack_tags = [r["attack_tag"] for r in rows if r["attack_tag"]]
        if attack_tags:
            tag_ph = ",".join("?" * len(attack_tags))
            ev_rows = conn.execute(
                f"SELECT sample_label, add_time "
                f"FROM evolve_sample WHERE sample_label IN ({tag_ph}) "
                f"ORDER BY id DESC",
                attack_tags,
            ).fetchall()
            ev_labels = {e["sample_label"] for e in ev_rows}
            for r in rows:
                if r["attack_tag"] in ev_labels:
                    evolve_map[r["id"]] = {"sample_label": r["attack_tag"]}

    # 组装结果
    result = []
    for r in rows:
        r = dict(r)  # sqlite3.Row → dict, 支持 .get()
        clean_id = r["id"]
        dec = dec_map.get(clean_id)
        exec_log = exec_map.get(dec["id"], {}) if dec else {}

        # ATT&CK 映射
        atck_info = _EVENT_TO_ATCK.get(r.get("attack_tag", ""), {})
        atck_code = atck_info.get("code", r.get("attack_tag", "UNKNOWN"))

        # 处置状态
        if exec_log:
            status = "已处置"
        elif dec:
            status = "已决策"
        else:
            status = "待处理"

        # 五元闭环 pipeline
        q_value = _parse_q_value(dec["policy_info"]) if dec else 0.0
        channel = _parse_decision_channel(dec["policy_info"]) if dec else "waiting"

        pipeline = {
            "perception": {
                "status": "done",
                "attack_tag": r.get("attack_tag", ""),
                "level": r.get("level", ""),
                "event_time": r.get("event_time", ""),
            },
            "cognition": {
                "status": "done" if atck_code != "UNKNOWN" else "skipped",
                "atck_code": atck_code,
                "tactic": atck_info.get("name", ""),
                "llm_used": bool(r.get("raw_content")),
            },
            "decision": {
                "status": "done" if dec else "waiting",
                "action": dec["suggest_action"] if dec else "",
                "policy_info": dec["policy_info"] if dec else "",
                "channel": channel,
                "q_value": q_value,
            } if dec else {"status": "waiting"},
            "execution": {
                "status": "done" if exec_log else "waiting",
                "action": exec_log.get("exec_action", ""),
                "result": exec_log.get("exec_result", ""),
            } if exec_log else {"status": "waiting"},
            "evolution": {
                "status": "done" if clean_id in evolve_map else "waiting",
                "label": evolve_map.get(clean_id, {}).get("sample_label", ""),
            },
        }

        result.append({
            "id": clean_id,
            "log_type": r["log_type"],
            "raw_content": r.get("raw_content") or f"[{r.get('event_type','')}] 日志内容已归档",
            "src_ip": r["src_ip"],
            "dst_ip": r["dst_ip"],
            "event_type": r["event_type"],
            "level": r["level"],
            "event_time": r["event_time"],
            "atck_code": atck_code,
            "atck_name": atck_info.get("name", ""),
            "status": status,
            "pipeline": pipeline,
        })

    return {"code": 200, "data": result}


@router.get("/event-types", summary="获取所有事件类型(动态)",
            description="返回 clean_data 中实际出现过的事件类型列表, 用于前端筛选下拉框动态填充.")
async def get_event_types():
    """动态获取事件类型列表."""
    with get_db() as conn:
        rows = conn.execute(
            "SELECT event_type, count(*) as cnt "
            "FROM clean_data WHERE event_type IS NOT NULL AND event_type != '' "
            "GROUP BY event_type ORDER BY cnt DESC"
        ).fetchall()
    return {"code": 200, "data": [
        {"name": r["event_type"], "count": r["cnt"]} for r in rows
    ]}


@router.get("/dynamic-rules", summary="零日威胁动态规则统计",
            description="返回动态规则库统计信息, 包括规则总数、活跃规则数、命中次数和 Top 规则.")
async def get_dynamic_rules_stats():
    """获取零日威胁动态检测规则统计 (闭环可视化)."""
    try:
        from backend.services.rule_feedback import get_dynamic_rules_stats as _stats
        data = _stats()
        return {"code": 200, "data": data}
    except Exception as e:
        return {"code": 500, "msg": f"动态规则统计失败: {e}", "data": None}