"""执行层复盘报告生成.

支持 Markdown / HTML 双格式输出, 含五元闭环案例 + LLM 建议项.
"""
from datetime import datetime
import os
import logging

from backend.services.firewall_runtime import DbFactory
from backend.services.report_llm import generate_llm_suggestions

_LOGGER = logging.getLogger(__name__)


def _build_sql_filter(start_time: str | None, end_time: str | None,
                      event_types: list[str] | None) -> tuple[str, list]:
    """构建筛选 SQL WHERE 子句和参数."""
    where = "WHERE 1=1"
    params: list = []
    if start_time:
        where += " AND c.event_time >= ?"
        params.append(start_time)
    if end_time:
        where += " AND c.event_time <= ?"
        params.append(end_time)
    if event_types:
        placeholders = ",".join("?" * len(event_types))
        where += f" AND c.event_type IN ({placeholders})"
        params.extend(event_types)
    return where, params


def _fetch_pipeline_cases(conn, where: str, params: list, limit: int) -> list[dict]:
    """拉取五元闭环案例 (clean_data + decision + execute + raw_log)."""
    rows = conn.execute(
        f"SELECT c.id, c.log_type, c.src_ip, c.dst_ip, c.event_type, c.level, "
        f"c.event_time, c.attack_tag, "
        f"d.id as dec_id, d.risk_level, d.suggest_action, d.policy_info, d.create_time as dec_time, "
        f"e.exec_action, e.exec_result, e.exec_time, "
        f"r.raw_content "
        f"FROM clean_data c "
        f"LEFT JOIN decision_record d ON d.attack_id=c.id "
        f"LEFT JOIN execute_log e ON e.decision_id=d.id "
        f"LEFT JOIN raw_log r ON r.id=(SELECT MIN(id) FROM raw_log "
        f"  WHERE src_ip=c.src_ip AND collect_time <= c.event_time) "
        f"{where} "
        f"ORDER BY c.id DESC LIMIT ?",
        params + [limit],
    ).fetchall()
    return [dict(r) for r in rows]


def _fetch_stats(conn, where: str, params: list) -> dict:
    """拉取统计数据 (总览)."""
    # 全局统计 (不受筛选影响)
    total_log = conn.execute("SELECT count(*) FROM clean_data").fetchone()[0]
    ban_ip = conn.execute("SELECT count(*) FROM black_ip").fetchone()[0]
    exec_count = conn.execute("SELECT count(*) FROM execute_log").fetchone()[0]

    # 筛选范围内统计
    row = conn.execute(
        f"SELECT "
        f"COUNT(*) as filtered_total, "
        f"COALESCE(SUM(CASE WHEN level='高危' THEN 1 ELSE 0 END),0) as high, "
        f"COALESCE(SUM(CASE WHEN level='中危' THEN 1 ELSE 0 END),0) as mid, "
        f"COALESCE(SUM(CASE WHEN level='低危' THEN 1 ELSE 0 END),0) as low, "
        f"COALESCE(SUM(CASE WHEN event_type='未知事件' THEN 1 ELSE 0 END),0) as unknown "
        f"FROM clean_data c {where}",
        params,
    ).fetchone()

    # 处置成功率 (全局)
    exec_cols = {col[1] for col in conn.execute("PRAGMA table_info(execute_log)")}
    if "success" in exec_cols:
        success_exec = conn.execute("SELECT count(*) FROM execute_log WHERE success=1").fetchone()[0]
    else:
        success_exec = exec_count
    success_rate = round(success_exec / max(exec_count, 1) * 100, 1)

    # 误报撤销数
    has_snapshot = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='firewall_rule_snapshot'"
    ).fetchone() is not None
    rolled_back = 0
    if has_snapshot:
        rolled_back = conn.execute(
            "SELECT count(DISTINCT decision_id) FROM firewall_rule_snapshot WHERE status='rolled_back'"
        ).fetchone()[0]

    filtered_total = row["filtered_total"]
    unknown_count = row["unknown"]
    unknown_pct = round(unknown_count / max(filtered_total, 1) * 100, 1)

    return {
        "total": total_log,
        "filtered_total": filtered_total,
        "ban_ip": ban_ip,
        "exec_count": exec_count,
        "high": row["high"],
        "mid": row["mid"],
        "low": row["low"],
        "unknown": unknown_count,
        "unknown_pct": unknown_pct,
        "attack_count": filtered_total - row["low"],  # 攻击事件 = 总量 - 低危
        "success_rate": success_rate,
        "rolled_back": rolled_back,
    }


def _fetch_unknown_samples(conn, limit: int = 5) -> list[str]:
    """拉取未知事件样本 (用于 LLM 建议)."""
    rows = conn.execute(
        "SELECT c.attack_tag, r.raw_content FROM clean_data c "
        "LEFT JOIN raw_log r ON r.id=(SELECT MIN(id) FROM raw_log WHERE src_ip=c.src_ip) "
        "WHERE c.event_type='未知事件' ORDER BY c.id DESC LIMIT ?",
        (limit,),
    ).fetchall()
    samples: list[str] = []
    for r in rows:
        raw = (r["raw_content"] or "")[:80]
        samples.append(raw if raw else f"[{r['attack_tag']}] (无原始日志)")
    return samples


def _build_markdown(stats: dict, cases: list[dict],
                    suggestions: list[str], llm_used: bool,
                    scope_desc: str, exec_mode: str) -> str:
    """构建 Markdown 报告."""
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    mode_label = {"simulate": "仿真", "semi": "半自动", "prod": "生产"}.get(exec_mode, exec_mode)
    llm_label = "LLM 分析" if llm_used else "规则分析"

    # 总览
    md = f"""# 安全复盘报告

> 生成时间: {now}
> 覆盖范围: {scope_desc}
> 执行模式: {mode_label}

## 一、总览

| 指标 | 数值 |
|------|------|
| 全局日志总量 | {stats['total']} |
| 本次范围事件 | {stats['filtered_total']} |
| 攻击事件数 | {stats['attack_count']} |
| 封禁 IP 数 | {stats['ban_ip']} |
| 执行次数 | {stats['exec_count']} |
| 处置成功率 | {stats['success_rate']}% |

**风险分布**: 高危 {stats['high']} · 中危 {stats['mid']} · 低危 {stats['low']} · 未知 {stats['unknown']} ({stats['unknown_pct']}%)

## 二、五元闭环案例

"""
    # 案例
    if not cases:
        md += "*(暂无符合条件的事件)*\n\n"
    else:
        for c in cases:
            raw = (c.get("raw_content") or f"[{c['event_type']}] 日志已归档")[:120]
            dec_action = c.get("suggest_action") or "未决策"
            dec_channel = "—"
            if c.get("policy_info"):
                pi = c["policy_info"]
                if "浅层规则" in pi:
                    dec_channel = "浅层规则"
                elif "DQN" in pi:
                    dec_channel = "DQN"
                elif "LLM" in pi:
                    dec_channel = "LLM 深层"
                elif "进化" in pi:
                    dec_channel = "进化模型"
                else:
                    dec_channel = "混合"
            exec_result = c.get("exec_result") or "未执行"
            if len(exec_result) > 60:
                exec_result = exec_result[:60] + "…"

            md += f"""### 案例 #{c['id']} · {c['event_type']} · {c['level']}

- **原始日志**: `{raw}`
- **感知**: {c['attack_tag']} · {c['level']} · {c['event_time']}
- **认知**: ATT&CK 映射已完成
- **决策**: {dec_action} · {dec_channel} · {c.get('dec_time') or '—'}
- **执行**: {exec_result} · {c.get('exec_time') or '—'}
- **进化**: {'已入库' if c.get('dec_id') else '待入库'}

"""
    # 感知层质量分析
    rule_coverage = round(100 - stats["unknown_pct"], 1)
    md += f"""## 三、感知层质量分析

| 指标 | 数值 |
|------|------|
| 规则覆盖率 | {rule_coverage}% |
| 未知事件数 | {stats['unknown']} |
| 未知事件占比 | {stats['unknown_pct']}% |
| 误报撤销数 | {stats['rolled_back']} |

## 四、改进建议 ({llm_label})

"""
    for i, s in enumerate(suggestions, 1):
        md += f"{i}. {s}\n"

    md += "\n---\n*报告由通用网络安全智能体自动生成*\n"
    return md


def _markdown_to_html(md: str) -> str:
    """将 Markdown 转换为带样式的 HTML."""
    import re as _re

    def _inline(text: str) -> str:
        """处理行内 Markdown 语法: **bold**, `code`, *italic*."""
        # 先转义 HTML 特殊字符 (避免 < > & 被当标签解析)
        text = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
        # **bold** → <strong>
        text = _re.sub(r"\*\*(.+?)\*\*", r"<strong>\1</strong>", text)
        # `code` → <code>
        text = _re.sub(r"`(.+?)`", r"<code>\1</code>", text)
        # *italic* → <em> (放在 bold 之后, 避免冲突)
        text = _re.sub(r"\*(.+?)\*", r"<em>\1</em>", text)
        return text

    lines = md.split("\n")
    html_parts = [
        "<!DOCTYPE html><html lang='zh-CN'><head><meta charset='UTF-8'>",
        "<style>",
        "body { font-family: -apple-system, 'Segoe UI', sans-serif; max-width: 900px; "
        "margin: 40px auto; padding: 0 24px; color: #1f2328; line-height: 1.6; }",
        "h1 { border-bottom: 2px solid #0969da; padding-bottom: 8px; color: #0969da; }",
        "h2 { border-bottom: 1px solid #d0d7de; padding-bottom: 6px; margin-top: 32px; }",
        "h3 { margin-top: 24px; color: #1f2328; }",
        "table { border-collapse: collapse; width: 100%; margin: 12px 0; }",
        "th, td { border: 1px solid #d0d7de; padding: 8px 12px; text-align: left; }",
        "th { background: #f6f8fa; font-weight: 600; }",
        "blockquote { border-left: 4px solid #0969da; margin: 12px 0; padding: 8px 16px; "
        "background: #f6f8fa; color: #57606a; }",
        "code { background: #f6f8fa; padding: 2px 6px; border-radius: 4px; "
        "font-family: 'SF Mono', Consolas, monospace; font-size: 0.9em; color: #1f2328; }",
        "hr { border: none; border-top: 1px solid #d0d7de; margin: 24px 0; }",
        "li { margin: 6px 0; }",
        "strong { color: #0969da; }",
        "</style></head><body>",
    ]

    in_table = False
    in_list = False
    for line in lines:
        stripped = line.strip()
        if not stripped:
            if in_list:
                html_parts.append("</ul>")
                in_list = False
            continue

        # 标题
        if stripped.startswith("# "):
            html_parts.append(f"<h1>{_inline(stripped[2:])}</h1>")
        elif stripped.startswith("## "):
            if in_table:
                html_parts.append("</table>")
                in_table = False
            if in_list:
                html_parts.append("</ul>")
                in_list = False
            html_parts.append(f"<h2>{_inline(stripped[3:])}</h2>")
        elif stripped.startswith("### "):
            if in_table:
                html_parts.append("</table>")
                in_table = False
            html_parts.append(f"<h3>{_inline(stripped[4:])}</h3>")
        elif stripped.startswith("> "):
            html_parts.append(f"<blockquote>{_inline(stripped[2:])}</blockquote>")
        elif stripped.startswith("|"):
            # 表格
            if not in_table:
                html_parts.append("<table>")
                in_table = True
            cells = [c.strip() for c in stripped.split("|")[1:-1]]
            if all(c.startswith("---") or c.startswith(":--") for c in cells):
                continue  # 跳过分隔行
            tag = "th" if cells and cells[0] in ("指标", "数值") else "td"
            row = "".join(f"<{tag}>{_inline(c)}</{tag}>" for c in cells)
            html_parts.append(f"<tr>{row}</tr>")
        elif stripped.startswith("- "):
            if in_table:
                html_parts.append("</table>")
                in_table = False
            if not in_list:
                html_parts.append("<ul>")
                in_list = True
            html_parts.append(f"<li>{_inline(stripped[2:])}</li>")
        elif stripped[0:1].isdigit() and ". " in stripped[:4]:
            if in_table:
                html_parts.append("</table>")
                in_table = False
            if not in_list:
                html_parts.append("<ul>")
                in_list = True
            # 去掉编号
            content = stripped.split(". ", 1)[1] if ". " in stripped else stripped
            html_parts.append(f"<li>{_inline(content)}</li>")
        elif stripped == "---":
            if in_table:
                html_parts.append("</table>")
                in_table = False
            if in_list:
                html_parts.append("</ul>")
                in_list = False
            html_parts.append("<hr>")
        else:
            if in_table:
                html_parts.append("</table>")
                in_table = False
            if in_list:
                html_parts.append("</ul>")
                in_list = False
            # 段落
            html_parts.append(f"<p>{_inline(stripped)}</p>")

    if in_table:
        html_parts.append("</table>")
    if in_list:
        html_parts.append("</ul>")
    html_parts.append("</body></html>")
    return "\n".join(html_parts)


def generate_report_impl(
    db_factory: DbFactory,
    report_path: str,
    exec_mode: str,
    fmt: str = "md",
    limit: int = 20,
    start_time: str | None = None,
    end_time: str | None = None,
    event_types: list[str] | None = None,
) -> str:
    """生成复盘报告文件.

    Args:
        db_factory: 数据库上下文工厂。
        report_path: 报告输出目录。
        exec_mode: 当前执行模式。
        fmt: 报告格式 (md/html)。
        limit: 案例最大条数。
        start_time: 起始时间 (YYYY-MM-DD HH:MM:SS)。
        end_time: 结束时间。
        event_types: 事件类型筛选列表。

    Returns:
        已生成的报告文件名。
    """
    os.makedirs(report_path, exist_ok=True)
    ext = "md" if fmt == "md" else "html"
    filename = f"security_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.{ext}"

    where, params = _build_sql_filter(start_time, end_time, event_types)

    with db_factory() as conn:
        stats = _fetch_stats(conn, where, params)
        cases = _fetch_pipeline_cases(conn, where, params, limit)
        unknown_samples = _fetch_unknown_samples(conn)

    # LLM 建议生成
    stats_for_llm = {
        **stats,
        "unknown_samples": unknown_samples,
    }
    suggestions, llm_used = generate_llm_suggestions(stats_for_llm)

    # 构建覆盖范围描述
    scope_parts = [f"最近 {limit} 条"]
    if start_time and end_time:
        scope_parts.insert(0, f"{start_time} ~ {end_time}")
    elif start_time:
        scope_parts.insert(0, f"{start_time} 至今")
    elif end_time:
        scope_parts.insert(0, f"截至 {end_time}")
    if event_types:
        scope_parts.append(f"事件类型: {', '.join(event_types)}")
    scope_desc = " · ".join(scope_parts)

    md = _build_markdown(stats, cases, suggestions, llm_used, scope_desc, exec_mode)

    if fmt == "html":
        content = _markdown_to_html(md)
    else:
        content = md

    full_path = os.path.join(report_path, filename)
    with open(full_path, "w", encoding="utf-8") as f:
        f.write(content)

    _LOGGER.info("[复盘报告] 生成成功: %s (格式=%s, 案例=%d, LLM=%s)",
                 filename, fmt, len(cases), llm_used)
    return filename
