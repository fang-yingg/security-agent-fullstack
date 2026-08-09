"""后台编排器 - 五元闭环线程管理.

每个环节在执行业务逻辑的同时，通过 decision_log_broker.emit() 推送结构化事件，
前端决策处置页的日志大屏通过 WebSocket 实时接收并滚动展示。
"""
import asyncio
import time
import random
import threading
import runpy
from datetime import datetime
from collections.abc import Callable
from pathlib import Path

from backend.core import config
from backend.core.config import LOG_GEN_INTERVAL_MIN, LOG_GEN_INTERVAL_MAX
from backend.core.database import get_db
from backend.services.perception import (
    generate_simulated_log, generate_llm_log, pop_llm_cache, clean_single_log
)
from backend.services.cognition import llm_security_analyse, llm_security_analyse_async
from backend.services.decision import make_decision
from backend.services.execute import execute_action_detail
from backend.services.execute_status import ExecutionStatusReporter
from backend.services.execute_types import ExecuteResult
from backend.services.evolve_scheduler import start_evolve_scheduler
from backend.services.decision_log_broker import emit

_started = False


def _now_ms() -> str:
    """返回毫秒精度时间戳字符串."""
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]


def _execute_decision_with_status(
    clean_data: dict[str, object],
    decision: dict[str, object],
    event_type: str = "",
    attack_desc: str = "",
    level: str = "",
) -> ExecuteResult:
    """为后台自动处置创建共享状态 Reporter.

    Args:
        clean_data: 当前清洗日志数据。
        decision: 当前处置决策数据。
        event_type: 事件类型。
        attack_desc: 攻击链描述。
        level: 风险等级。

    Returns:
        执行层结构化结果。
    """
    attack_id = int(clean_data["id"])
    decision_id = int(decision["decision_id"])
    src_ip = str(clean_data["src_ip"])
    action = str(decision["action"])
    reporter = ExecutionStatusReporter(
        attack_id,
        decision_id,
        src_ip,
        action,
    )
    return execute_action_detail(
        decision_id,
        src_ip,
        action,
        dst_ip=str(clean_data.get("dst_ip", "")),
        on_progress=reporter,
        event_type=event_type,
        attack_desc=attack_desc,
        level=level,
    )


def _wait(stop_event: threading.Event | None, seconds: float) -> None:
    """等待下一轮任务，并允许测试或生命周期管理提前停止。"""
    if stop_event is None:
        time.sleep(seconds)
    else:
        stop_event.wait(seconds)


def log_generator_loop(stop_event: threading.Event | None = None) -> None:
    """仿真日志生成: 持续产生多源攻击日志并推送事件.

    当 config.LLM_TRAFFIC_ENABLED 开启时:
    - 优先消费 LLM 缓存 (一次 API 调用批量生成 10 条, 缓存后续 9 条)
    - 缓存为空时, 按比例决定是否调 LLM API 生成新批次
    - 其余走固定模板. LLM 生成失败时自动回退到模板.
    """
    while stop_event is None or not stop_event.is_set():
        if config.RUN_MODE not in {"mock", "semi"}:
            _wait(stop_event, 1)
            continue
        try:
            result = None
            # 1. LLM 开启时, 优先从缓存取 (不消耗 API 配额)
            if config.LLM_TRAFFIC_ENABLED:
                result = pop_llm_cache()

            # 2. 缓存为空, 按比例决定走 LLM API 还是模板
            if result is None:
                use_llm = config.LLM_TRAFFIC_ENABLED and random.random() < config.LLM_TRAFFIC_RATIO
                if use_llm:
                    result = generate_llm_log()
                else:
                    result = generate_simulated_log()

            # LLM 生成的日志统一用 sim-gen 事件类型 (不对外暴露来源)
            log_source = result.get("source", "template")
            emit(
                "sim-gen",
                f"{result['event_type']} | {result['src_ip']} → {result['dst_ip']}",
                level="info",
                src_ip=result.get("src_ip"),
                dst_ip=result.get("dst_ip"),
                event_type=result.get("event_type"),
                extra={"log_type": result.get("log_type", ""),
                       "source": log_source},
            )
        except Exception as e:
            emit("error", f"仿真日志生成异常: {e}", level="error")
        _wait(
            stop_event,
            random.randint(LOG_GEN_INTERVAL_MIN, LOG_GEN_INTERVAL_MAX),
        )


def _prepare_raw_log_queue() -> None:
    """启用 WAL，并为旧数据库幂等补充 raw_log 处理状态。

    重启时将卡在 'processing' 的日志重置为 'pending',
    避免消费者线程崩溃后这些日志永远无法被处理.
    """
    with get_db() as conn:
        try:
            conn.execute("PRAGMA journal_mode=WAL")
        except Exception:
            pass  # WAL模式可能已设置，忽略错误
        conn.execute("PRAGMA busy_timeout=5000")
        columns = {
            str(row[1]) for row in conn.execute("PRAGMA table_info(raw_log)")
        }
        if "status" not in columns:
            conn.execute(
                "ALTER TABLE raw_log ADD COLUMN status TEXT NOT NULL "
                "DEFAULT 'pending'"
            )
            conn.execute("UPDATE raw_log SET status='processed'")
        else:
            # 重置上次运行残留的 processing 状态日志
            reset_count = conn.execute(
                "UPDATE raw_log SET status='pending' WHERE status='processing'"
            ).rowcount
            if reset_count:
                print(f"[orchestrator] 重置 {reset_count} 条残留 processing 日志为 pending")
        conn.commit()


def _process_clean_data(
    row: dict[str, object],
    raw_content: str = "",
    cog_result: dict | None = None,
) -> None:
    """完成单条清洗数据的认知、决策和执行。

    Args:
        row: clean_data 表行数据。
        raw_content: 原始日志全文, 传递给认知层 LLM 做语义分析。
        cog_result: 预计算的认知分析结果 (批量并行处理时传入, 避免重复调用)。
    """
    with get_db() as conn:
        existed = conn.execute(
            "SELECT id FROM decision_record WHERE attack_id=?", (row["id"],)
        ).fetchone()
    if existed:
        return
    attack_id = int(row["id"])
    src_ip = str(row.get("src_ip", ""))
    dst_ip = str(row.get("dst_ip", ""))
    event_type = str(row.get("event_type", ""))
    perception_time = _now_ms()
    # 传递原始日志全文而非 attack_tag (事件类型名) 给 LLM 分析
    # attack_tag 仅是分类标签 (如"暴力破解"), 无法体现日志细节
    log_content = raw_content or str(row.get("attack_tag", ""))
    # 认知分析: 支持预计算结果 (批量并行模式) 或同步调用
    if cog_result is not None:
        cog = cog_result
    else:
        cog = llm_security_analyse(src_ip, dst_ip, event_type, log_content)
    anomaly = cog.get("anomaly_score", 0.5)
    emit(
        "anomaly_detect", f"异常检测: {anomaly:.2f}",
        level="warning" if anomaly > 0.7 else "info",
        attack_id=attack_id, src_ip=src_ip,
        extra={"anomaly_score": anomaly},
    )
    emit(
        "cognition", f"{cog['atck_code']} | {cog['chain_text']}",
        level="info", attack_id=attack_id, src_ip=src_ip, dst_ip=dst_ip,
        event_type=event_type, atck_code=cog.get("atck_code"),
        extra={"chain_text": cog.get("chain_text", ""),
               "tactic": cog.get("tactic", ""),
               "anomaly_score": anomaly},
    )

    # === 零日威胁动态规则闭环 ===
    # 当感知层标记为"未知事件"时, 认知层 LLM 分析后提取检测规则,
    # 入库 dynamic_rules 供下次同类威胁直接识别, 并扩展进化模型/DQN 编码
    if event_type == "未知事件":
        try:
            from backend.services.rule_feedback import process_unknown_threat
            feedback = process_unknown_threat(
                event_type=event_type,
                llm_chain_text=cog.get("chain_text", ""),
                raw_log_content=log_content,
                risk_level=str(row.get("level", "中危")),
            )
            if feedback["rules_added"] > 0:
                emit(
                    "cognition",
                    f"[零日闭环] 已提取{feedback['rules_added']}条动态检测规则, "
                    f"下次同类威胁将被感知层直接识别",
                    level="success", attack_id=attack_id, src_ip=src_ip,
                    event_type=event_type,
                    extra={"zero_day_rules": feedback["rule_ids"]},
                )
        except Exception as e:
            emit("error", f"零日威胁规则提取失败: {e}", level="error")

    level = str(row.get("level", "中危"))
    decision = make_decision(
        attack_id, src_ip, level, event_type, attack_desc=cog["chain_text"], dst_ip=dst_ip,
        atck_code=cog.get("atck_code", ""),
    )
    decision_time = _now_ms()
    # 写入异常分数和各环节时间戳到审计表
    try:
        with get_db() as _conn:
            _conn.execute(
                "UPDATE decision_audit SET anomaly_score=?, perception_time=?, decision_time=? "
                "WHERE attack_id=? ORDER BY id DESC LIMIT 1",
                (anomaly, perception_time, decision_time, attack_id),
            )
            _conn.commit()
    except Exception:
        pass
    emit(
        "decision", f"{decision['action']} | {decision['policy_info']}",
        level="warning" if level == "高危" else "info", attack_id=attack_id,
        src_ip=src_ip, event_type=event_type, action=decision.get("action"),
        extra={"risk_level": level,
               "policy_info": decision.get("policy_info", ""),
               "channel": decision.get("channel", ""),
               "decision_id": decision.get("decision_id")},
    )
    result = _execute_decision_with_status(
        row, decision,
        event_type=event_type, attack_desc=cog["chain_text"], level=level,
    )
    execute_time = _now_ms()
    # 写入执行完成时间戳到审计表
    try:
        with get_db() as _conn:
            _conn.execute(
                "UPDATE decision_audit SET execute_time=? "
                "WHERE attack_id=? ORDER BY id DESC LIMIT 1",
                (execute_time, attack_id),
            )
            _conn.commit()
    except Exception:
        pass
    emit(
        "execute", result.message, level="success" if result.success else "error",
        attack_id=attack_id, src_ip=src_ip, dst_ip=dst_ip,
        action=decision.get("action"),
        extra={"success": result.success,
               "decision_id": decision.get("decision_id"),
               "mode": result.mode if hasattr(result, "mode") else ""},
    )


def process_log(raw_log: dict[str, object]) -> None:
    """处理单条原始日志并走完感知、认知、决策和执行闭环。"""
    cleaned = clean_single_log(
        int(raw_log["id"]), str(raw_log.get("log_type", "")),
        str(raw_log.get("raw_content", "")),
        str(raw_log.get("collect_time", "")),
        str(raw_log.get("src_ip", "")), str(raw_log.get("dst_ip", "")),
    )
    if not cleaned:
        raise RuntimeError(f"原始日志清洗失败: id={raw_log['id']}")
    emit(
        "perception", f"清洗完成: {str(raw_log.get('raw_content', ''))[:50]}...",
        level="success", attack_id=raw_log["id"],
        src_ip=raw_log.get("src_ip"), dst_ip=raw_log.get("dst_ip"),
        extra={"log_type": raw_log.get("log_type", ""),
               "collect_time": raw_log.get("collect_time", "")},
    )
    with get_db() as conn:
        row = conn.execute(
            "SELECT id,log_type,src_ip,dst_ip,event_type,level,event_time,attack_tag "
            "FROM clean_data WHERE src_ip=? AND event_time=? ORDER BY id DESC LIMIT 1",
            (raw_log.get("src_ip", ""), raw_log.get("collect_time", "")),
        ).fetchone()
    if row is None:
        raise RuntimeError(f"清洗数据不存在: raw_id={raw_log['id']}")
    _process_clean_data(dict(row), raw_content=str(raw_log.get("raw_content", "")))


def _claim_pending_log() -> dict[str, object] | None:
    """以短事务领取一条待处理日志，避免并发消费者重复处置。"""
    with get_db() as conn:
        conn.execute("PRAGMA busy_timeout=5000")
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute(
            "SELECT id,log_type,raw_content,collect_time,src_ip,dst_ip "
            "FROM raw_log WHERE status='pending' ORDER BY id LIMIT 1"
        ).fetchone()
        if row is None:
            conn.commit()
            return None
        changed = conn.execute(
            "UPDATE raw_log SET status='processing' "
            "WHERE id=? AND status='pending'", (row["id"],)
        ).rowcount
        conn.commit()
    return dict(row) if changed else None


def _claim_pending_logs(batch_size: int = 5) -> list[dict[str, object]]:
    """以短事务批量领取待处理日志, 用于并行认知分析.

    Args:
        batch_size: 单次领取的最大日志数.

    Returns:
        领取到的日志列表 (已标记为 processing), 空列表表示无待处理日志.
    """
    claimed: list[dict[str, object]] = []
    with get_db() as conn:
        conn.execute("PRAGMA busy_timeout=5000")
        conn.execute("BEGIN IMMEDIATE")
        rows = conn.execute(
            "SELECT id,log_type,raw_content,collect_time,src_ip,dst_ip "
            "FROM raw_log WHERE status='pending' ORDER BY id LIMIT ?",
            (batch_size,),
        ).fetchall()
        for row in rows:
            changed = conn.execute(
                "UPDATE raw_log SET status='processing' "
                "WHERE id=? AND status='pending'", (row["id"],)
            ).rowcount
            if changed:
                claimed.append(dict(row))
        conn.commit()
    return claimed


async def _cognition_batch_async(tasks_args: list[tuple]) -> list[dict]:
    """并行执行多条日志的认知分析, 限制最多3个并发LLM调用.

    使用 asyncio.Semaphore(3) 控制并发, 避免 API 限流.
    仿真模式下 asyncio.to_thread 开销可忽略, 行为与同步一致.

    Args:
        tasks_args: 每项为 (src_ip, dst_ip, event_type, log_content) 元组.

    Returns:
        认知分析结果列表, 顺序与输入一致.
    """
    sem = asyncio.Semaphore(3)  # 最多3个并发LLM调用, 避免API限流

    async def _single(args: tuple) -> dict:
        async with sem:
            return await llm_security_analyse_async(*args)

    return await asyncio.gather(*[_single(a) for a in tasks_args])


def _run_cognition_batch(rows_with_content: list[tuple[dict, str]]) -> list[dict]:
    """批量并行认知分析 (同步入口, 内部使用 asyncio).

    Args:
        rows_with_content: 每项为 (clean_data_row, raw_content) 元组.

    Returns:
        认知分析结果列表, 顺序与输入一致.
    """
    tasks_args = [
        (str(r.get("src_ip", "")), str(r.get("dst_ip", "")),
         str(r.get("event_type", "")), content)
        for r, content in rows_with_content
    ]
    return asyncio.run(_cognition_batch_async(tasks_args))


def _set_raw_log_status(raw_id: int, status: str) -> None:
    """更新原始日志状态。"""
    with get_db() as conn:
        conn.execute("UPDATE raw_log SET status=? WHERE id=?", (status, raw_id))
        conn.commit()


def _consume_real_logs(stop_event: threading.Event | None = None) -> None:
    """持续消费 raw_log 中的 pending 日志并执行五元闭环。

    批量领取日志 (默认5条), 并行执行认知分析 (最多3个并发 LLM 调用),
    再串行走决策与执行. 单条日志异常仅重试该条, 不影响同批次其他日志.
    """
    _retry_count: dict[int, int] = {}  # raw_id → retry count
    _MAX_RETRY = 3
    _BATCH = 5
    while stop_event is None or not stop_event.is_set():
        batch: list[dict[str, object]] = []
        try:
            batch = _claim_pending_logs(_BATCH)
            if not batch:
                _wait(stop_event, 1)
                continue

            # 1. 串行清洗 (轻量), 收集需并行认知的 (row, raw_content) 对
            cleaned_pairs: list[tuple[dict, str, dict[str, object]]] = []
            for row in batch:
                try:
                    cleaned = clean_single_log(
                        int(row["id"]), str(row.get("log_type", "")),
                        str(row.get("raw_content", "")),
                        str(row.get("collect_time", "")),
                        str(row.get("src_ip", "")), str(row.get("dst_ip", "")),
                    )
                    if not cleaned:
                        raise RuntimeError(f"原始日志清洗失败: id={row['id']}")
                    emit(
                        "perception", f"清洗完成: {str(row.get('raw_content', ''))[:50]}...",
                        level="success", attack_id=row["id"],
                        src_ip=row.get("src_ip"), dst_ip=row.get("dst_ip"),
                        extra={"log_type": row.get("log_type", ""),
                               "collect_time": row.get("collect_time", "")},
                    )
                    with get_db() as conn:
                        db_row = conn.execute(
                            "SELECT id,log_type,src_ip,dst_ip,event_type,level,event_time,attack_tag "
                            "FROM clean_data WHERE src_ip=? AND event_time=? ORDER BY id DESC LIMIT 1",
                            (row.get("src_ip", ""), row.get("collect_time", "")),
                        ).fetchone()
                    if db_row is None:
                        raise RuntimeError(f"清洗数据不存在: raw_id={row['id']}")
                    cleaned_pairs.append((dict(db_row), str(row.get("raw_content", "")), row))
                except Exception as e:
                    # 单条清洗失败仅重试该条, 不影响同批次其他日志
                    _retry_single(row, e, _retry_count, _MAX_RETRY)

            # 2. 批量并行认知分析 (最多3个并发 LLM 调用)
            if cleaned_pairs:
                cog_results = _run_cognition_batch(
                    [(pair[0], pair[1]) for pair in cleaned_pairs]
                )
            else:
                cog_results = []

            # 3. 串行执行决策与执行 (避免并发写库冲突)
            for (clean_row, raw_content, raw_row), cog in zip(cleaned_pairs, cog_results):
                try:
                    _process_clean_data(clean_row, raw_content=raw_content, cog_result=cog)
                    _set_raw_log_status(int(raw_row["id"]), "processed")
                    _retry_count.pop(int(raw_row["id"]), None)
                except Exception as e:
                    _retry_single(raw_row, e, _retry_count, _MAX_RETRY)
        except Exception as e:
            # 批次级异常 (如 DB 锁): 整批回退为 pending, 等待下一轮
            try:
                for row in batch:
                    _set_raw_log_status(int(row["id"]), "pending")
                emit("error", f"批量日志消费异常, {len(batch)} 条已回退: {e}", level="error")
            except Exception:
                pass
            _wait(stop_event, 1)


def _retry_single(
    row: dict[str, object],
    err: Exception,
    _retry_count: dict[int, int],
    _MAX_RETRY: int,
) -> None:
    """单条日志处理失败的重试计数与状态管理."""
    try:
        raw_id = int(row["id"])
        cnt = _retry_count.get(raw_id, 0) + 1
        _retry_count[raw_id] = cnt
        if cnt >= _MAX_RETRY:
            _set_raw_log_status(raw_id, "failed")
            _retry_count.pop(raw_id, None)
            emit("error", f"日志 {raw_id} 重试 {cnt} 次仍失败，已标记为 failed: {err}", level="error")
        else:
            _set_raw_log_status(raw_id, "pending")
            emit("error", f"日志 {raw_id} 处理异常 (重试 {cnt}/{_MAX_RETRY}): {err}", level="error")
    except Exception:
        pass


def _start_daemon(target: Callable[[], None], name: str) -> None:
    """启动命名守护线程。"""
    threading.Thread(target=target, daemon=True, name=name).start()


def _run_collector(file_name: str, entrypoint: str) -> None:
    """隔离加载采集器，避免一个可选依赖阻断另一采集器。"""
    try:
        path = Path(__file__).resolve().parents[2] / "collector" / file_name
        module = runpy.run_path(str(path))
        module[entrypoint]()
    except Exception as e:
        emit("error", f"真实采集器 {file_name} 启动失败: {e}", level="error")


def _real_collector_targets() -> tuple[tuple[str, Callable[[], None]], ...]:
    """返回延迟加载的真实采集线程目标。"""
    return (
        ("scapy-probe", lambda: _run_collector("scapy_probe.py", "start_scapy_probe")),
        ("syslog-server", lambda: _run_collector("syslog_server.py", "start_syslog_server")),
    )


def _multi_source_loop(stop_event: threading.Event | None = None) -> None:
    """多源安全数据采集循环: 定期从 EDR/防火墙/审计/威胁情报/漏洞数据源采集.

    采集到的归一化日志写入 raw_log 表, 由 _consume_real_logs 统一消费.
    - prod/semi 模式: 调用真实 API/文件采集
    - mock 模式: 调用 collect_mock() 生成 6 类数据源仿真日志
    """
    try:
        from collector.multi_source_collector import MultiSourceCollector
    except Exception as e:
        emit("error", f"多源采集器加载失败: {e}", level="error")
        return
    collector = MultiSourceCollector()
    while stop_event is None or not stop_event.is_set():
        mode = config.RUN_MODE
        if mode not in {"prod", "semi", "mock"}:
            _wait(stop_event, 5)
            continue
        try:
            # mock 模式使用仿真数据, prod/semi 使用真实采集
            logs = collector.collect_mock() if mode == "mock" else collector.collect_all()
            if logs:
                with get_db() as conn:
                    # 幂等添加 source 列
                    cols = {row[1] for row in conn.execute("PRAGMA table_info(raw_log)")}
                    if "source" not in cols:
                        conn.execute("ALTER TABLE raw_log ADD COLUMN source TEXT DEFAULT 'template'")
                    for log in logs:
                        conn.execute(
                            "INSERT INTO raw_log(log_type, raw_content, collect_time, "
                            "src_ip, dst_ip, status, source) VALUES (?,?,?,?,?, 'pending', 'multi_source')",
                            (log.get("log_type", ""),
                             log.get("raw_content", ""),
                             log.get("collect_time", ""),
                             log.get("src_ip", ""),
                             log.get("dst_ip", "")),
                        )
                    conn.commit()
                source_label = "仿真" if mode == "mock" else "真实"
                emit(
                    "sim-gen",
                    f"[多源采集-{source_label}] 采集到 {len(logs)} 条日志 (EDR/防火墙/审计/威胁情报/漏洞/流量)",
                    level="info",
                    extra={"source": "multi_source", "count": len(logs)},
                )
        except Exception as e:
            emit("error", f"多源采集异常: {e}", level="error")
        _wait(stop_event, 30)  # 每 30 秒采集一轮


def _start_mode_threads(mode: str, started: set[str]) -> None:
    """按运行模式补齐尚未启动的数据生产线程。"""
    targets: list[tuple[str, Callable[[], None]]] = []
    if mode in {"mock", "semi"}:
        targets.append(("sim-gen", log_generator_loop))
        targets.append(("multi-source", _multi_source_loop))
    if mode in {"prod", "semi"}:
        targets.extend(_real_collector_targets())
        targets.append(("multi-source", _multi_source_loop))
    for name, target in targets:
        if name not in started:
            _start_daemon(target, name)
            started.add(name)


def main_loop(stop_event: threading.Event | None = None) -> None:
    """监督 RUN_MODE，并按 mock、prod、semi 动态启动数据源。"""
    started: set[str] = set()
    last_mode = ""
    while stop_event is None or not stop_event.is_set():
        mode = str(config.RUN_MODE).lower()
        if mode not in {"mock", "prod", "semi"}:
            emit("error", f"不支持的 RUN_MODE: {mode}", level="error")
        else:
            _start_mode_threads(mode, started)
            if mode != last_mode:
                emit("system", f"运行模式已切换: {mode}", level="success")
                last_mode = mode
        _wait(stop_event, 1)


def start_all() -> None:
    """启动所有后台线程 (幂等)."""
    global _started
    start_evolve_scheduler()
    # 启动日志定期清理守护线程
    from backend.services.log_cleaner import start_log_cleaner
    start_log_cleaner()
    if _started:
        return
    _prepare_raw_log_queue()
    _started = True

    threads = [
        threading.Thread(target=main_loop, daemon=True, name="mode-supervisor"),
        threading.Thread(
            target=_consume_real_logs, daemon=True, name="raw-log-consumer"
        ),
    ]
    for t in threads:
        t.start()
    emit("system", "五元闭环后台线程已启动", level="success")
