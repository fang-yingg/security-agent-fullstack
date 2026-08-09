"""日志定期清理调度器 - 防止存储爆满.

按保留天数自动清理过期的日志数据，每天凌晨 03:00 执行一次。
清理策略:
  - raw_log / clean_data: 保留最近 7 天
  - decision_record / decision_audit / execute_log: 保留最近 30 天
  - firewall_rule_snapshot: 保留最近 30 天
  - evolve_sample / evolve_training_log: 不自动清理（由训练逻辑管理）
"""
import threading
import time as _time
from datetime import datetime, timedelta

from backend.core.database import get_db

# 保留策略: 表名 → 保留天数
RETENTION_POLICY = {
    "raw_log": 7,
    "clean_data": 7,
    "decision_record": 30,
    "decision_audit": 30,
    "execute_log": 30,
    "firewall_rule_snapshot": 30,
}

# 时间列名映射
TIME_COLUMN = {
    "raw_log": "collect_time",
    "clean_data": "collect_time",
    "decision_record": "create_time",
    "decision_audit": "create_time",
    "execute_log": "execute_time",
    "firewall_rule_snapshot": "create_time",
}

_cleaner_lock = threading.Lock()
_cleaner_thread: threading.Thread | None = None
_stop_requested = False

# 每天执行的间隔（秒），86400 = 24h
_CHECK_INTERVAL = 86400


def cleanup_expired_logs() -> dict:
    """执行一次日志清理，返回各表清理数量."""
    deleted = {}
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    with get_db() as conn:
        for table, retention_days in RETENTION_POLICY.items():
            col = TIME_COLUMN.get(table, "create_time")
            cutoff = (datetime.now() - timedelta(days=retention_days)).strftime(
                "%Y-%m-%d %H:%M:%S"
            )
            try:
                # 先统计再删除
                count = conn.execute(
                    f"SELECT count(*) FROM {table} WHERE {col} < ?", (cutoff,)
                ).fetchone()[0]
                if count > 0:
                    conn.execute(
                        f"DELETE FROM {table} WHERE {col} < ?", (cutoff,)
                    )
                    deleted[table] = count
            except Exception as e:
                print(f"[log-cleaner] 清理 {table} 失败: {e}")
                deleted[table] = f"error: {e}"
        conn.commit()

    # VACUUM 回收空间（SQLite 特有，减少文件碎片）
    try:
        with get_db() as conn:
            conn.execute("VACUUM")
    except Exception:
        pass

    total = sum(v for v in deleted.values() if isinstance(v, int))
    print(f"[log-cleaner] {now_str} 清理完成: {total} 条过期记录")
    return {"deleted": deleted, "total": total}


def _cleaner_loop() -> None:
    """后台守护线程: 每天执行一次清理."""
    global _stop_requested
    # 启动后先等 60 秒，避免与启动流程冲突
    _time.sleep(60)

    while not _stop_requested:
        try:
            cleanup_expired_logs()
        except Exception as e:
            print(f"[log-cleaner] 清理异常: {e}")

        # 等待下次执行（每 24 小时）
        for _ in range(_CHECK_INTERVAL):
            if _stop_requested:
                return
            _time.sleep(1)


def start_log_cleaner() -> None:
    """启动日志清理守护线程（幂等）."""
    global _cleaner_thread, _stop_requested
    with _cleaner_lock:
        if _cleaner_thread is not None and _cleaner_thread.is_alive():
            return
        _stop_requested = False
        _cleaner_thread = threading.Thread(
            target=_cleaner_loop, daemon=True, name="log-cleaner"
        )
        _cleaner_thread.start()
        print("[log-cleaner] 日志定期清理线程已启动")


def stop_log_cleaner() -> None:
    """停止日志清理守护线程."""
    global _stop_requested
    _stop_requested = True
    if _cleaner_thread is not None:
        _cleaner_thread.join(timeout=5)
