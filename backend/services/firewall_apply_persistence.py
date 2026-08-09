"""防火墙应用阶段的快照与诊断日志持久化."""
import logging
import sqlite3
import time

from backend.services.firewall_apply_types import FirewallApplyResult

_LOGGER = logging.getLogger(__name__)


def log_snapshot(
    conn: sqlite3.Connection,
    decision_id: int,
    snapshot_id: int,
    message: str,
    exec_time: str,
) -> None:
    """幂等写入快照关联日志并确认结果存在.

    Args:
        conn: 当前事务连接。
        decision_id: 决策记录 ID。
        snapshot_id: 防火墙快照 ID。
        message: 诊断信息。
        exec_time: 执行时间文本。

    Raises:
        sqlite3.DatabaseError: 唯一冲突后仍找不到关联日志。
    """
    conn.execute(
        "INSERT OR IGNORE INTO execute_log(decision_id, exec_action, exec_result, "
        "exec_time, firewall_snapshot_id) VALUES (?, 'iptables_block', ?, ?, ?)",
        (decision_id, message, exec_time, snapshot_id),
    )
    row = conn.execute(
        "SELECT id FROM execute_log WHERE decision_id=? AND firewall_snapshot_id=?",
        (decision_id, snapshot_id),
    ).fetchone()
    if row is None:
        raise sqlite3.DatabaseError("关联执行日志写入失败")


def create_finished_snapshot(
    conn: sqlite3.Connection,
    decision_id: int,
    attempt_no: int,
    src_ip: str,
    saved: str,
    status: str,
    message: str,
    exec_time: str,
) -> int | None:
    """创建完成态快照及关联诊断日志.

    Args:
        conn: 当前事务连接。
        decision_id: 决策记录 ID。
        attempt_no: 全局单调尝试序号。
        src_ip: 攻击源 IP。
        saved: 原始规则快照。
        status: 完成状态。
        message: 诊断信息。
        exec_time: 执行时间文本。

    Returns:
        快照 ID；事务失败时返回 ``None``。
    """
    try:
        cursor = conn.execute(
            "INSERT INTO firewall_rule_snapshot(decision_id, attempt_no, src_ip, "
            "original_rules, status, created_at, error_message) VALUES (?,?,?,?,?,?,?)",
            (decision_id, attempt_no, src_ip, saved, status, int(time.time()), message),
        )
        snapshot_id = int(cursor.lastrowid)
        log_snapshot(conn, decision_id, snapshot_id, message, exec_time)
        conn.commit()
        return snapshot_id
    except Exception:
        conn.rollback()
        _LOGGER.exception("完成态快照写入失败: decision_id=%s", decision_id)
        return None


def record_failure(
    conn: sqlite3.Connection,
    decision_id: int,
    snapshot_id: int,
    status: str,
    message: str,
    exec_time: str,
    retryable: bool = False,
    command_count: int = 0,
    attempt_count: int = 0,
) -> FirewallApplyResult:
    """尽力原子记录失败快照和关联日志.

    Args:
        conn: 当前事务连接。
        decision_id: 决策记录 ID。
        snapshot_id: 防火墙快照 ID。
        status: 最终快照状态。
        message: 失败诊断文本。
        exec_time: 执行时间文本。
        retryable: 是否允许顶层再试一次。
        command_count: 本周期外部命令调用数。
        attempt_count: 是否真正进入动作状态机。

    Returns:
        结构化失败结果。
    """
    try:
        conn.execute(
            "UPDATE firewall_rule_snapshot SET status=?, error_message=? WHERE id=?",
            (status, message, snapshot_id),
        )
        log_snapshot(conn, decision_id, snapshot_id, message, exec_time)
        conn.commit()
    except Exception:
        conn.rollback()
        _LOGGER.exception("快照失败状态写入失败: snapshot_id=%s", snapshot_id)
    return FirewallApplyResult(
        False, False, message, status, snapshot_id,
        retryable=retryable, command_invocation_count=command_count,
        attempt_count=attempt_count,
    )
