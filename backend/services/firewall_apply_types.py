"""防火墙应用结果与快照查询类型."""

import sqlite3
from dataclasses import dataclass


@dataclass(frozen=True)
class FirewallApplyResult:
    """防火墙规则应用结果."""

    success: bool
    changed: bool
    message: str
    status: str
    snapshot_id: int | None = None
    retryable: bool = False
    command_invocation_count: int = 0
    attempt_count: int = 0


def latest_snapshot(
    conn: sqlite3.Connection,
    decision_id: int,
) -> sqlite3.Row | None:
    """优先读取执行日志已关联的最新快照.

    Args:
        conn: 当前数据库连接。
        decision_id: 决策记录 ID。

    Returns:
        最新关联快照，不存在时返回 ``None``。
    """
    row = conn.execute(
        "SELECT s.* FROM execute_log l JOIN firewall_rule_snapshot s "
        "ON s.id=l.firewall_snapshot_id WHERE l.decision_id=? "
        "AND l.firewall_snapshot_id IS NOT NULL ORDER BY l.id DESC LIMIT 1",
        (decision_id,),
    ).fetchone()
    return row or conn.execute(
        "SELECT * FROM firewall_rule_snapshot WHERE decision_id=? "
        "ORDER BY attempt_no DESC LIMIT 1",
        (decision_id,),
    ).fetchone()
