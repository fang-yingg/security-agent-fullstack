"""通用执行日志、黑名单与快照持久化."""
import logging
import sqlite3
import time
from collections.abc import Callable
from contextlib import AbstractContextManager

from backend.core.config import ROLLBACK_WINDOW_SECONDS
from backend.core.database import get_db

_LOGGER = logging.getLogger(__name__)
DbFactory = Callable[[], AbstractContextManager[sqlite3.Connection]]


def record_execution(
    decision_id: int,
    src_ip: str,
    action: str,
    result_text: str,
    now: str,
    ban_info: tuple[str, str] | None,
    snapshot_id: int | None = None,
    *,
    success: bool = True,
    db_factory: DbFactory | None = None,
) -> None:
    """记录通用执行结果与可选黑名单.

    Args:
        decision_id: 决策记录 ID。
        src_ip: 攻击源 IP。
        action: 处置动作。
        result_text: 最终执行结果文本。
        now: 执行时间文本。
        ban_info: 成功封禁时的原因与期限。
        snapshot_id: 可选的防火墙快照 ID。
        success: 执行是否成功 (用于精确统计处置成功率)。
        db_factory: 可选数据库上下文工厂。
    """
    factory = db_factory or get_db
    success_val = 1 if success else 0
    with factory() as conn:
        if ban_info is not None and "封禁" in action:
            conn.execute(
                "INSERT INTO black_ip(ip_addr, ban_reason, ban_start, ban_end, "
                "firewall_snapshot_id) VALUES (?,?,?,?,?)",
                (src_ip, ban_info[0], now, ban_info[1], snapshot_id),
            )
        if snapshot_id is not None:
            applied_at = int(time.time())
            conn.execute(
                "INSERT INTO execute_log(decision_id, exec_action, exec_result, "
                "exec_time, firewall_snapshot_id, success) VALUES (?,?,?,?,?,?)",
                (decision_id, action, result_text, now, snapshot_id, success_val),
            )
            conn.execute(
                "UPDATE firewall_rule_snapshot SET status='applied',applied_at=?,"
                "rollback_deadline=? "
                "WHERE id=?",
                (applied_at, applied_at + ROLLBACK_WINDOW_SECONDS, snapshot_id),
            )
        else:
            conn.execute(
                "INSERT INTO execute_log(decision_id, exec_action, exec_result, exec_time, success) "
                "VALUES (?,?,?,?,?)",
                (decision_id, action, result_text, now, success_val),
            )
        conn.commit()


def create_generic_snapshot(
    decision_id: int,
    src_ip: str,
    action: str,
    original_rules: str,
    applied_rule: str = "",
    rule_comment: str = "",
    *,
    db_factory: DbFactory | None = None,
) -> int | None:
    """为封禁或隔离操作创建通用防火墙快照.

    Args:
        decision_id: 决策记录 ID。
        src_ip: 源 IP。
        action: 处置动作。
        original_rules: 操作前规则文本。
        applied_rule: 将要应用的规则文本。
        rule_comment: 规则身份注释。
        db_factory: 可选数据库上下文工厂。

    Returns:
        快照 ID；创建失败时返回 ``None``。
    """
    factory = db_factory or get_db
    now_ts = int(time.time())
    try:
        with factory() as conn:
            attempt_no = int(conn.execute(
                "SELECT COALESCE(MAX(attempt_no),0)+1 FROM firewall_rule_snapshot "
                "WHERE decision_id=?",
                (decision_id,),
            ).fetchone()[0])

            # === 插入前先检查是否存在同 src_ip 的活跃快照, 避免唯一索引冲突 ===
            # 唯一索引 uq_fw_snapshot_src_ip ON firewall_rule_snapshot(src_ip)
            #   WHERE status IN ('prepared', 'applied', 'reconcile_required')
            existing = conn.execute(
                "SELECT id FROM firewall_rule_snapshot "
                "WHERE src_ip=? AND status IN ('prepared', 'applied', 'reconcile_required')",
                (src_ip,),
            ).fetchone()
            if existing is not None:
                # 将旧记录标记为 'superseded', 释放唯一索引占用
                conn.execute(
                    "UPDATE firewall_rule_snapshot SET status='superseded' "
                    "WHERE src_ip=? AND status IN ('prepared', 'applied', 'reconcile_required')",
                    (src_ip,),
                )
                _LOGGER.info(
                    "快照更新: src_ip=%s 存在活跃记录(id=%s), 已标记为 superseded 后新增",
                    src_ip, existing["id"],
                )
            else:
                _LOGGER.info("快照新增: src_ip=%s 无活跃记录, 直接插入", src_ip)

            # === 插入新快照, try-except 兜底唯一索引冲突 ===
            try:
                cursor = conn.execute(
                    "INSERT INTO firewall_rule_snapshot(decision_id, attempt_no, src_ip, "
                    "original_rules, applied_rule, rule_comment, status, created_at) "
                    "VALUES (?,?,?,?,?,?,'prepared',?)",
                    (decision_id, attempt_no, src_ip, original_rules,
                     applied_rule, rule_comment, now_ts),
                )
                conn.commit()
                return int(cursor.lastrowid)
            except sqlite3.IntegrityError as ie:
                # 兜底: 预检查与 INSERT 之间仍可能因并发触发唯一约束冲突
                _LOGGER.warning(
                    "快照插入唯一约束冲突, 兜底 UPDATE 后重试: src_ip=%s, err=%s",
                    src_ip, ie,
                )
                conn.execute(
                    "UPDATE firewall_rule_snapshot SET status='superseded' "
                    "WHERE src_ip=? AND status IN ('prepared', 'applied', 'reconcile_required')",
                    (src_ip,),
                )
                cursor = conn.execute(
                    "INSERT INTO firewall_rule_snapshot(decision_id, attempt_no, src_ip, "
                    "original_rules, applied_rule, rule_comment, status, created_at) "
                    "VALUES (?,?,?,?,?,?,'prepared',?)",
                    (decision_id, attempt_no, src_ip, original_rules,
                     applied_rule, rule_comment, now_ts),
                )
                conn.commit()
                _LOGGER.info("快照兜底更新成功: src_ip=%s, new_id=%s",
                             src_ip, cursor.lastrowid)
                return int(cursor.lastrowid)
    except Exception:
        _LOGGER.exception(
            "通用快照创建失败: decision_id=%s, action=%s", decision_id, action
        )
        return None


def update_snapshot_error(
    snapshot_id: int,
    error_message: str,
    *,
    status: str = "apply_failed",
    db_factory: DbFactory | None = None,
) -> None:
    """把通用快照更新为明确应用失败.

    Args:
        snapshot_id: 防火墙快照 ID。
        error_message: 失败诊断。
        status: ``apply_failed`` 或 ``reconcile_required``。
        db_factory: 可选数据库上下文工厂。

    Raises:
        ValueError: 状态不属于允许的保守失败状态。
    """
    if status not in {"apply_failed", "reconcile_required"}:
        raise ValueError(f"快照失败状态非法: {status!r}")
    factory = db_factory or get_db
    try:
        with factory() as conn:
            conn.execute(
                "UPDATE firewall_rule_snapshot SET status=?, "
                "error_message=? WHERE id=?",
                (status, error_message, snapshot_id),
            )
            conn.commit()
    except Exception:
        _LOGGER.exception("快照错误状态更新失败: snapshot_id=%s", snapshot_id)


def record_firewall_degraded_summary(
    decision_id: int,
    src_ip: str,
    action: str,
    result_text: str,
    now: str,
    cycle_snapshot_id: int,
    *,
    success: bool = False,
    db_factory: DbFactory | None = None,
) -> bool:
    """按周期末次快照业务键幂等写入防火墙降级汇总.

    Args:
        decision_id: 决策记录 ID。
        src_ip: 攻击源 IP（仅用于明确业务上下文）。
        action: 原始处置动作。
        result_text: 降级仿真与诊断汇总。
        now: 执行时间文本。
        cycle_snapshot_id: 当前执行周期末次快照 ID。
        success: 降级仿真是否成功 (默认 False, 因原始执行已失败)。
        db_factory: 可选数据库上下文工厂。

    Returns:
        本次新写入返回 True；同周期已存在或写入失败返回 False。
    """
    del src_ip
    factory = db_factory or get_db
    exec_action = (
        f"[降级仿真][cycle_snapshot_id={cycle_snapshot_id}] {action}"
    )
    success_val = 1 if success else 0
    try:
        with factory() as conn:
            existing = conn.execute(
                "SELECT id FROM execute_log WHERE decision_id=? AND exec_action=? "
                "LIMIT 1",
                (decision_id, exec_action),
            ).fetchone()
            if existing is not None:
                return False
            conn.execute(
                "INSERT INTO execute_log(decision_id,exec_action,exec_result,exec_time,"
                "firewall_snapshot_id, success) VALUES (?,?,?,?,NULL,?)",
                (decision_id, exec_action, result_text, now, success_val),
            )
            conn.commit()
            return True
    except Exception:
        _LOGGER.exception(
            "防火墙降级汇总写入失败: decision_id=%s, cycle_snapshot_id=%s",
            decision_id,
            cycle_snapshot_id,
        )
        return False
