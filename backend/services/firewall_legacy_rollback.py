"""legacy iptables 防火墙回滚状态机."""

import logging
import sqlite3
from collections.abc import Callable
from datetime import datetime
from typing import TypeVar

from backend.services.firewall_runtime import (
    FIREWALL_LOCK,
    CommandResult,
    DbFactory,
    build_rule_commands,
    check_state,
    command_summary,
)

FirewallResult = TypeVar("FirewallResult")
ResultFactory = Callable[[bool, bool, str, str, int | None], FirewallResult]
LatestSnapshot = Callable[[sqlite3.Connection, int], sqlite3.Row | None]
CommandRunner = Callable[[list[str]], CommandResult]
_LOGGER = logging.getLogger(__name__)


def _failure(
    result_factory: ResultFactory[FirewallResult],
    message: str,
    snapshot_id: int | None = None,
) -> FirewallResult:
    """构造未改变系统状态的回滚失败结果.

    Args:
        result_factory: 防火墙结果对象工厂
        message: 可诊断失败信息
        snapshot_id: 可选快照 ID

    Returns:
        回滚失败结果
    """
    return result_factory(
        False,
        False,
        message,
        "rollback_failed",
        snapshot_id,
    )


def rollback_iptables(
    decision_id: int,
    db_factory: DbFactory,
    run_command: CommandRunner,
    latest_snapshot: LatestSnapshot,
    result_factory: ResultFactory[FirewallResult],
) -> FirewallResult:
    """回滚指定决策的 iptables 封禁规则.

    Args:
        decision_id: 决策记录 ID
        db_factory: 数据库上下文工厂
        run_command: 可替换的命令执行入口
        latest_snapshot: 最新防火墙快照查询函数
        result_factory: 防火墙结果对象工厂

    Returns:
        防火墙规则回滚结果
    """
    with FIREWALL_LOCK:
        try:
            with db_factory() as conn:
                if isinstance(conn, sqlite3.Connection):
                    conn.row_factory = sqlite3.Row
                snapshot = latest_snapshot(conn, decision_id)
                if snapshot is None:
                    return _failure(
                        result_factory,
                        f"未找到决策 {decision_id} 的防火墙快照",
                    )

                snapshot_id = int(snapshot["id"])
                status = snapshot["status"]
                if status != "applied":
                    return _failure(
                        result_factory,
                        f"快照状态为 {status}，不可回滚（仅 applied 状态可回滚）",
                        snapshot_id,
                    )

                src_ip = snapshot["src_ip"]
                rule_comment = snapshot["rule_comment"]
                if not rule_comment:
                    return _failure(
                        result_factory,
                        "快照中 rule_comment 为空，无法构造删除命令",
                        snapshot_id,
                    )

                _, check, delete = build_rule_commands(src_ip, rule_comment)
                check_result = run_command(check)
                if check_state(check_result) != "present":
                    return _failure(
                        result_factory,
                        f"规则已不存在于系统中；-C {command_summary(check_result)}",
                        snapshot_id,
                    )

                delete_result = run_command(delete)
                if not delete_result.started:
                    detail = delete_result.error or delete_result.stderr
                    return _failure(
                        result_factory,
                        f"iptables -D 命令未启动: {detail}",
                        snapshot_id,
                    )

                verify_result = run_command(check)
                verify_state = check_state(verify_result)
                if verify_state == "present":
                    return _failure(
                        result_factory,
                        f"删除后规则仍存在；-C {command_summary(verify_result)}",
                        snapshot_id,
                    )
                if verify_state == "unknown":
                    return _failure(
                        result_factory,
                        f"删除后规则状态无法确认；-C {command_summary(verify_result)}",
                        snapshot_id,
                    )

                rolled_back_at = int(datetime.now().timestamp())
                try:
                    conn.execute(
                        "UPDATE firewall_rule_snapshot SET status='rolled_back', "
                        "rolled_back_at=?, error_message=NULL WHERE id=?",
                        (rolled_back_at, snapshot_id),
                    )
                    conn.execute(
                        "INSERT INTO execute_log(decision_id, exec_action, exec_result, "
                        "exec_time, firewall_snapshot_id) VALUES (?,?,?,?,?)",
                        (
                            decision_id,
                            "iptables_rollback",
                            f"回滚成功: 规则 {src_ip} 已从 iptables 删除",
                            datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                            snapshot_id,
                        ),
                    )
                    conn.commit()
                except Exception:
                    conn.rollback()
                    _LOGGER.exception("回滚快照更新失败: snapshot_id=%s", snapshot_id)
                    return _failure(
                        result_factory,
                        "回滚成功但快照状态更新失败",
                        snapshot_id,
                    )

                return result_factory(
                    True,
                    True,
                    f"iptables 回滚成功: {src_ip} 规则已删除",
                    "rolled_back",
                    snapshot_id,
                )
        except Exception:
            _LOGGER.exception("回滚操作数据库访问失败: decision_id=%s", decision_id)
            return _failure(result_factory, "回滚操作数据库访问失败")
