"""执行层回滚资格、快照平台识别与统一分派。"""
import ipaddress
import platform
import re
import shlex
from typing import Literal

from backend.services.execute_types import ExecuteResult
from backend.services.execute_windows_rollback import parse_windows_snapshot_identity
from backend.services.firewall_runtime import DbFactory
from backend.services.firewall_rollback import FirewallRollbackResult

ROLLBACKABLE_ACTIONS: set[str] = {"封禁攻击源IP", "隔离受害主机"}
UNROLLBACKABLE_REASONS: dict[str, str] = {
    "临时黑名单限流": "低风险，临时性",
    "持续监控行为": "无副作用",
    "仅记录告警, 持续观测": "无副作用",
    "漏洞一键巡检": "无副作用，无需回滚",
    "告警通知安全团队": "通知类操作，无系统变更",
    "阻断恶意域名": "DNS 规则变更，由运维确认后回滚",
    "锁定可疑账号": "账号策略变更，由运维确认后解锁",
    "终止恶意进程": "进程已终止，无法回滚",
    "隔离恶意文件": "文件已隔离，由运维确认后恢复",
    "流量清洗引流": "引流策略变更，由网络组确认后回滚",
    "下线受害服务器": "服务器已下线，由运维确认后恢复",
    "重置用户会话": "会话已吊销，用户需重新登录",
    "更新WAF规则": "WAF 规则变更，由运维确认后回滚",
    "蜜罐诱捕引流": "引流策略变更，由运维确认后回滚",
}
SnapshotPlatform = Literal["linux", "windows", "simulate", "unknown"]


def resolve_snapshot_platform(
    rule_comment: str, applied_rule: str
) -> SnapshotPlatform:
    """严格识别规范 Windows、Linux、仿真快照或未知快照。"""
    if parse_windows_snapshot_identity(rule_comment, applied_rule) is not None:
        return "windows"
    simulate = re.fullmatch(
        r"SecurityAgent-Simulate-(封禁攻击源IP|隔离受害主机)-([^\s]+)",
        rule_comment,
    )
    if simulate:
        action, raw_ip = simulate.groups()
        try:
            normalized_ip = str(ipaddress.IPv4Address(raw_ip))
        except ipaddress.AddressValueError:
            return "unknown"
        if applied_rule == f"[仿真] {action}: {normalized_ip}":
            return "simulate"
    linux = re.fullmatch(r"SecurityAgent-AutoBlock-(\d+)", rule_comment)
    if linux:
        try:
            argv = shlex.split(applied_rule, posix=True)
        except ValueError:
            return "unknown"
        expected_prefix = [
            "iptables", "-w", "5", "-I", "INPUT", "1", "-s",
        ]
        expected_suffix = [
            "-j", "DROP", "-m", "comment", "--comment", rule_comment,
        ]
        if len(argv) == 14 and argv[:7] == expected_prefix \
                and argv[8:] == expected_suffix:
            try:
                ipaddress.IPv4Address(argv[7])
                return "linux"
            except ipaddress.AddressValueError:
                return "unknown"
    return "unknown"


def _rollback_result(
    snapshot_id: int, status: str, message: str
) -> FirewallRollbackResult:
    """构造无系统变更的统一回滚结果。"""
    return FirewallRollbackResult(False, False, message, status, snapshot_id)


def rollback_firewall_snapshot(
    snapshot_id: int, db_factory: DbFactory | None = None
) -> FirewallRollbackResult:
    """按严格快照平台与当前运行平台分派公开回滚请求。"""
    if db_factory is None:
        from backend.core.database import get_db
        db_factory = get_db
    with db_factory() as conn:
        row = conn.execute(
            "SELECT rule_comment,applied_rule FROM firewall_rule_snapshot WHERE id=?",
            (snapshot_id,),
        ).fetchone()
    if row is None:
        return _rollback_result(snapshot_id, "not_found", "未找到防火墙快照")
    snapshot_platform = resolve_snapshot_platform(
        row["rule_comment"], row["applied_rule"]
    )
    if snapshot_platform == "simulate":
        return _rollback_result(
            snapshot_id, "not_applicable", "仿真快照不可执行真实回滚"
        )
    current = platform.system().lower()
    if snapshot_platform == "unknown" or current != snapshot_platform:
        return _rollback_result(
            snapshot_id, "reconcile_required", "快照平台未知或与运行平台不匹配"
        )
    if snapshot_platform == "linux":
        from backend.services.firewall_rollback import rollback_iptables_block
        return rollback_iptables_block(snapshot_id, db_factory)
    from backend.services.execute_windows_rollback import rollback_windows_firewall
    return rollback_windows_firewall(snapshot_id, db_factory)


def is_action_rollbackable(action: str) -> tuple[bool, str]:
    """判断动作是否可回滚。"""
    if action in ROLLBACKABLE_ACTIONS:
        return True, ""
    return False, UNROLLBACKABLE_REASONS.get(
        action, "未识别的动作类型，默认不可回滚"
    )


def rollback_action_impl(
    decision_id: int, db_factory: DbFactory
) -> ExecuteResult:
    """回滚指定决策；Linux GET 入口保留旧调用兼容。"""
    with db_factory() as conn:
        decision = conn.execute(
            "SELECT suggest_action FROM decision_record WHERE id=?", (decision_id,)
        ).fetchone()
    if decision is None:
        return ExecuteResult(
            False, f"决策记录不存在: decision_id={decision_id}", "not_found"
        )
    rollbackable, reason = is_action_rollbackable(decision["suggest_action"])
    if not rollbackable:
        return ExecuteResult(False, f"该操作不支持回滚: {reason}", "unrollbackable")
    with db_factory() as conn:
        row = conn.execute(
            "SELECT firewall_snapshot_id FROM execute_log WHERE decision_id=? "
            "AND firewall_snapshot_id IS NOT NULL ORDER BY id DESC LIMIT 1",
            (decision_id,),
        ).fetchone()
    if row is None or row["firewall_snapshot_id"] is None:
        return ExecuteResult(
            False, f"未找到该决策的防火墙快照记录: decision_id={decision_id}",
            "no_snapshot",
        )
    snapshot_id = int(row["firewall_snapshot_id"])
    if platform.system().lower() == "linux":
        from backend.services.firewall import rollback_iptables
        legacy = rollback_iptables(decision_id)
        return ExecuteResult(
            legacy.success, legacy.message,
            "rolled_back" if legacy.success else "rollback_failed",
            snapshot_id=snapshot_id, changed=legacy.success,
        )
    result = rollback_firewall_snapshot(snapshot_id, db_factory)
    return ExecuteResult(
        result.success, result.message, result.status,
        snapshot_id=snapshot_id, changed=result.changed,
    )
