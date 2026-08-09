"""执行层服务：自主命令执行、仿真与报告生成."""
import platform
import time as _time_module
from dataclasses import dataclass
from datetime import datetime
from typing import Literal
from backend.core.config import (
    EXEC_MAX_ATTEMPTS,
    EXEC_MODE,
    EXEC_TIMEOUT_SECONDS,
    REPORT_PATH,
)
from backend.core.database import get_db
from backend.services import execute_generic
from backend.services.execute_feedback import (
    feed_evolve as _feed_evolve,
    get_simulate_result as _get_simulate_result,
)
from backend.services.execute_persistence import (
    create_generic_snapshot as _create_generic_snapshot,
    record_execution as _record_execution,
    record_firewall_degraded_summary as _record_firewall_degraded_summary,
)
from backend.services.execute_progress import (
    notify_progress,
    started_progress,
    terminal_progress,
)
from backend.services.execute_types import ExecuteProgress, ExecuteResult, ProgressCallback
from backend.services.execute_report import generate_report_impl
from backend.services.execute_rollback import (
    ROLLBACKABLE_ACTIONS,
    UNROLLBACKABLE_REASONS,
    is_action_rollbackable,
    rollback_action_impl,
)
from backend.services.firewall import apply_iptables_block
@dataclass(frozen=True)
class DetectedPlatform:
    """保留原始平台名称的严格检测结果。"""
    kind: Literal["linux", "windows", "unsupported"]
    raw_name: str
def _detect_os() -> DetectedPlatform:
    """检测平台且不把未知系统猜测为 Linux。"""
    raw_name = platform.system().lower()
    kind = raw_name if raw_name in {"linux", "windows"} else "unsupported"
    return DetectedPlatform(kind, raw_name)  # type: ignore[arg-type]
def execute_action_detail(
    decision_id: int,
    src_ip: str,
    action: str,
    dst_ip: str = "",
    retry_failed: bool = False,
    on_progress: ProgressCallback | None = None,
    event_type: str = "",
    attack_desc: str = "",
    level: str = "",
) -> ExecuteResult:
    """执行处置动作并返回结构化结果.
    Args:
        decision_id: 决策记录 ID
        src_ip: 攻击源 IP
        action: 处置动作
        dst_ip: 目标 IP (可选)
        retry_failed: 是否重试既有明确失败
        on_progress: 可选的执行阶段回调
        event_type: 事件类型 (传递给进化层)
        attack_desc: 攻击链描述 (传递给进化层)
        level: 风险等级 (传递给进化层)
    Returns:
        结构化执行结果
    """
    max_attempts = (
        1 if EXEC_MODE == "simulate" or retry_failed else EXEC_MAX_ATTEMPTS
    )
    notify_progress(on_progress, started_progress(max_attempts))
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    try:
        if EXEC_MODE == "prod":
            deadline = _time_module.monotonic() + EXEC_TIMEOUT_SECONDS
            result = _execute_prod(
                decision_id, src_ip, action, dst_ip, now,
                retry_failed=retry_failed, deadline=deadline,
                on_progress=on_progress,
                event_type=event_type, level=level,
            )
        elif EXEC_MODE == "semi":
            deadline = _time_module.monotonic() + EXEC_TIMEOUT_SECONDS
            result = _execute_semi(
                decision_id, src_ip, action, dst_ip, now, deadline, on_progress,
                event_type=event_type, level=level,
            )
        else:
            message = _execute_simulate(
                decision_id, src_ip, action, dst_ip, now,
                event_type=event_type, attack_desc=attack_desc, level=level,
            )
            result = ExecuteResult(
                True, message, "simulated", attempt_count=1, max_attempts=1
            )
    except Exception:
        notify_progress(
            on_progress,
            ExecuteProgress(
                "failed", 100, 0, max_attempts, "执行发生未预期异常"
            ),
        )
        raise
    notify_progress(on_progress, terminal_progress(result))
    return result
def execute_action(decision_id: int, src_ip: str, action: str, dst_ip: str = "") -> str:
    """执行处置动作并兼容返回结果文本.
    Args:
        decision_id: 决策记录 ID
        src_ip: 攻击源 IP
        action: 处置动作
        dst_ip: 目标 IP（可选）
    Returns:
        执行结果消息文本
    """
    return execute_action_detail(
        decision_id=decision_id, src_ip=src_ip, action=action, dst_ip=dst_ip,
    ).message
def _get_ban_reason(action: str) -> tuple[str, str]:
    """根据处置动作返回多样化的封禁原因和期限."""
    reasons = {
        "封禁攻击源IP": ("暴力破解/凭证攻击自动封禁", "永久黑名单"),
        "隔离受害主机": ("恶意软件/后门感染隔离", "持续至清理确认"),
        "漏洞一键巡检": ("漏洞利用威胁巡检封禁", "7天黑名单"),
        "临时黑名单限流": ("端口扫描/探测行为限流", "24小时临时黑名单"),
        "持续监控行为": ("异常登录/可疑行为监控", "持续观测"),
        "仅记录告警, 持续观测": ("低危威胁记录观测", "仅记录"),
    }
    for key, (reason, duration) in reasons.items():
        if key in action:
            return (reason, duration)
    return ("安全威胁自动封禁", "永久黑名单")

def _execute_simulate(decision_id: int, src_ip: str, action: str,
                      dst_ip: str, now: str,
                      event_type: str = "", attack_desc: str = "", level: str = "") -> str:
    """仿真执行: 写入数据库记录, 不实际操作."""
    res_text = _get_simulate_result(src_ip, action)
    # 对封禁/隔离操作写入仿真快照
    snapshot_id = None
    if action in ROLLBACKABLE_ACTIONS:
        snapshot_id = _create_generic_snapshot(
            decision_id, src_ip, action,
            original_rules="[演示模式] 无实际防火墙规则",
            applied_rule=f"[演示] {action}: {src_ip}",
            rule_comment=f"SecurityAgent-Demo-{action}-{src_ip}",
            db_factory=get_db,
        )
    ban_reason = _get_ban_reason(action)
    _record_execution(
        decision_id, src_ip, action, f"[演示] {res_text}", now,
        ban_reason,
        snapshot_id=snapshot_id,
        db_factory=get_db,
    )
    _feed_evolve(src_ip, action, res_text,
                 event_type=event_type, attack_desc=attack_desc, level=level)
    return res_text
def _execute_semi(decision_id: int, src_ip: str, action: str,
                  dst_ip: str, now: str, deadline: float | None = None,
                  on_progress: ProgressCallback | None = None,
                  event_type: str = "", level: str = "") -> ExecuteResult:
    """委托通用模块执行半自动安全命令.
    Args:
        decision_id: 决策记录 ID。
        src_ip: 攻击源 IPv4 地址。
        action: 处置动作。
        dst_ip: 目标 IP（保留兼容）。
        now: 执行时间文本。
        deadline: 执行周期绝对期限。
        on_progress: 可选的执行阶段回调。
        event_type: 事件类型 (传递给进化层/DQN反馈)。
        level: 风险等级 (传递给进化层/DQN反馈)。
    Returns:
        完成或降级仿真的结构化结果。
    """
    return execute_generic.execute_semi(
        decision_id, src_ip, action, dst_ip, now, _detect_os().kind, deadline,
        on_progress, event_type=event_type, level=level,
    )
def _execute_prod(
    decision_id: int,
    src_ip: str,
    action: str,
    dst_ip: str,
    now: str,
    retry_failed: bool = False,
    deadline: float | None = None,
    on_progress: ProgressCallback | None = None,
    event_type: str = "",
    level: str = "",
) -> ExecuteResult:
    """运行生产防火墙或网络命令并解释最终状态.
    Args:
        decision_id: 决策记录 ID
        src_ip: 攻击源 IP
        action: 处置动作
        dst_ip: 目标 IP
        now: 执行时间文本
        retry_failed: 是否重试既有明确失败
        deadline: 执行周期的单调时钟绝对期限
        on_progress: 可选的执行阶段回调
        event_type: 事件类型 (传递给进化层/DQN反馈)
        level: 风险等级 (传递给进化层/DQN反馈)
    Returns:
        包含成功标记、最终状态与诊断消息的执行结果
    """
    os_type = _detect_os().kind
    # Linux 原生 IP 封禁使用可核验的 INPUT/DROP 状态机。
    if os_type == "linux" and action == "封禁攻击源IP":
        effective_deadline = (
            deadline if deadline is not None
            else _time_module.monotonic() + EXEC_TIMEOUT_SECONDS
        )
        max_attempts = 1 if retry_failed else EXEC_MAX_ATTEMPTS
        firewall_result = apply_iptables_block(
            decision_id=decision_id, src_ip=src_ip, exec_time=now,
            retry_failed=retry_failed, deadline=effective_deadline,
            cycle_attempt=1, on_progress=on_progress,
        )
        firewall_attempts = [firewall_result]
        if max_attempts == 2 and firewall_result.retryable:
            firewall_result = apply_iptables_block(
                decision_id=decision_id, src_ip=src_ip, exec_time=now,
                retry_failed=True, deadline=effective_deadline,
                cycle_attempt=2, on_progress=on_progress,
            )
            firewall_attempts.append(firewall_result)
        if firewall_result.success:
            _feed_evolve(src_ip, action, firewall_result.message,
                         event_type=event_type, level=level,
                         success=True, threat_eliminated=True)
            return ExecuteResult(
                success=True,
                changed=firewall_result.changed,
                message=firewall_result.message,
                status=firewall_result.status,
                snapshot_id=firewall_result.snapshot_id,
                attempt_count=sum(
                    item.attempt_count for item in firewall_attempts
                ),
                max_attempts=max_attempts,
            )
        simulation = _get_simulate_result(src_ip, action)
        command_count = sum(
            item.command_invocation_count for item in firewall_attempts
        )
        attempt_lines = "\n  ".join(
            f"attempt[{index}]: status={item.status}, snapshot_id={item.snapshot_id}, "
            f"retryable={item.retryable}, detail={item.message}"
            for index, item in enumerate(firewall_attempts, start=1)
        )
        actual_attempts = sum(
            item.attempt_count for item in firewall_attempts
        )
        message = (
            f"[降级仿真] {simulation}\n"
            f"  action_attempt_count: {actual_attempts}\n"
            f"  command_invocation_count: {command_count}\n  {attempt_lines}\n"
            f"  最终降级原因: {firewall_result.message}"
        )
        if firewall_result.snapshot_id is not None:
            inserted = _record_firewall_degraded_summary(
                decision_id, src_ip, action, message, now,
                firewall_result.snapshot_id,
                db_factory=get_db,
            )
        else:
            _record_execution(
                decision_id, src_ip, f"[降级仿真] {action}", message, now, None,
                success=False,
                db_factory=get_db,
            )
            inserted = True
        if inserted:
            _feed_evolve(src_ip, action, message,
                         event_type=event_type, level=level,
                         success=False, threat_eliminated=False)
        return ExecuteResult(
            True,
            message,
            "degraded",
            snapshot_id=firewall_result.snapshot_id,
            attempt_count=actual_attempts,
            max_attempts=max_attempts,
        )
    return execute_generic.execute_prod(
        decision_id, src_ip, action, now, os_type, retry_failed, deadline,
        on_progress, event_type=event_type, level=level,
    )
def _is_action_rollbackable(action: str) -> tuple[bool, str]:
    """判断动作是否可回滚.
    Args:
        action: 动作名称。
    Returns:
        是否可回滚及拒绝原因。
    """
    return is_action_rollbackable(action)
def rollback_action(decision_id: int) -> ExecuteResult:
    """通过当前数据库工厂回滚指定决策.
    Args:
        decision_id: 决策记录 ID。
    Returns:
        结构化回滚结果。
    """
    return rollback_action_impl(decision_id, get_db)
def generate_report(fmt: str = "md", limit: int = 20,
                    start_time: str | None = None, end_time: str | None = None,
                    event_types: list[str] | None = None) -> str:
    """使用当前配置生成复盘报告.

    Args:
        fmt: 报告格式 (md/html)。
        limit: 案例最大条数。
        start_time: 起始时间筛选。
        end_time: 结束时间筛选。
        event_types: 事件类型筛选列表。

    Returns:
        已生成的报告文件名。
    """
    return generate_report_impl(
        get_db, REPORT_PATH, EXEC_MODE,
        fmt=fmt, limit=limit,
        start_time=start_time, end_time=end_time,
        event_types=event_types,
    )
