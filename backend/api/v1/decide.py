"""决策处置接口 - 认知分析 + 决策 + 执行."""
from typing import Annotated

from fastapi import APIRouter, Path
from fastapi.responses import JSONResponse
from starlette.concurrency import run_in_threadpool

from backend.core.database import get_db
from backend.core.validator import validate_pagination
from backend.api.v1.dashboard import _EVENT_TO_ATCK
from backend.services.cognition import llm_security_analyse
from backend.services.decision import get_audit_list, get_decision_list, make_decision
from backend.services.execute import execute_action_detail, rollback_action
from backend.services.execute_status import ExecutionStatusReporter
from backend.services.execute_rollback import (
    rollback_firewall_snapshot as rollback_iptables_block,
)
from backend.services.firewall import rollback_iptables as rollback_decision_firewall

router = APIRouter(prefix="/api/v1/decide", tags=["决策"])

_ROLLBACK_HTTP_CODES = {
    "rolled_back": 200,
    "not_found": 404,
    "not_applicable": 409,
    "rollback_expired": 409,
    "rollback_failed": 500,
    "reconcile_required": 500,
}


def _auto_run_sync(attack_id: int) -> dict[str, object]:
    """在线程中完成认知、决策和执行全链路.

    Args:
        attack_id: 待处置的清洗日志 ID。

    Returns:
        兼容业务状态码的统一响应对象。
    """
    with get_db() as conn:
        row = conn.execute(
            "SELECT src_ip, dst_ip, event_type, attack_tag FROM clean_data WHERE id=?",
            (attack_id,),
        ).fetchone()
    if not row:
        return {"code": 404, "msg": "clean_data 中无此 id"}

    src = row["src_ip"]
    dst = row["dst_ip"]
    etype = row["event_type"]
    tag = row["attack_tag"]
    cog = llm_security_analyse(src, dst, etype, tag)
    # 使用完整事件类型映射表获取风险等级
    atck_info = _EVENT_TO_ATCK.get(etype, {})
    level = atck_info.get("level", "中危")
    # 根据认知分析置信度调整: 低置信度 + 高危 → 仍为高危
    if cog.get("confidence", 0.5) < 0.3 and level == "高危":
        level = "中危"  # LLM 低置信度降低风险等级
    dec = make_decision(attack_id, src, level, etype,
                        attack_desc=cog["chain_text"], atck_code=cog["atck_code"], dst_ip=dst)
    reporter = ExecutionStatusReporter(
        attack_id,
        dec["decision_id"],
        src,
        dec["action"],
    )
    exec_res = execute_action_detail(
        dec["decision_id"],
        src,
        dec["action"],
        dst_ip=dst,
        on_progress=reporter,
    )
    payload = {
        "execution_id": reporter.execution_id,
        "attack_id": attack_id,
        "cognition": {
            "atck_code": cog["atck_code"],
            "desc": cog["chain_text"],
        },
        "decision": {"action": dec["action"], "risk_level": level},
        "execute": {
            "result": "success" if exec_res.success else "failed",
            "msg": exec_res.message,
            "status": exec_res.status,
            "snapshot_id": exec_res.snapshot_id,
            "changed": exec_res.changed,
            "attempt_count": exec_res.attempt_count,
            "max_attempts": exec_res.max_attempts,
        },
    }
    return {"code": 200, "data": payload}


@router.get("/run/{attack_id}", summary="全链路自动处置",
             description="对指定attack_id执行认知→决策→执行全链路处理。\n\n**错误码**: 200=成功, 404=attack_id不存在\n\n**路径参数**: attack_id=清洗日志ID")
async def auto_run(attack_id: int) -> dict[str, object]:
    """在线程池执行全链路自动处理.

    Args:
        attack_id: 待处置的清洗日志 ID。

    Returns:
        全链路处置响应对象。
    """
    return await run_in_threadpool(_auto_run_sync, attack_id)


@router.get("/rollback/{decision_id}", summary="决策回滚(GET)",
             description="回滚指定决策的执行动作（后悔药机制）。\n\n**错误码**: 200=回滚成功, 404=决策不存在, 400=不支持回滚\n\n**路径参数**: decision_id=决策记录ID")
async def rollback_decision(decision_id: int) -> dict[str, object]:
    """回滚指定决策的执行动作（"后悔药"机制）."""
    exec_res = rollback_action(decision_id)

    # 决策不存在
    if exec_res.status == "not_found":
        return {"code": 404, "msg": exec_res.message}

    # 不支持回滚
    if exec_res.status == "unrollbackable":
        return {"code": 400, "msg": exec_res.message, "result": "failed"}

    # 回滚执行失败（无快照 / 防火墙回滚异常等）
    if not exec_res.success:
        return {"code": 400, "msg": exec_res.message, "result": "failed"}

    # 回滚成功
    return {
        "code": 200,
        "decision_id": decision_id,
        "result": "success",
        "msg": exec_res.message,
        "status": exec_res.status,
        "changed": exec_res.changed,
    }


@router.post("/rollback/{decision_id}")
def rollback_decision_post(
    decision_id: Annotated[int, Path(gt=0)],
) -> JSONResponse:
    """按决策记录撤销关联的防火墙规则.

    始终返回 HTTP 200, 通过 body.success 和 body.data.status 区分结果,
    避免前端 axios 对 4xx/5xx 抛异常导致丢失后端错误信息.

    Args:
        decision_id: 决策记录 ID。

    Returns:
        统一业务响应 (HTTP 200), data.status 取值:
        rolled_back / not_found / not_applicable / rollback_expired / rollback_failed
    """
    result = rollback_decision_firewall(decision_id)
    return JSONResponse(
        status_code=200,
        content={
            "code": 200,
            "success": result.success,
            "data": {
                "decision_id": decision_id,
                "snapshot_id": result.snapshot_id,
                "status": result.status,
                "success": result.success,
                "changed": result.changed,
                "message": result.message,
            },
        },
    )


@router.post("/rollback/snapshot/{snapshot_id}",
             summary="按快照回滚防火墙",
             description="撤销指定防火墙规则快照对应的封禁动作。\n\n**错误码**: 200=回滚成功, 404=快照不存在, 409=不支持回滚/已过期, 500=回滚失败\n\n**路径参数**: snapshot_id=防火墙快照ID",
             openapi_extra={
                 "responses": {
                     "200": {
                         "description": "回滚成功",
                         "content": {"application/json": {"example": {
                             "code": 200, "success": True,
                             "data": {"snapshot_id": 1, "status": "rolled_back",
                                      "changed": True, "message": "已撤销封禁规则"}
                         }}}
                     },
                     "404": {
                         "description": "快照不存在",
                         "content": {"application/json": {"example": {
                             "code": 404, "success": False,
                             "data": {"snapshot_id": 999, "status": "not_found",
                                      "changed": False, "message": "快照不存在"}
                         }}}
                     }
                 }
             })
def rollback_firewall(
    snapshot_id: Annotated[int, Path(gt=0)],
) -> JSONResponse:
    """撤销指定防火墙快照.

    Args:
        snapshot_id: 防火墙规则快照 ID

    Returns:
        带真实 HTTP 状态的统一业务响应
    """
    result = rollback_iptables_block(snapshot_id)
    status_code = _ROLLBACK_HTTP_CODES.get(result.status, 500)
    return JSONResponse(
        status_code=status_code,
        content={
            "code": status_code,
            "success": result.success,
            "data": {
                "snapshot_id": result.snapshot_id,
                "status": result.status,
                "changed": result.changed,
                "message": result.message,
            },
        },
    )


@router.get("/list")
async def decision_list(page: int = 1, page_size: int = 50) -> dict[str, object]:
    """查询决策记录列表."""
    page, page_size = validate_pagination(page, page_size)
    data = get_decision_list(page=page, page_size=page_size)
    return {"code": 200, "data": data}


@router.get("/audit")
async def audit_list(page: int = 1, page_size: int = 50) -> dict[str, object]:
    """查询决策审计记录 (含四层命中状态)."""
    page, page_size = validate_pagination(page, page_size)
    data = get_audit_list(page=page, page_size=page_size)
    return {"code": 200, "data": data}
