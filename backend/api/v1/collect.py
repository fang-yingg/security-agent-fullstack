"""数据采集接口 - 接收远端日志上报."""
import csv
import random
from datetime import datetime
from io import StringIO

from fastapi import APIRouter, Body, Request

from backend.core.database import get_db
from backend.core.validator import (
    validate_batch_size,
    validate_ip,
    validate_log_content,
    validate_log_type,
)
from backend.services.perception import clean_single_log

router = APIRouter(prefix="/api/v1/collect", tags=["采集"])


@router.post("", summary="单条日志采集",
             description="接收单条安全日志写入raw_log表。\n\n**请求体**: log_type, raw_content, src_ip, dst_ip\n\n**错误码**: 200=成功, 422=格式错误\n\n**示例**: `{\"log_type\": \"auth\", \"raw_content\": \"Failed password for root\", \"src_ip\": \"192.168.1.1\"}`",
             openapi_extra={
                 "requestBody": {
                     "content": {
                         "application/json": {
                             "example": {
                                 "log_type": "auth",
                                 "raw_content": "Failed password for root from 192.168.1.1",
                                 "src_ip": "192.168.1.1",
                                 "dst_ip": "10.0.0.5"
                             }
                         }
                     }
                 },
                 "responses": {
                     "200": {
                         "description": "日志接收成功",
                         "content": {"application/json": {"example": {"code": 200, "msg": "日志接收完成"}}}
                     },
                     "422": {
                         "description": "请求体格式错误",
                         "content": {"application/json": {"example": {"code": 422, "msg": "JSON解析失败"}}}
                     }
                 }
             })
async def collect_log(request: Request):
    """接收远端日志上报并写入 raw_log."""
    body = await request.json()
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    # 输入验证
    log_type = validate_log_type(body.get("log_type", "unknown"))
    raw_content = validate_log_content(body.get("raw_content", ""))

    src_ip = body.get("src_ip", f"192.168.{random.randint(1, 200)}.{random.randint(1, 200)}")
    dst_ip = body.get("dst_ip", f"10.{random.randint(1, 5)}.{random.randint(1, 200)}.{random.randint(1, 200)}")

    # 如果用户提供了 IP 则校验
    if body.get("src_ip"):
        src_ip = validate_ip(body["src_ip"])
    if body.get("dst_ip"):
        dst_ip = validate_ip(body["dst_ip"])

    with get_db() as conn:
        cur = conn.execute(
            "INSERT INTO raw_log(log_type, raw_content, collect_time, src_ip, dst_ip) "
            "VALUES (?,?,?,?,?)",
            (log_type, raw_content, now, src_ip, dst_ip),
        )
        conn.commit()
        log_id = int(cur.lastrowid)
    return {"code": 200, "msg": "日志接收完成", "data": {
        "log_id": log_id, "log_type": log_type,
        "src_ip": src_ip, "dst_ip": dst_ip, "collect_time": now,
    }}


@router.post("/batch", summary="批量日志导入(JSON)",
             description="批量导入日志，支持JSON数组，单次上限1000条。\n\n**错误码**: 200=成功, 400=超过上限\n\n**示例**: `[{\"log_type\": \"auth\", \"raw_content\": \"log1\"}, {...}]`")
async def batch_import(
    data: list = Body(..., description="日志列表，支持JSON数组"),
    format_type: str = "json"
):
    """批量导入日志，支持CSV/JSON格式，单次上限1000条."""
    validate_batch_size(len(data))

    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    received = 0
    errors = 0

    with get_db() as conn:
        for item in data:
            try:
                if format_type == "csv":
                    # CSV 格式: item 是 dict (FastAPI 已自动解析 JSON)
                    log_type = str(item.get("log_type", "") or item.get("0", "unknown"))
                    raw_content = str(item.get("raw_content", "") or item.get("1", ""))
                    src_ip = str(item.get("src_ip", "") or item.get("2", ""))
                    dst_ip = str(item.get("dst_ip", "") or item.get("3", ""))
                    if not src_ip or src_ip == "unknown":
                        src_ip = f"192.168.{random.randint(1, 200)}.{random.randint(1, 200)}"
                    if not dst_ip or dst_ip == "unknown":
                        dst_ip = f"10.{random.randint(1, 5)}.{random.randint(1, 200)}.{random.randint(1, 200)}"
                else:
                    log_type = item.get("log_type", "unknown")
                    raw_content = item.get("raw_content", "")
                    src_ip = item.get("src_ip", f"192.168.{random.randint(1, 200)}.{random.randint(1, 200)}")
                    dst_ip = item.get("dst_ip", f"10.{random.randint(1, 5)}.{random.randint(1, 200)}.{random.randint(1, 200)}")

                if not raw_content:
                    errors += 1
                    continue

                conn.execute(
                    "INSERT INTO raw_log(log_type, raw_content, collect_time, src_ip, dst_ip) "
                    "VALUES (?,?,?,?,?)",
                    (log_type, raw_content, now, src_ip, dst_ip),
                )
                received += 1
            except Exception:
                errors += 1

        conn.commit()

    return {"code": 200, "msg": "批量导入完成", "data": {
        "received": received, "errors": errors, "total": len(data),
    }}


@router.post("/batch/csv", summary="批量日志导入(CSV)",
             description="批量导入CSV格式日志，单次上限1000条。CSV需含log_type,raw_content,src_ip列。\n\n**错误码**: 200=成功, 400=超过上限")
async def batch_import_csv(request: Request):
    """批量导入CSV格式日志."""
    body = await request.body()
    content = body.decode('utf-8')

    reader = csv.DictReader(StringIO(content))
    rows = list(reader)

    validate_batch_size(len(rows))

    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    received = 0
    errors = 0

    with get_db() as conn:
        for row in rows:
            try:
                log_type = row.get("log_type", "unknown")
                raw_content = row.get("raw_content", "")
                src_ip = row.get("src_ip", f"192.168.{random.randint(1, 200)}.{random.randint(1, 200)}")
                dst_ip = row.get("dst_ip", f"10.{random.randint(1, 5)}.{random.randint(1, 200)}.{random.randint(1, 200)}")

                if not raw_content:
                    errors += 1
                    continue

                conn.execute(
                    "INSERT INTO raw_log(log_type, raw_content, collect_time, src_ip, dst_ip) "
                    "VALUES (?,?,?,?,?)",
                    (log_type, raw_content, now, src_ip, dst_ip),
                )
                received += 1
            except Exception:
                errors += 1

        conn.commit()

    return {"code": 200, "msg": "CSV批量导入完成", "data": {
        "received": received, "errors": errors, "total": len(rows),
    }}


@router.get("/status")
async def collector_status():
    """查询采集器运行状态."""
    from backend.core.config import DATA_SOURCE
    import random
    from backend.core.database import get_db
    # 查询数据库总日志数
    total_logs = 0
    try:
        with get_db() as conn:
            total_logs = conn.execute("SELECT count(*) FROM clean_data").fetchone()[0]
    except Exception:
        total_logs = 0
    # 模拟采集速率: 8.0-15.0 events/sec
    collect_rate = round(random.uniform(8.0, 15.0), 1)
    return {"code": 200, "data": {
        "status": "running",
        "collector_type": DATA_SOURCE,
        "collect_rate": collect_rate,
        "total_logs": total_logs,
        "mode": "demo" if DATA_SOURCE == "demo" else "production",
    }}