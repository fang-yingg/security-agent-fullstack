"""报告生成接口 - 生成安全复盘报告 (MD/HTML, 含五元闭环案例 + LLM 建议)."""
import os
from typing import Optional

from fastapi import APIRouter, Query
from fastapi.responses import FileResponse

from backend.core.config import REPORT_PATH
from backend.services.execute import generate_report

router = APIRouter(prefix="/api/v1/report", tags=["报告"])


@router.post("/generate", summary="生成复盘报告",
             description="生成安全复盘报告(MD/HTML格式), 含五元闭环案例 + LLM 建议项.\n\n"
                         "**支持筛选**: 时间范围、条数、事件类型.\n\n"
                         "**报告内容**: 总览统计 + 五元闭环案例(原始日志) + 感知层质量分析 + LLM建议")
async def generate_security_report(
    fmt: str = Query("md", description="报告格式: md / html"),
    limit: int = Query(20, ge=1, le=100, description="案例最大条数"),
    start_time: Optional[str] = Query(None, description="起始时间 YYYY-MM-DD HH:MM:SS"),
    end_time: Optional[str] = Query(None, description="结束时间 YYYY-MM-DD HH:MM:SS"),
    event_types: Optional[str] = Query(None, description="事件类型, 逗号分隔, 如: 暴力破解,SQL注入"),
):
    """生成复盘报告并返回文件信息."""
    # 解析事件类型列表
    evt_list = None
    if event_types:
        evt_list = [t.strip() for t in event_types.split(",") if t.strip()]

    filename = generate_report(
        fmt=fmt, limit=limit,
        start_time=start_time, end_time=end_time,
        event_types=evt_list,
    )
    return {
        "code": 200,
        "msg": "报告生成成功",
        "data": {
            "filename": filename,
            "path": f"/api/v1/report/download/{filename}",
        },
    }


@router.get("/download/{filename}", summary="下载报告文件",
            description="下载已生成的复盘报告文件 (MD/HTML)")
async def download_report(filename: str):
    """下载指定的报告文件."""
    # 安全检查：防止路径穿越
    if "/" in filename or "\\" in filename or ".." in filename:
        return {"code": 400, "msg": "非法文件名"}
    file_path = os.path.join(REPORT_PATH, filename)
    if not os.path.exists(file_path):
        return {"code": 404, "msg": "报告文件不存在"}
    # 根据扩展名设置 media_type
    if filename.endswith(".html"):
        media_type = "text/html"
    else:
        media_type = "text/plain"
    return FileResponse(
        path=file_path,
        filename=filename,
        media_type=media_type,
        headers={"Content-Disposition": f"attachment; filename={filename}"},
    )
