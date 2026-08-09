"""通用网络安全智能体 - FastAPI 入口."""
import logging
import os
import sys
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from backend.core.auth import require_api_key, optional_api_key
from backend.core.config import BACKEND_PORT, RUN_MODE, DATA_SOURCE, LLM_PROVIDER, DECISION_MODE, EXEC_MODE, MODEL_PATH, BASE_DIR
from backend.core.database import init_db
from backend.core.log_sanitizer import SanitizingFormatter
from backend.core.orchestrator import start_all
from backend.core.rate_limit import RateLimitMiddleware
from backend.services.evolve_scheduler import stop_evolve_scheduler
from backend.api.v1 import collect, dashboard, decide, evolve, execute_status, decision_log, admin, dqn_visual, evolve_visual, report

# 日志脱敏：替换根 logger 的 handler formatter
_console_handler = logging.StreamHandler()
_console_handler.setFormatter(
    SanitizingFormatter("%(asctime)s [%(levelname)s] %(name)s: %(message)s")
)
logging.basicConfig(handlers=[_console_handler], level=logging.INFO, force=True)


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    """应用生命周期: 启动时初始化数据库 + 拉起后台线程."""
    init_db()
    start_all()
    print(f"[backend] 启动模式: {RUN_MODE}")
    print(f"[backend] 数据源: {DATA_SOURCE} | LLM: {LLM_PROVIDER} | 决策: {DECISION_MODE} | 执行: {EXEC_MODE}")
    try:
        yield
    finally:
        stop_evolve_scheduler()
        from backend.services.log_cleaner import stop_log_cleaner
        stop_log_cleaner()


app = FastAPI(
    title="通用网络安全智能体 API",
    description="五元闭环(感知→认知→决策→执行→进化)智能体后端",
    version="1.0.0",
    lifespan=lifespan,
    docs_url="/docs",
    redoc_url="/redoc",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# API 限流中间件（必须在 CORS 之后，auth 之前）
app.add_middleware(RateLimitMiddleware)

# ====== 路由注册（带认证） ======
# admin 路由已在 admin.py 路由级配置 Depends(require_api_key), 此处不再重复注入
app.include_router(admin.router)

# 业务路由可选鉴权
app.include_router(collect.router, dependencies=[Depends(optional_api_key)])
app.include_router(decide.router, dependencies=[Depends(optional_api_key)])
app.include_router(evolve.router, dependencies=[Depends(optional_api_key)])
app.include_router(dashboard.router, dependencies=[Depends(optional_api_key)])
app.include_router(dqn_visual.router, dependencies=[Depends(optional_api_key)])
app.include_router(evolve_visual.router, dependencies=[Depends(optional_api_key)])
app.include_router(report.router, dependencies=[Depends(optional_api_key)])
# execute_status 包含 WebSocket 端点，不要给整个路由加 Depends
# authentication 已经在 accept 后如果需要处理，自己处理即可
app.include_router(execute_status.router)
# decision_log 包含 WebSocket 端点，不要给整个路由加 Depends
app.include_router(decision_log.router)


@app.get("/api/health")
async def health_check() -> dict[str, object]:
    """健康检查 + 运行模式状态.

    返回字段:
        status: 服务健康状态
        run_mode: 整体运行模式 (mock/semi/prod)
        llm_mode: LLM 模式 (real 真实API / simulate 仿真)
        evolve_ready: 进化模型是否已就绪
    """
    import os as _os
    from backend.core import config
    evolve_model_exists = _os.path.exists(_os.path.join(MODEL_PATH, "detect_model.pkl"))
    return {
        "status": "healthy",
        "run_mode": RUN_MODE,
        "llm_mode": "simulate" if config.SIMULATE_LLM else "real",
        "evolve_ready": evolve_model_exists,
        "evolve_samples": 0,
    }


# ====== 静态前端文件托管（全栈一体部署） ======
# 前端构建产物目录: 优先查找 BASE_DIR/frontend/dist, 兼容 Docker 容器内的 /opt/static
_FRONTEND_DIST = os.path.join(BASE_DIR, "frontend", "dist")
if not os.path.exists(_FRONTEND_DIST):
    _FRONTEND_DIST = "/opt/static"  # Docker 容器内路径
if not os.path.exists(_FRONTEND_DIST):
    # 兜底: 使用 __file__ 推导
    _FRONTEND_DIST = os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "frontend", "dist"
    )

if os.path.exists(_FRONTEND_DIST):
    # 挂载 /assets 静态资源目录 (JS/CSS)
    _assets_dir = os.path.join(_FRONTEND_DIST, "assets")
    if os.path.exists(_assets_dir):
        app.mount("/assets", StaticFiles(directory=_assets_dir), name="assets")

    # vite.svg 等根级静态文件
    @app.get("/vite.svg")
    async def serve_vite_svg():
        return FileResponse(os.path.join(_FRONTEND_DIST, "vite.svg"))

    # 根路径返回前端 index.html (SPA 入口)
    @app.get("/")
    async def serve_frontend():
        return FileResponse(os.path.join(_FRONTEND_DIST, "index.html"))
else:
    @app.get("/")
    async def root() -> dict[str, str]:
        return {"service": "security-agent", "version": "1.0.0", "run_mode": RUN_MODE, "status": "running"}


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("backend.main:app", host="0.0.0.0", port=BACKEND_PORT, reload=True)
