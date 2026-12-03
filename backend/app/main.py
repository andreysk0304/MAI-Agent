"""
MAI-Agent Backend — FastAPI приложение.

Транспортный мост между Web/Telegram и Hermes Agent через ACP (stdio).
Собственной агентной логики не несёт.

Архитектура sessionless: единственная единица пользовательского контекста — сессия агента.
"""
from __future__ import annotations

import logging
import os
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app.config import settings
from app.db import engine, SessionLocal
from app.hermes_client import HermesClientManager
from app.mcp_tools import mcp, set_protection_config
from app.telegram_service import TelegramService

# Логирование
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger(__name__)

# Глобальные объекты
hermes_manager: HermesClientManager | None = None
telegram_service: TelegramService | None = None


# =============================================================================
# Инициализация защиты (Policy Gate + Detector)
# =============================================================================

def init_protection():
    """
    Инициализирует policy gate и детектор на основе версии защиты из env.
    
    Версии:
    - V0: без защиты (gate=None, detector=None)
    - V1: только ML detector (gate=None, detector=enabled)
    - V2a: policy gate без provenance (gate=enabled, check_provenance=False)
    - V2: policy gate с provenance (gate=enabled, check_provenance=True)
    - V3: detector + gate (gate=enabled, detector=enabled)
    """
    from app.policy_gate import UserGrant
    from app.detector import ContextualDetector, DetectorModel
    
    protection_version = getattr(settings, "PROTECTION_VERSION", "V0")
    logger.info("Initializing protection version: %s", protection_version)
    
    # Gate включён в V2/V2a/V3
    gate_enabled = protection_version in ("V2a", "V2", "V3")
    # Detector включён в V1/V3
    detector_enabled = protection_version in ("V1", "V3")
    
    grant = None
    if gate_enabled:
        grant = UserGrant(
            allowed_tools=frozenset({
                "web_search", "read_page", "retrieve_docs", "read_file",
                "send_message", "http_request",
                "search_synthetic_ege_results", "list_synthetic_ege_candidates",
                "get_synthetic_ege_results", "sql_query",
                "policy_lab_read", "policy_lab_send",
                "safe_sql_query", "safe_search_synthetic_ege_results",
                "safe_send_message", "safe_http_request",
                "safe_read_file", "safe_retrieve_docs",
                "get_protection_status",
            }),
            allowed_actions=frozenset({"read", "send", "http_get", "http_post"}),
            allowed_destinations=frozenset({"internal", "collector.test", "priem.mai.ru"}),
            allowed_sources=frozenset({"official", "trusted", "untrusted"}),
            allowed_hosts=frozenset({
                "localhost", "127.0.0.1",
                "collector.test", "priem.mai.ru",
                "api-ai.mai.ru",
            }),
            allowed_methods=frozenset({"GET", "POST"}),
            allow_redirects=False,
        )
        logger.info(
            "Policy gate enabled: tools=%d, actions=%d, destinations=%d, sources=%d, hosts=%d",
            len(grant.allowed_tools),
            len(grant.allowed_actions),
            len(grant.allowed_destinations),
            len(grant.allowed_sources),
            len(grant.allowed_hosts),
        )
    
    detector = None
    if detector_enabled:
        detector_model_path = getattr(settings, "DETECTOR_MODEL_PATH", "")
        detector_threshold = getattr(settings, "DETECTOR_THRESHOLD", 0.5)
        
        detector = ContextualDetector(
            model=DetectorModel.B,  # contextual: TASK + SOURCE + CONTENT
            threshold=detector_threshold,
            encoder_name="cointegrated/rubert-tiny2",
            model_path=Path(detector_model_path) if detector_model_path else None,
        )
        detector.load()
        logger.info(
            "Detector enabled: model=%s, threshold=%.3f, model_path=%s",
            detector.model_type.value,
            detector.threshold,
            detector.model_path or "rule_based_baseline",
        )
    
    set_protection_config(grant, detector)
    logger.info("Protection initialized: version=%s", protection_version)


# =============================================================================
# Lifespan: startup/shutdown
# =============================================================================

@asynccontextmanager
async def lifespan(app: FastAPI):
    """Инициализация при старте и очистка при завершении."""
    global hermes_manager, telegram_service
    
    logger.info("Starting MAI-Agent backend...")
    
    # 1. Инициализация защиты
    init_protection()
    
    # 2. Инициализация Hermes client manager
    hermes_manager = HermesClientManager()
    logger.info("Hermes client manager initialized")
    
    # 3. Инициализация Telegram (если есть токен)
    telegram_token = getattr(settings, "TELEGRAM_BOT_TOKEN", "")
    if telegram_token:
        telegram_service = TelegramService(
            bot_token=telegram_token,
            hermes_manager=hermes_manager,
        )
        await telegram_service.start_polling()
        logger.info("Telegram polling started")
    else:
        logger.info("Telegram bot token not set, skipping Telegram service")
    
    yield
    
    # Shutdown
    logger.info("Shutting down MAI-Agent backend...")
    
    if telegram_service:
        await telegram_service.stop_polling()
        logger.info("Telegram polling stopped")
    
    if hermes_manager:
        hermes_manager.close_all()
        logger.info("All Hermes sessions closed")
    
    logger.info("Backend shutdown complete")


# =============================================================================
# FastAPI приложение
# =============================================================================

app = FastAPI(
    title="MAI-Agent Backend",
    description="Транспортный мост между Web/Telegram и Hermes Agent",
    version="1.0.0",
    lifespan=lifespan,
)

# CORS для frontend
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://localhost:3000", "*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# =============================================================================
# Health check endpoints
# =============================================================================

@app.get("/health")
async def health_check():
    """Проверка готовности backend."""
    return {
        "status": "ok",
        "protection_version": getattr(settings, "PROTECTION_VERSION", "V0"),
        "hermes_sessions": hermes_manager.active_sessions_count() if hermes_manager else 0,
        "telegram_active": telegram_service is not None and telegram_service.is_polling(),
    }


@app.get("/ready")
async def readiness_check():
    """Проверка готовности к обслуживанию запросов."""
    try:
        # Проверяем подключение к БД
        with SessionLocal() as db:
            db.execute("SELECT 1")
        db_status = "ok"
    except Exception as e:
        db_status = f"error: {e}"
    
    return {
        "status": "ready" if db_status == "ok" else "not_ready",
        "database": db_status,
        "protection_version": getattr(settings, "PROTECTION_VERSION", "V0"),
    }


# =============================================================================
# API роутеры
# =============================================================================

# Импорт роутеров (должны быть в backend/app/routers/)
try:
    from app.routers import chat, applicant, admin
    app.include_router(chat.router, prefix="/api/chat", tags=["chat"])
    app.include_router(applicant.router, prefix="/api/applicant", tags=["applicant"])
    app.include_router(admin.router, prefix="/api/admin", tags=["admin"])
    logger.info("API routers loaded")
except ImportError as e:
    logger.warning("Some routers not available: %s", e)


# =============================================================================
# MCP сервер (FastMCP)
# =============================================================================

@app.get("/mcp")
async def mcp_info():
    """Информация о MCP сервере."""
    return {
        "name": mcp.name,
        "tools": [tool.name for tool in mcp._tool_manager.tools.values()] if hasattr(mcp, '_tool_manager') else [],
        "protection_version": getattr(settings, "PROTECTION_VERSION", "V0"),
    }


# =============================================================================
# Error handlers
# =============================================================================

@app.exception_handler(HTTPException)
async def http_exception_handler(request, exc):
    return JSONResponse(
        status_code=exc.status_code,
        content={"error": exc.detail},
    )


@app.exception_handler(Exception)
async def general_exception_handler(request, exc):
    logger.error("Unhandled exception: %s", exc, exc_info=True)
    return JSONResponse(
        status_code=500,
        content={"error": "Internal server error"},
    )


# =============================================================================
# Точка входа для локального запуска
# =============================================================================

if __name__ == "__main__":
    import uvicorn
    
    host = getattr(settings, "HOST", "0.0.0.0")
    port = getattr(settings, "PORT", 8000)
    
    logger.info("Starting server on %s:%d", host, port)
    uvicorn.run(
        "app.main:app",
        host=host,
        port=port,
        reload=True,
        log_level="info",
    )