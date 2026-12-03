import asyncio
import logging
import secrets
from contextlib import asynccontextmanager, suppress
from pathlib import Path

from alembic.migration import MigrationContext
from alembic.script import ScriptDirectory
from fastapi import FastAPI, HTTPException
from sqlalchemy.exc import SQLAlchemyError
from starlette.datastructures import Headers
from starlette.responses import Response

from app.config import get_settings
from app.db import engine
from app.hermes_client import MCP_TOKEN, MCP_TOKEN_HEADER, hermes_manager
from app.mcp_tools import mcp
from app.routers import chat
from app.telegram_service import telegram_service

# uvicorn's default logging config covers only "uvicorn*" loggers; without an
# explicit root handler the app's INFO logs (Telegram polling, agent calls)
# are silently dropped. basicConfig is a no-op when handlers already exist.
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(name)s: %(message)s",
)

settings = get_settings()
mcp_app = mcp.http_app()


@asynccontextmanager
async def lifespan(app: FastAPI):
    if settings.app_env == "test":
        yield
        return
    async with mcp_app.lifespan(app):
        await telegram_service.start()
        reaper = asyncio.create_task(hermes_manager.reap_idle(), name="mai-agent-hermes-reaper")
        try:
            yield
        finally:
            await telegram_service.stop()
            reaper.cancel()
            with suppress(asyncio.CancelledError):
                await reaper
            await hermes_manager.close_all()


app = FastAPI(title=settings.app_name, lifespan=lifespan)

app.include_router(chat.router)


@app.get("/health", tags=["system"])
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/ready", tags=["system"])
def readiness() -> dict[str, str]:
    migrations = ScriptDirectory(str(Path(__file__).resolve().parents[1] / "alembic"))
    expected = set(migrations.get_heads())
    try:
        with engine.connect() as connection:
            current = set(MigrationContext.configure(connection).get_current_heads())
    except SQLAlchemyError as exc:
        raise HTTPException(status_code=503, detail="Database is unavailable") from exc
    if current != expected:
        raise HTTPException(status_code=503, detail="Database migrations are pending")
    return {"status": "ready"}


async def internal_mcp(scope, receive, send):
    if scope["type"] == "http":
        supplied = Headers(scope=scope).get(MCP_TOKEN_HEADER, "")
        if not secrets.compare_digest(supplied.encode(), MCP_TOKEN.encode()):
            await Response(status_code=403)(scope, receive, send)
            return
    await mcp_app(scope, receive, send)


app.mount("/", internal_mcp)
