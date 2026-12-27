from fastapi import APIRouter
from redis.exceptions import RedisError
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession

from backend.api.deps import DB_DEPENDENCY
from backend.core.config import get_settings
from backend.schemas import HealthResponse

settings = get_settings()
router = APIRouter(prefix="/health", tags=["health"])


@router.get("", response_model=HealthResponse)
async def health_check(db: AsyncSession = DB_DEPENDENCY):
    db_status = "healthy"
    redis_status = "not_configured"

    try:
        await db.execute(text("SELECT 1"))
    except SQLAlchemyError:
        db_status = "unhealthy"

    try:
        import redis.asyncio as redis

        r = redis.from_url(settings.REDIS_URL)
        await r.ping()
        await r.close()
        redis_status = "healthy"
    except (RedisError, OSError, TimeoutError):
        redis_status = "unhealthy"

    return HealthResponse(
        status="healthy" if db_status == "healthy" else "degraded",
        service=settings.APP_NAME,
        version=settings.APP_VERSION,
        database=db_status,
        redis=redis_status,
    )


@router.get("/ready")
async def readiness_check(db: AsyncSession = DB_DEPENDENCY):
    try:
        await db.execute(text("SELECT 1"))
        return {"status": "ready"}
    except SQLAlchemyError:
        return {"status": "not_ready"}, 503


@router.get("/live")
async def liveness_check():
    return {"status": "alive"}
