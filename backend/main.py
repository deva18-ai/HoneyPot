import asyncio
import uuid
from contextlib import asynccontextmanager
from datetime import UTC, datetime

import structlog
from fastapi import FastAPI, Request, Response, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from prometheus_client import (
    CONTENT_TYPE_LATEST,
    Counter,
    Gauge,
    Histogram,
    generate_latest,
)
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded
from slowapi.util import get_remote_address
from sqlalchemy import func, select
from sqlalchemy.exc import SQLAlchemyError

from backend.api.v1 import api_router
from backend.core.config import get_settings
from backend.db.session import async_session_maker, close_db, init_db
from backend.models import Alert, Event
from backend.services.websocket import manager

settings = get_settings()

limiter = Limiter(key_func=get_remote_address, default_limits=["100/minute"])

# Prometheus metrics
REQUEST_COUNT = Counter(
    "http_requests_total", "Total HTTP requests", ["method", "endpoint", "status"]
)
REQUEST_DURATION = Histogram(
    "http_request_duration_seconds", "HTTP request duration", ["method", "endpoint"]
)
ACTIVE_CONNECTIONS = Gauge(
    "active_websocket_connections", "Active WebSocket connections"
)
INCIDENTS_TOTAL = Counter("incidents_total", "Total incidents created", ["risk_level"])
ALERTS_TOTAL = Counter("alerts_total", "Total alerts generated", ["alert_type"])
EVENTS_TOTAL = Counter("events_total", "Total events recorded", ["service", "severity"])

structlog.configure(
    processors=[
        structlog.processors.add_log_level,
        structlog.processors.TimeStamper(fmt="iso"),
        structlog.processors.JSONRenderer(),
    ],
    logger_factory=structlog.stdlib.LoggerFactory(),
)

logger = structlog.get_logger()


async def _poll_agent_events(stop: asyncio.Event):
    """Forward events written by the separate agent process to dashboard sockets."""
    last_event_id = 0
    last_alert_id = 0
    async with async_session_maker() as db:
        last_event_id = (await db.execute(select(func.max(Event.id)))).scalar() or 0
        last_alert_id = (await db.execute(select(func.max(Alert.id)))).scalar() or 0

    while not stop.is_set():
        try:
            async with async_session_maker() as db:
                events = (
                    (
                        await db.execute(
                            select(Event)
                            .where(Event.id > last_event_id)
                            .order_by(Event.id)
                        )
                    )
                    .scalars()
                    .all()
                )
                for event in events:
                    await manager.broadcast(
                        "event",
                        {
                            "type": "event",
                            "data": {
                                "id": event.id,
                                "timestamp": event.timestamp.isoformat(),
                                "source_ip": event.source_ip,
                                "service": event.service,
                                "event_type": event.event_type,
                                "severity": event.severity,
                                "threat_score": event.threat_score,
                                "classification": event.classification,
                                "mitre_techniques": event.mitre_techniques,
                            },
                        },
                    )
                    last_event_id = event.id

                alerts = (
                    (
                        await db.execute(
                            select(Alert)
                            .where(Alert.id > last_alert_id)
                            .order_by(Alert.id)
                        )
                    )
                    .scalars()
                    .all()
                )
                for alert in alerts:
                    await manager.broadcast(
                        "alert",
                        {
                            "type": "alert",
                            "data": {
                                "id": alert.id,
                                "event_id": alert.event_id,
                                "alert_type": alert.alert_type,
                                "message": alert.message,
                                "created_at": (
                                    alert.created_at or datetime.now(UTC)
                                ).isoformat(),
                                "acknowledged": alert.acknowledged,
                            },
                        },
                    )
                    last_alert_id = alert.id
        except SQLAlchemyError as exc:
            logger.warning("agent_event_poll_failed", error=str(exc))
        try:
            await asyncio.wait_for(stop.wait(), timeout=0.5)
        except TimeoutError:
            pass


def get_correlation_id(request: Request) -> str:
    return request.headers.get("X-Correlation-ID") or str(uuid.uuid4())


@asynccontextmanager
async def lifespan(app: FastAPI):
    logger.info("starting_application", version=settings.APP_VERSION)
    await init_db()
    stop_polling = asyncio.Event()
    polling_task = asyncio.create_task(_poll_agent_events(stop_polling))
    yield

    logger.info("shutting_down_application")
    stop_polling.set()
    await polling_task
    # Do NOT stop honeypots here; the central control agent manages lifecycle
    await close_db()


app = FastAPI(
    title=settings.APP_NAME,
    version=settings.APP_VERSION,
    description="HoneyTrap - Advanced Honeypot Intrusion Detection System",
    docs_url="/docs",
    redoc_url="/redoc",
    openapi_url="/openapi.json",
    lifespan=lifespan,
)

app.state.limiter = limiter


async def _handle_rate_limit(request: Request, exc: Exception) -> Response:
    if isinstance(exc, RateLimitExceeded):
        return _rate_limit_exceeded_handler(request, exc)
    return JSONResponse(status_code=500, content={"detail": "Internal server error"})


app.add_exception_handler(RateLimitExceeded, _handle_rate_limit)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.CORS_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(api_router, prefix="/api/v1")

app.mount("/static", StaticFiles(directory=settings.DASHBOARD_DIR), name="static")


@app.get("/metrics")
async def metrics():
    return Response(content=generate_latest(), media_type=CONTENT_TYPE_LATEST)


@app.middleware("http")
async def log_requests(request: Request, call_next):
    start_time = datetime.now(UTC)
    correlation_id = get_correlation_id(request)

    # Bind correlation ID to logger context
    request_logger = logger.bind(correlation_id=correlation_id)

    response = await call_next(request)
    duration = (datetime.now(UTC) - start_time).total_seconds()

    endpoint = request.url.path
    REQUEST_COUNT.labels(
        method=request.method, endpoint=endpoint, status=response.status_code
    ).inc()
    REQUEST_DURATION.labels(method=request.method, endpoint=endpoint).observe(duration)

    request_logger.info(
        "http_request",
        method=request.method,
        path=request.url.path,
        status_code=response.status_code,
        duration=duration,
        client_ip=request.client.host if request.client else None,
    )

    # Add correlation ID to response headers
    response.headers["X-Correlation-ID"] = correlation_id
    return response


@app.exception_handler(Exception)
async def global_exception_handler(request: Request, exc: Exception):
    logger.exception("unhandled_exception", path=request.url.path, error=str(exc))
    return JSONResponse(status_code=500, content={"detail": "Internal server error"})


@app.websocket("/ws/events")
async def websocket_events(websocket: WebSocket):
    protocols = websocket.scope.get("subprotocols", [])
    token = next(
        (
            protocol.removeprefix("bearer.")
            for protocol in protocols
            if protocol.startswith("bearer.")
        ),
        None,
    )
    await manager.connect(
        websocket,
        channel="event",
        token=token,
        subprotocol="honeytrap" if "honeytrap" in protocols else None,
    )
    try:
        while True:
            data = await websocket.receive_text()
            if data == "ping":
                await websocket.send_text("pong")
    except WebSocketDisconnect:
        await manager.disconnect(websocket, channel="event")


@app.websocket("/ws/alerts")
async def websocket_alerts(websocket: WebSocket):
    protocols = websocket.scope.get("subprotocols", [])
    token = next(
        (
            protocol.removeprefix("bearer.")
            for protocol in protocols
            if protocol.startswith("bearer.")
        ),
        None,
    )
    await manager.connect(
        websocket,
        channel="alert",
        token=token,
        subprotocol="honeytrap" if "honeytrap" in protocols else None,
    )
    try:
        while True:
            data = await websocket.receive_text()
            if data == "ping":
                await websocket.send_text("pong")
    except WebSocketDisconnect:
        await manager.disconnect(websocket, channel="alert")


def broadcast_event(event_data: dict):
    import asyncio

    asyncio.create_task(manager.broadcast("event", event_data))


def broadcast_alert(alert_data: dict):
    import asyncio

    asyncio.create_task(manager.broadcast("alert", alert_data))
