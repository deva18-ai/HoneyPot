import asyncio
import csv
import io
import json
from datetime import UTC, datetime
from pathlib import Path

import structlog
from fastapi import APIRouter, BackgroundTasks, Query
from fastapi.responses import FileResponse
from sqlalchemy import desc, select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.api.deps import ACTIVE_USER_DEPENDENCY, DB_DEPENDENCY
from backend.core.config import get_settings
from backend.models import Event, Incident, User

settings = get_settings()
router = APIRouter(prefix="/reports", tags=["reports"])

REPORT_DIR = settings.REPORT_DIR
REPORT_DIR.mkdir(parents=True, exist_ok=True)
logger = structlog.get_logger()


@router.get("/export/csv")
async def export_events_csv(
    background_tasks: BackgroundTasks,
    start_time: datetime | None = None,
    end_time: datetime | None = None,
    source_ip: str | None = None,
    severity: str | None = None,
    db: AsyncSession = DB_DEPENDENCY,
    current_user: User = ACTIVE_USER_DEPENDENCY,
):
    query = select(Event).order_by(Event.timestamp)

    if start_time:
        query = query.where(Event.timestamp >= start_time)
    if end_time:
        query = query.where(Event.timestamp <= end_time)
    if source_ip:
        query = query.where(Event.source_ip == source_ip)
    if severity:
        query = query.where(Event.severity == severity)

    result = await db.execute(query)
    events = result.scalars().all()

    filename = f"honeytrap_events_{datetime.now(UTC).strftime('%Y%m%d_%H%M%S')}.csv"
    filepath = REPORT_DIR / filename

    fields = [
        "id",
        "timestamp",
        "source_ip",
        "service",
        "event_type",
        "username",
        "request_path",
        "result",
        "severity",
        "threat_score",
        "fingerprint",
        "country",
        "classification",
        "mitre_techniques",
        "confidence",
    ]

    output = io.StringIO(newline="")
    writer = csv.DictWriter(output, fieldnames=fields)
    writer.writeheader()
    for e in events:
        writer.writerow(
            {
                "id": e.id,
                "timestamp": e.timestamp.isoformat() if e.timestamp else "",
                "source_ip": e.source_ip,
                "service": e.service,
                "event_type": e.event_type,
                "username": e.username or "",
                "request_path": e.request_path or "",
                "result": e.result or "",
                "severity": e.severity,
                "threat_score": e.threat_score,
                "fingerprint": e.fingerprint or "",
                "country": e.country or "",
                "classification": e.classification or "",
                "mitre_techniques": e.mitre_techniques or "",
                "confidence": e.confidence or "",
            }
        )
    await asyncio.to_thread(filepath.write_text, output.getvalue(), encoding="utf-8")

    background_tasks.add_task(cleanup_file, filepath)
    return FileResponse(filepath, media_type="text/csv", filename=filename)


@router.get("/export/incidents/csv")
async def export_incidents_csv(
    background_tasks: BackgroundTasks,
    start_time: datetime | None = None,
    end_time: datetime | None = None,
    status: str | None = None,
    risk_level: str | None = None,
    db: AsyncSession = DB_DEPENDENCY,
    current_user: User = ACTIVE_USER_DEPENDENCY,
):
    query = select(Incident).order_by(Incident.first_seen)

    if start_time:
        query = query.where(Incident.first_seen >= start_time)
    if end_time:
        query = query.where(Incident.first_seen <= end_time)
    if status:
        query = query.where(Incident.status == status)
    if risk_level:
        query = query.where(Incident.risk_level == risk_level)

    result = await db.execute(query)
    incidents = result.scalars().all()

    filename = f"honeytrap_incidents_{datetime.now(UTC).strftime('%Y%m%d_%H%M%S')}.csv"
    filepath = REPORT_DIR / filename

    fields = [
        "incident_id",
        "title",
        "risk_level",
        "threat_score",
        "classification",
        "status",
        "source_ip",
        "target_service",
        "first_seen",
        "last_seen",
        "duration_seconds",
        "event_count",
        "alert_count",
        "mitre_techniques",
        "tags",
    ]

    output = io.StringIO(newline="")
    writer = csv.DictWriter(output, fieldnames=fields)
    writer.writeheader()
    for i in incidents:
        writer.writerow(
            {
                "incident_id": i.incident_id,
                "title": i.title or "",
                "risk_level": i.risk_level,
                "threat_score": i.threat_score,
                "classification": i.classification,
                "status": i.status,
                "source_ip": i.source_ip,
                "target_service": i.target_service or "",
                "first_seen": i.first_seen.isoformat() if i.first_seen else "",
                "last_seen": i.last_seen.isoformat() if i.last_seen else "",
                "duration_seconds": i.duration_seconds,
                "event_count": i.event_count,
                "alert_count": i.alert_count,
                "mitre_techniques": i.mitre_techniques or "",
                "tags": i.tags or "",
            }
        )
    await asyncio.to_thread(filepath.write_text, output.getvalue(), encoding="utf-8")

    background_tasks.add_task(cleanup_file, filepath)
    return FileResponse(filepath, media_type="text/csv", filename=filename)


@router.get("/export/json")
async def export_events_json(
    background_tasks: BackgroundTasks,
    limit: int = Query(1000, ge=1, le=10000),
    db: AsyncSession = DB_DEPENDENCY,
    current_user: User = ACTIVE_USER_DEPENDENCY,
):
    result = await db.execute(
        select(Event).order_by(desc(Event.timestamp)).limit(limit)
    )
    events = result.scalars().all()

    filename = f"honeytrap_events_{datetime.now(UTC).strftime('%Y%m%d_%H%M%S')}.json"
    filepath = REPORT_DIR / filename

    data = []
    for e in events:
        data.append(
            {
                "id": e.id,
                "timestamp": e.timestamp.isoformat() if e.timestamp else None,
                "source_ip": e.source_ip,
                "service": e.service,
                "event_type": e.event_type,
                "username": e.username,
                "request_path": e.request_path,
                "result": e.result,
                "severity": e.severity,
                "threat_score": e.threat_score,
                "fingerprint": e.fingerprint,
                "country": e.country,
                "classification": e.classification,
                "mitre_techniques": e.mitre_techniques.split(",")
                if e.mitre_techniques
                else [],
                "confidence": e.confidence,
            }
        )

    await asyncio.to_thread(
        filepath.write_text, json.dumps(data, indent=2), encoding="utf-8"
    )

    background_tasks.add_task(cleanup_file, filepath)
    return FileResponse(filepath, media_type="application/json", filename=filename)


@router.get("/list")
async def list_reports(current_user: User = ACTIVE_USER_DEPENDENCY):
    files = []
    for f in REPORT_DIR.glob("*"):
        if f.is_file():
            stat = f.stat()
            files.append(
                {
                    "filename": f.name,
                    "size": stat.st_size,
                    "created": datetime.fromtimestamp(
                        stat.st_ctime, tz=UTC
                    ).isoformat(),
                }
            )

    return {"reports": sorted(files, key=lambda x: x["created"], reverse=True)}


def cleanup_file(filepath: Path):
    try:
        if filepath.exists():
            filepath.unlink()
    except OSError as exc:
        logger.warning("report_cleanup_failed", path=str(filepath), error=str(exc))
