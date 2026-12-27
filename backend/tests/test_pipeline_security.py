import logging

import pytest
from sqlalchemy import select

import detector.pipeline as detection_pipeline
from backend.models import Event
from detector.pipeline import process_event


@pytest.mark.asyncio
async def test_detector_pipeline_redacts_synthetic_password(
    db_session, monkeypatch, caplog
):
    from conftest import TestingSessionLocal

    monkeypatch.setattr(
        detection_pipeline, "async_session_maker", TestingSessionLocal
    )
    synthetic_password = "ONLY-SYNTHETIC-PASS-91F0"
    caplog.set_level(logging.INFO)

    context = await process_event(
        {
            "source_ip": "127.0.0.1",
            "service": "SSH",
            "event_type": "AUTH_ATTEMPT",
            "username": "synthetic-user",
            "password": synthetic_password,
            "result": "FAIL",
        }
    )

    event = await db_session.get(Event, context.event_data["id"])
    assert event is not None
    assert event.password == "***REDACTED***"
    assert synthetic_password not in caplog.text
