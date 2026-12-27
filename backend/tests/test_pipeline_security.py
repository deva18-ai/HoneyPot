import logging

import pytest

import detector.pipeline as detection_pipeline
from backend.models import Event
from detector.pipeline import process_event


@pytest.mark.asyncio
async def test_detector_pipeline_redacts_synthetic_password(
    db_session, monkeypatch, caplog
):
    from conftest import TestingSessionLocal

    monkeypatch.setattr(detection_pipeline, "async_session_maker", TestingSessionLocal)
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
    assert context.event_data["password"] == "***REDACTED***"
    assert synthetic_password not in caplog.text


@pytest.mark.asyncio
async def test_event_api_redacts_synthetic_password(
    client, auth_headers, db_session, caplog
):
    synthetic_password = "ONLY-SYNTHETIC-API-PASS-91F0"
    caplog.set_level(logging.INFO)

    response = await client.post(
        "/api/v1/events",
        headers=auth_headers,
        json={
            "source_ip": "127.0.0.1",
            "service": "SSH",
            "event_type": "AUTH_ATTEMPT",
            "username": "synthetic-user",
            "password": synthetic_password,
            "result": "FAIL",
        },
    )

    assert response.status_code == 201
    assert response.json()["password"] == "***REDACTED***"
    stored = await db_session.get(Event, response.json()["id"])
    assert stored is not None
    assert stored.password == "***REDACTED***"
    assert synthetic_password not in caplog.text
