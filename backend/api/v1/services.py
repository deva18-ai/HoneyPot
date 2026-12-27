import asyncio
import json
from typing import Literal

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

from backend.api.deps import ACTIVE_USER_DEPENDENCY, ADMIN_USER_DEPENDENCY
from backend.core.config import get_settings
from backend.models import User

router = APIRouter(prefix="/services", tags=["services"])
settings = get_settings()


class ServiceAction(BaseModel):
    action: Literal["start", "stop", "restart"]


async def _agent_status():
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection("127.0.0.1", 18765), timeout=0.3
        )
        writer.write(b'{"command":"status"}\n')
        await writer.drain()
        response = json.loads(await asyncio.wait_for(reader.readline(), timeout=0.5))
        writer.close()
        await writer.wait_closed()
        return response.get("services", {})
    except (TimeoutError, OSError):
        return {}
    except (ValueError, json.JSONDecodeError):
        return {}


@router.get("/status")
async def service_status(_: User = ACTIVE_USER_DEPENDENCY):
    services = {
        "SSH": ("SSH", settings.SSH_PORT),
        "FTP": ("FTP", settings.FTP_PORT),
        "Telnet": ("TELNET", settings.TELNET_PORT),
        "Database": ("DB", settings.DB_PORT),
        "HTTP Honeypot": ("HTTP", settings.HTTP_HONEYPOT_PORT),
    }
    agent_services = await _agent_status()
    return {
        "items": [
            {
                "name": name,
                "port": port,
                "status": "active"
                if agent_services.get(agent_name, {}).get("running")
                else "inactive",
            }
            for name, (agent_name, port) in services.items()
        ]
    }


@router.post("/{service_name}/{action}")
async def control_service(
    service_name: str,
    action: Literal["start", "stop", "restart"],
    _: User = ADMIN_USER_DEPENDENCY,
):
    names = {
        "ssh": "SSH",
        "ftp": "FTP",
        "telnet": "TELNET",
        "database": "DB",
        "db": "DB",
    }
    service = names.get(service_name.lower())
    if not service:
        raise HTTPException(status_code=404, detail="Unknown honeypot service")
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection("127.0.0.1", 18765), timeout=0.5
        )
        writer.write(
            json.dumps({"command": action, "service": service}).encode() + b"\n"
        )
        await writer.drain()
        response = json.loads(await asyncio.wait_for(reader.readline(), timeout=5))
        writer.close()
        await writer.wait_closed()
    except (TimeoutError, OSError, json.JSONDecodeError) as exc:
        raise HTTPException(
            status_code=503, detail="Local honeypot agent is unavailable"
        ) from exc
    if not response.get("ok"):
        raise HTTPException(
            status_code=409, detail=response.get("error", "Service action failed")
        )
    return {
        "ok": True,
        "service": service,
        "action": action,
        "services": response.get("services", {}),
    }
