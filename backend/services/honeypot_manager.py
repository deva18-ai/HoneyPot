import asyncio
from datetime import UTC, datetime
from typing import Any

import structlog
from sqlalchemy.exc import SQLAlchemyError

from backend.core.config import get_settings
from backend.db.session import async_session_maker
from backend.models import Event, Session
from backend.services.alert_dedup import alert_dedup_service
from backend.services.incident import classify_attack, map_to_mitre
from backend.services.websocket import broadcast_event

logger = structlog.get_logger()

settings = get_settings()
HONEYPOT_BIND_HOST = "127.0.0.1"


class HoneypotServiceStatus:
    STOPPED = "stopped"
    STARTING = "starting"
    RUNNING = "running"
    STOPPING = "stopping"
    ERROR = "error"


class BaseHoneypotService:
    """
    Base class for honeypot services managed by HoneypotManager.
    Provides start/stop/restart/status with asyncio integration.
    """

    def __init__(self, name: str, port: int):
        self.name = name
        self.port = port
        self.server: asyncio.Server | None = None
        self.running = False
        self.status = HoneypotServiceStatus.STOPPED
        self.last_start: float | None = None
        self.connection_count = 0

    async def start(self) -> bool:
        """Start the honeypot service. Returns True if successfully started."""
        if self.running:
            logger.warning(
                "honeypot_already_running", service=self.name, port=self.port
            )
            return True

        try:
            self.status = HoneypotServiceStatus.STARTING
            logger.info("starting_honeypot", service=self.name, port=self.port)

            self.server = await asyncio.start_server(
                self._handle_client, HONEYPOT_BIND_HOST, self.port
            )
            self.running = True
            self.status = HoneypotServiceStatus.RUNNING
            self.last_start = asyncio.get_event_loop().time()
            logger.info(
                "honeypot_started",
                service=self.name,
                port=self.port,
                host=HONEYPOT_BIND_HOST,
            )
            return True
        except OSError as e:
            logger.error(
                "honeypot_port_bind_failed",
                service=self.name,
                port=self.port,
                error=str(e),
            )
            self.status = HoneypotServiceStatus.ERROR
            return False
        except RuntimeError as e:
            logger.error(
                "honeypot_start_error", service=self.name, port=self.port, error=str(e)
            )
            self.status = HoneypotServiceStatus.ERROR
            return False

    async def stop(self) -> bool:
        """Stop the honeypot service. Returns True if successfully stopped."""
        if not self.running:
            logger.warning("honeypot_not_running", service=self.name, port=self.port)
            return True

        self.status = HoneypotServiceStatus.STOPPING
        self.running = False

        if self.server:
            try:
                self.server.close()
                await asyncio.wait_for(self.server.wait_closed(), timeout=5.0)
            except (TimeoutError, OSError) as exc:
                logger.warning(
                    "honeypot_shutdown_failed", service=self.name, error=str(exc)
                )

        self.server = None
        self.status = HoneypotServiceStatus.STOPPED
        logger.info("honeypot_stopped", service=self.name)
        return True

    async def _handle_client(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ):
        addr = writer.get_extra_info("peername")
        ip = addr[0] if addr else "unknown"
        try:
            await self.handle_connection(reader, writer, ip)
        except (OSError, RuntimeError, ValueError, UnicodeError) as e:
            logger.error("client_handler_error", service=self.name, error=str(e), ip=ip)
        finally:
            writer.close()
            await writer.wait_closed()

    async def handle_connection(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter, ip: str
    ):
        """Override in subclasses to handle connections."""
        raise NotImplementedError

    async def _create_session(self, service: str, ip: str) -> int | None:
        """Create a session record in the database."""
        try:
            async with async_session_maker() as db:
                session = Session(
                    source_ip=ip,
                    service=service,
                    started_at=datetime.now(UTC),
                )
                db.add(session)
                await db.commit()
                await db.refresh(session)
                return session.id
        except SQLAlchemyError as e:
            logger.error("session_create_error", service=self.name, error=str(e))
            return None

    async def _log_event(self, event_data: dict) -> int | None:
        """Log an event and broadcast it via WebSocket."""
        try:
            async with async_session_maker() as db:
                # Strip password from event data before storage
                event_data_copy = event_data.copy()
                if "password" in event_data_copy:
                    event_data_copy["password"] = "***REDACTED***"
                # risk_level is used to update the related session, but is not an
                # Event column in the database model.
                risk_level = event_data_copy.pop("risk_level", None)
                if "severity" not in event_data_copy:
                    event_data_copy["severity"] = (
                        risk_level
                        if risk_level in {"CRITICAL", "HIGH", "MEDIUM", "LOW"}
                        else "LOW"
                    )

                event = Event(**event_data_copy)
                db.add(event)

                if event_data.get("session_id"):
                    await db.execute(
                        Session.__table__.update()
                        .where(Session.id == event_data.get("session_id"))
                        .values(
                            event_count=Session.event_count + 1,
                            risk_level=event_data.get("risk_level", "LOW"),
                        )
                    )

                await db.commit()
                await db.refresh(event)

                # Broadcast event via WebSocket
                broadcast_event(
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
                    }
                )

                # Classify and create alerts for significant events
                classification = event.classification or ""
                if classification.startswith(("BRUTE_FORCE", "EXPLOIT", "SCAN")):
                    alert_type = classification.split("|")[0]
                    await alert_dedup_service.create_alert(
                        alert_type=alert_type,
                        source_ip=event.source_ip,
                        message=f"{alert_type} detected from {event.source_ip}",
                        event_id=event.id,
                        classification=event.classification or "UNKNOWN",
                    )

                return event.id
        except SQLAlchemyError as e:
            logger.error("event_log_error", service=self.name, error=str(e))
            return None


class SSHService(BaseHoneypotService):
    """SSH honeypot service simulating an OpenSSH server."""

    def __init__(self, port: int):
        super().__init__("SSH", port)

    async def handle_connection(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter, ip: str
    ):
        session_id = await self._create_session("SSH", ip)
        try:
            writer.write(b"SSH-2.0-OpenSSH_8.9-HoneyTrap\r\nlogin: ")
            await writer.drain()
            try:
                username = (
                    (await asyncio.wait_for(reader.read(256), timeout=10))
                    .decode("utf-8", "ignore")
                    .strip()
                )
            except TimeoutError:
                username = ""

            writer.write(b"password: ")
            await writer.drain()
            try:
                await asyncio.wait_for(reader.read(256), timeout=10)
            except TimeoutError:
                pass

            # Generate synthetic classification - NO real password storage
            event_data = {
                "source_ip": ip,
                "service": "SSH",
                "event_type": "AUTH_ATTEMPT",
                "username": username,
                # NOTE: password is intentionally NOT stored - use synthetic data
                "password": "***REDACTED***",
                "result": "FAIL",
                "session_id": session_id,
                "fingerprint": "unknown-socket-client",
                "country": "LOCAL-LAB",
            }

            classification = classify_attack(event_data, [])
            event_data.update(classification)
            event_data["mitre_techniques"] = ",".join(
                map_to_mitre(classification["classification"])
            )

            await self._log_event(event_data)

            writer.write(b"Access denied. This is a defensive honeypot.\r\n")
            await writer.drain()
        except (OSError, RuntimeError) as e:
            await self._log_event(
                {
                    "source_ip": ip,
                    "service": "SSH",
                    "event_type": "CONNECTION",
                    "payload": str(e),
                    "result": "FAIL",
                    "session_id": session_id,
                }
            )
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except OSError as exc:
                logger.debug(
                    "honeypot_client_cleanup_failed", service=self.name, error=str(exc)
                )


class FTPService(BaseHoneypotService):
    """FTP honeypot service simulating a FTP server."""

    def __init__(self, port: int):
        super().__init__("FTP", port)

    async def handle_connection(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter, ip: str
    ):
        session_id = await self._create_session("FTP", ip)
        try:
            writer.write(b"220 HoneyTrap FTP Service\r\nUsername: ")
            await writer.drain()
            try:
                username = (
                    (await asyncio.wait_for(reader.read(256), timeout=10))
                    .decode("utf-8", "ignore")
                    .strip()
                )
            except TimeoutError:
                username = ""

            writer.write(b"Password: ")
            await writer.drain()
            try:
                await asyncio.wait_for(reader.read(256), timeout=10)
            except TimeoutError:
                pass

            # Generate synthetic classification - NO real password storage
            event_data = {
                "source_ip": ip,
                "service": "FTP",
                "event_type": "AUTH_ATTEMPT",
                "username": username,
                # NOTE: password is intentionally NOT stored - use synthetic data
                "password": "***REDACTED***",
                "result": "FAIL",
                "session_id": session_id,
                "fingerprint": "unknown-socket-client",
                "country": "LOCAL-LAB",
            }

            classification = classify_attack(event_data, [])
            event_data.update(classification)
            event_data["mitre_techniques"] = ",".join(
                map_to_mitre(classification["classification"])
            )

            await self._log_event(event_data)

            writer.write(b"530 Login incorrect\r\n")
            await writer.drain()
        except (OSError, RuntimeError) as e:
            await self._log_event(
                {
                    "source_ip": ip,
                    "service": "FTP",
                    "event_type": "CONNECTION",
                    "payload": str(e),
                    "result": "FAIL",
                    "session_id": session_id,
                }
            )
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except OSError as exc:
                logger.debug(
                    "honeypot_client_cleanup_failed", service=self.name, error=str(exc)
                )


class TelnetService(BaseHoneypotService):
    """Telnet honeypot service simulating a Telnet server."""

    def __init__(self, port: int):
        super().__init__("TELNET", port)

    async def handle_connection(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter, ip: str
    ):
        session_id = await self._create_session("TELNET", ip)
        try:
            writer.write(b"Welcome to HoneyTrap Telnet\r\nlogin: ")
            await writer.drain()
            try:
                username = (
                    (await asyncio.wait_for(reader.read(256), timeout=10))
                    .decode("utf-8", "ignore")
                    .strip()
                )
            except TimeoutError:
                username = ""

            writer.write(b"Password: ")
            await writer.drain()
            try:
                await asyncio.wait_for(reader.read(256), timeout=10)
            except TimeoutError:
                pass

            # Generate synthetic classification - NO real password storage
            event_data = {
                "source_ip": ip,
                "service": "TELNET",
                "event_type": "AUTH_ATTEMPT",
                "username": username,
                # NOTE: password is intentionally NOT stored - use synthetic data
                "password": "***REDACTED***",
                "result": "FAIL",
                "session_id": session_id,
                "fingerprint": "unknown-socket-client",
                "country": "LOCAL-LAB",
            }

            classification = classify_attack(event_data, [])
            event_data.update(classification)
            event_data["mitre_techniques"] = ",".join(
                map_to_mitre(classification["classification"])
            )

            await self._log_event(event_data)

            writer.write(b"Login failed.\r\n")
            await writer.drain()
        except (OSError, RuntimeError) as e:
            await self._log_event(
                {
                    "source_ip": ip,
                    "service": "TELNET",
                    "event_type": "CONNECTION",
                    "payload": str(e),
                    "result": "FAIL",
                    "session_id": session_id,
                }
            )
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except OSError as exc:
                logger.debug(
                    "honeypot_client_cleanup_failed", service=self.name, error=str(exc)
                )


class DBService(BaseHoneypotService):
    """Database honeypot service simulating a PostgreSQL database."""

    def __init__(self, port: int):
        super().__init__("DB", port)

    async def handle_connection(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter, ip: str
    ):
        session_id = await self._create_session("DB", ip)
        try:
            writer.write(b"PostgreSQL 15.2 HoneyTrap Database\r\n")
            await writer.drain()
            try:
                data = (
                    (await asyncio.wait_for(reader.read(512), timeout=10))
                    .decode("utf-8", "ignore")
                    .strip()
                )
            except TimeoutError:
                data = ""

            # Generate synthetic classification
            event_data = {
                "source_ip": ip,
                "service": "DB",
                "event_type": "BANNER_PROBE",
                "payload": data,
                "result": "SUCCESS",
                "session_id": session_id,
                "fingerprint": "unknown-socket-client",
                "country": "LOCAL-LAB",
            }

            classification = classify_attack(event_data, [])
            event_data.update(classification)
            event_data["mitre_techniques"] = ",".join(
                map_to_mitre(classification["classification"])
            )

            await self._log_event(event_data)

            writer.write(
                b"ERROR: synthetic database endpoint; no real database is exposed.\r\n"
            )
            await writer.drain()
        except (OSError, RuntimeError) as e:
            await self._log_event(
                {
                    "source_ip": ip,
                    "service": "DB",
                    "event_type": "CONNECTION",
                    "payload": str(e),
                    "result": "FAIL",
                    "session_id": session_id,
                }
            )
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except OSError as exc:
                logger.debug(
                    "honeypot_client_cleanup_failed", service=self.name, error=str(exc)
                )


class HoneypotManager:
    """
    Central manager for all honeypot services.
    Provides start/stop/restart/status for individual services or all services.
    Does NOT auto-start; must be explicitly started.
    """

    def __init__(self):
        self.services: dict[str, BaseHoneypotService] = {}
        self._service_map: dict[int, BaseHoneypotService] = {}
        self._monitor_task: asyncio.Task | None = None
        self._shutdown_event = asyncio.Event()

    def register(self, service: BaseHoneypotService):
        """Register a honeypot service with the manager."""
        self.services[service.name] = service
        self._service_map[service.port] = service
        logger.info("honeypot_service_registered", name=service.name, port=service.port)

    def unregister(self, name: str):
        """Unregister a honeypot service."""
        if name in self.services:
            del self.services[name]
        # Remove from port map
        for svc in self.services.values():
            if svc.port == self._get_port_by_name(name):
                pass  # handled below
        logger.info("honeypot_service_unregistered", name=name)

    def _get_port_by_name(self, name: str) -> int | None:
        for svc in self.services.values():
            if svc.name == name:
                return svc.port
        return None

    async def start_all(self):
        """Start all registered honeypot services sequentially."""
        services_to_start = [
            SSHService(settings.SSH_PORT),
            FTPService(settings.FTP_PORT),
            TelnetService(settings.TELNET_PORT),
            DBService(settings.DB_PORT),
        ]

        for service in services_to_start:
            self.register(service)
            started = await service.start()
            if not started:
                logger.error(
                    "honeypot_start_failed", name=service.name, port=service.port
                )

        logger.info(
            "all_honeypots_started",
            count=len([s for s in self.services.values() if s.running]),
        )

    async def stop_all(self):
        """Stop all registered honeypot services."""
        # Stop in reverse order of registration
        for service_name in reversed(list(self.services.keys())):
            service = self.services[service_name]
            await service.stop()

        logger.info("all_honeypots_stopped")

    async def start_service(self, name: str) -> bool:
        """Start a specific honeypot service by name."""
        if name not in self.services:
            logger.error("honeypot_service_not_found", name=name)
            return False

        service = self.services[name]
        if service.running:
            logger.warning("honeypot_already_running", name=name)
            return True

        return await service.start()

    async def stop_service(self, name: str) -> bool:
        """Stop a specific honeypot service by name."""
        if name not in self.services:
            logger.error("honeypot_service_not_found", name=name)
            return False

        service = self.services[name]
        return await service.stop()

    async def restart_service(self, name: str) -> bool:
        """Restart a specific honeypot service by name."""
        if name not in self.services:
            logger.error("honeypot_service_not_found", name=name)
            return False

        service = self.services[name]
        await service.stop()
        return await service.start()

    def get_service_status(self, name: str) -> dict[str, Any]:
        """Get the status of a specific honeypot service."""
        if name not in self.services:
            return {
                "name": name,
                "status": HoneypotServiceStatus.ERROR,
                "running": False,
                "port": None,
            }

        service = self.services[name]
        return {
            "name": service.name,
            "status": service.status,
            "running": service.running,
            "port": service.port,
            "last_start": service.last_start,
            "connection_count": service.connection_count,
        }

    def get_all_status(self) -> dict[str, Any]:
        """Get the status of all honeypot services."""
        return {
            name: self.get_service_status(name) for name in sorted(self.services.keys())
        }

    async def generate_synthetic_event(
        self, service: str, source_ip: str = "127.0.0.1"
    ) -> dict:
        """Generate a synthetic event for testing/demo purposes."""

        from backend.services.incident import classify_attack, map_to_mitre

        event_data = {
            "source_ip": source_ip,
            "service": service,
            "event_type": "AUTH_ATTEMPT",
            "username": "testuser",
            "password": "***SYNTHETIC***",
            "result": "FAIL",
            "session_id": None,
            "fingerprint": "synthetic-test-client",
            "country": "LOCAL-LAB",
        }

        classification = classify_attack(event_data, [])
        event_data.update(classification)
        event_data["mitre_techniques"] = ",".join(
            map_to_mitre(classification["classification"])
        )

        # Log the event
        # We need to create a minimal event without a full service instance
        # For synthetic events, we'll just return the data
        return event_data

    async def handle_incoming_connection(
        self,
        service: str,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        ip: str,
    ):
        """Handle an incoming connection to a simulated service."""
        # This is a unified handler that dispatches to the appropriate service
        port = self._get_port_by_name(service) or 0
        logger.info("incoming_connection", service=service, ip=ip, port=port)

        # Generate synthetic event (no password storage)
        synthetic_event = {
            "source_ip": ip,
            "service": service,
            "event_type": "CONNECTION",
            "username": "unknown",
            "password": "***REDACTED***",
            "result": "FAIL",
            "session_id": None,
            "fingerprint": "unknown-socket-client",
            "country": "LOCAL-LAB",
        }

        from backend.services.incident import classify_attack, map_to_mitre

        classification = classify_attack(synthetic_event, [])
        synthetic_event.update(classification)
        synthetic_event["mitre_techniques"] = ",".join(
            map_to_mitre(classification["classification"])
        )

        event_logger = self.services.get(service.upper())
        if event_logger is None:
            raise RuntimeError(f"No active honeypot service registered for {service}")
        await event_logger._log_event(synthetic_event)

        # Send generic honeypot response
        try:
            writer.write(
                b"This is a defensive honeypot. All connections are logged.\r\n"
            )
            await writer.drain()
            writer.close()
            await writer.wait_closed()
        except OSError as exc:
            logger.debug("generic_client_cleanup_failed", error=str(exc))


# Global instance
honeypot_manager = HoneypotManager()


async def start_all_honeypots() -> dict[str, Any]:
    """Start all honeypot services. Meant to be called by the central agent or script."""
    await honeypot_manager.start_all()
    return honeypot_manager.get_all_status()


async def stop_all_honeypots() -> dict[str, Any]:
    """Stop all honeypot services."""
    await honeypot_manager.stop_all()
    return honeypot_manager.get_all_status()


async def start_service(name: str) -> dict[str, Any]:
    """Start a specific honeypot service."""
    await honeypot_manager.start_service(name)
    return honeypot_manager.get_service_status(name)


async def stop_service(name: str) -> dict[str, Any]:
    """Stop a specific honeypot service."""
    await honeypot_manager.stop_service(name)
    return honeypot_manager.get_service_status(name)


async def restart_service(name: str) -> dict[str, Any]:
    """Restart a specific honeypot service."""
    await honeypot_manager.restart_service(name)
    return honeypot_manager.get_service_status(name)


def get_honeypot_manager() -> HoneypotManager:
    """Get the global honeypot manager instance."""
    return honeypot_manager
