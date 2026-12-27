"""
Process manager for HoneyTrap agent - Windows-compatible implementation.

Provides reliable cross-process agent lifecycle management using:
- PID file with heartbeat timestamp
- Actual port binding checks
- Process existence verification
- Single-instance enforcement
"""

import asyncio
import os
import signal
import time

import psutil
import structlog

from backend.core.config import get_settings

logger = structlog.get_logger()
settings = get_settings()

# Agent state directory
AGENT_STATE_DIR = settings.DATA_DIR / "agent"
AGENT_STATE_DIR.mkdir(parents=True, exist_ok=True)

PID_FILE = AGENT_STATE_DIR / "agent.pid"
HEARTBEAT_FILE = AGENT_STATE_DIR / "agent.heartbeat"
STATE_FILE = AGENT_STATE_DIR / "agent.state"

# Process manager will check if process is alive within this window
HEARTBEAT_TIMEOUT = 30  # seconds


class AgentProcessManager:
    """Manages agent process lifecycle with Windows compatibility."""

    @staticmethod
    def write_pid() -> None:
        """Write current process PID to file."""
        pid = os.getpid()
        PID_FILE.write_text(str(pid))
        logger.info("agent_pid_written", pid=pid, file=str(PID_FILE))

    @staticmethod
    def remove_pid() -> None:
        """Remove PID file on clean shutdown."""
        if PID_FILE.exists():
            PID_FILE.unlink()
            logger.info("agent_pid_removed")

    @staticmethod
    def read_pid() -> int | None:
        """Read PID from file, return None if not found or invalid."""
        if not PID_FILE.exists():
            return None
        try:
            pid_str = PID_FILE.read_text().strip()
            return int(pid_str)
        except (OSError, ValueError) as e:
            logger.warning("agent_pid_read_failed", error=str(e))
            return None

    @staticmethod
    def is_process_running(pid: int) -> bool:
        """Check if process with given PID is actually running."""
        try:
            process = psutil.Process(pid)
            # Check if it's still alive and not a zombie
            return bool(
                process.is_running() and process.status() != psutil.STATUS_ZOMBIE
            )
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            return False

    @staticmethod
    def update_heartbeat() -> None:
        """Update heartbeat timestamp to indicate agent is alive."""
        HEARTBEAT_FILE.write_text(str(time.time()))

    @staticmethod
    def read_heartbeat() -> float | None:
        """Read heartbeat timestamp, return None if not found."""
        if not HEARTBEAT_FILE.exists():
            return None
        try:
            return float(HEARTBEAT_FILE.read_text().strip())
        except (OSError, ValueError):
            return None

    @staticmethod
    def is_heartbeat_fresh() -> bool:
        """Check if heartbeat is recent enough to consider agent alive."""
        heartbeat = AgentProcessManager.read_heartbeat()
        if heartbeat is None:
            return False
        return (time.time() - heartbeat) < HEARTBEAT_TIMEOUT

    @staticmethod
    def is_agent_running() -> bool:
        """
        Determine if agent is actually running by checking:
        1. PID file exists
        2. Process with that PID exists
        3. Heartbeat is recent (optional, for future daemon mode)
        """
        pid = AgentProcessManager.read_pid()
        if pid is None:
            return False

        if not AgentProcessManager.is_process_running(pid):
            # Stale PID file
            logger.warning("agent_stale_pid_found", pid=pid)
            AgentProcessManager.cleanup_stale_state()
            return False

        return True

    @staticmethod
    def check_port_listening(port: int) -> bool:
        """Check if a port is actually bound/listening on localhost."""
        try:
            for conn in psutil.net_connections(kind="inet"):
                if conn.laddr.port == port and conn.status == psutil.CONN_LISTEN:
                    # Check if it's bound to localhost or 0.0.0.0
                    return True
            return False
        except (psutil.AccessDenied, psutil.Error):
            # Fallback: try to bind the port
            import socket

            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            try:
                sock.bind(("127.0.0.1", port))
                sock.close()
                return False  # Port was free, so nothing is listening
            except OSError:
                return True  # Port is in use, something is listening
            finally:
                try:
                    sock.close()
                except OSError as exc:
                    logger.debug("status_probe_socket_close_failed", error=str(exc))

    @staticmethod
    def enforce_single_instance() -> bool:
        """
        Ensure only one agent instance can run.
        Returns True if this instance can proceed, False if another is running.
        """
        if AgentProcessManager.is_agent_running():
            pid = AgentProcessManager.read_pid()
            logger.error("agent_already_running", pid=pid)
            return False
        return True

    @staticmethod
    def cleanup_stale_state() -> None:
        """Remove stale PID and state files."""
        if PID_FILE.exists():
            PID_FILE.unlink()
        if HEARTBEAT_FILE.exists():
            HEARTBEAT_FILE.unlink()
        logger.info("agent_stale_state_cleaned")

    @staticmethod
    def get_agent_status() -> dict:
        """
        Get comprehensive agent status including process and port states.
        """
        pid = AgentProcessManager.read_pid()
        process_running = False
        heartbeat_fresh = False

        if pid:
            process_running = AgentProcessManager.is_process_running(pid)
            heartbeat_fresh = AgentProcessManager.is_heartbeat_fresh()

        # Check actual port bindings
        ports = {
            "SSH": settings.SSH_PORT,
            "FTP": settings.FTP_PORT,
            "TELNET": settings.TELNET_PORT,
            "DB": settings.DB_PORT,
        }

        port_status = {
            name: AgentProcessManager.check_port_listening(port)
            for name, port in ports.items()
        }

        return {
            "agent_running": process_running,
            "agent_pid": pid,
            "heartbeat_fresh": heartbeat_fresh,
            "services": port_status,
            "all_services_running": all(port_status.values())
            if process_running
            else False,
        }


class GracefulShutdown:
    """Handle graceful shutdown on signals."""

    def __init__(self):
        self.shutdown_event = asyncio.Event()
        self._original_sigint = None
        self._original_sigterm = None

    def setup(self):
        """Setup signal handlers for graceful shutdown."""
        # Windows supports SIGINT and SIGTERM
        if hasattr(signal, "SIGINT"):
            self._original_sigint = signal.signal(signal.SIGINT, self._signal_handler)
        if hasattr(signal, "SIGTERM"):
            self._original_sigterm = signal.signal(signal.SIGTERM, self._signal_handler)

        logger.info("graceful_shutdown_configured")

    def _signal_handler(self, signum, frame):
        """Handle shutdown signals."""
        logger.info("shutdown_signal_received", signal=signum)
        self.shutdown_event.set()

    async def wait_for_shutdown(self):
        """Wait for shutdown signal."""
        await self.shutdown_event.wait()

    def cleanup(self):
        """Restore original signal handlers."""
        if self._original_sigint:
            signal.signal(signal.SIGINT, self._original_sigint)
        if self._original_sigterm:
            signal.signal(signal.SIGTERM, self._original_sigterm)
