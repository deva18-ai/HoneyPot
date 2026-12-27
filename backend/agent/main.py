"""Local process controller for the HoneyTrap honeypot listeners.

Commands are intentionally limited to lifecycle operations and the control
socket is bound to loopback. No client supplied text is run as a command.

This implementation uses a control socket for cross-process communication,
allowing reliable start/stop/status across different PowerShell sessions.
"""

import argparse
import asyncio
import json
import os
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path

import psutil
import structlog

from backend.core.config import get_settings

logger = structlog.get_logger()
settings = get_settings()
CONTROL_HOST = "127.0.0.1"
CONTROL_PORT = 18765

# Agent state directory
AGENT_STATE_DIR = settings.DATA_DIR / "agent"
AGENT_STATE_DIR.mkdir(parents=True, exist_ok=True)
PID_FILE = AGENT_STATE_DIR / "agent.pid"
LOG_FILE = AGENT_STATE_DIR / "agent.log"

SERVICE_PORTS = {
    "SSH": settings.SSH_PORT,
    "FTP": settings.FTP_PORT,
    "TELNET": settings.TELNET_PORT,
    "DB": settings.DB_PORT,
}


def _request(command: str, service: str | None = None, timeout: float = 1.5):
    request = {"command": command, "service": service}
    with socket.create_connection(
        (CONTROL_HOST, CONTROL_PORT), timeout=timeout
    ) as conn:
        conn.sendall(json.dumps(request).encode() + b"\n")
        conn.settimeout(timeout)
        data = b""
        while not data.endswith(b"\n"):
            chunk = conn.recv(65536)
            if not chunk:
                break
            data += chunk
        return json.loads(data.decode()) if data else None


async def _handle_control(reader, writer, manager, shutdown):
    stop_after_reply = False
    try:
        raw = await asyncio.wait_for(reader.readline(), timeout=2)
        request = json.loads(raw)
        command = request.get("command")
        service = request.get("service")
        if command == "status":
            response = {"ok": True, "services": manager.get_all_status()}
        elif command in {"start", "stop", "restart"}:
            if service:
                if service not in SERVICE_PORTS:
                    response = {"ok": False, "error": "Unknown service"}
                elif command == "start":
                    ok = await manager.start_service(service)
                    response = {"ok": ok, "services": manager.get_all_status()}
                elif command == "stop":
                    ok = await manager.stop_service(service)
                    response = {"ok": ok, "services": manager.get_all_status()}
                else:
                    ok = await manager.restart_service(service)
                    response = {"ok": ok, "services": manager.get_all_status()}
            elif command == "start":
                await manager.start_all()
                response = {"ok": True, "services": manager.get_all_status()}
            elif command == "stop":
                await manager.stop_all()
                response = {"ok": True, "services": manager.get_all_status()}
                stop_after_reply = True
            else:
                await manager.stop_all()
                await manager.start_all()
                response = {"ok": True, "services": manager.get_all_status()}
        else:
            response = {"ok": False, "error": "Unsupported operation"}
        writer.write(json.dumps(response).encode() + b"\n")
        await writer.drain()
        if stop_after_reply:
            shutdown.set()
    except (TimeoutError, ValueError, json.JSONDecodeError):
        writer.write(b'{"ok":false,"error":"Invalid request"}\n')
        await writer.drain()
    finally:
        writer.close()
        await writer.wait_closed()


def _write_pid():
    """Write current process PID to file."""
    PID_FILE.write_text(str(os.getpid()))


def _remove_pid():
    """Remove PID file on shutdown."""
    if PID_FILE.exists():
        PID_FILE.unlink()


def _read_pid():
    """Read PID from file."""
    if not PID_FILE.exists():
        return None
    try:
        return int(PID_FILE.read_text().strip())
    except (OSError, ValueError):
        return None


def _is_process_running(pid):
    """Check if process with PID exists."""
    try:
        process = psutil.Process(pid)
        return process.is_running()
    except (psutil.NoSuchProcess, psutil.AccessDenied):
        return False


def _cleanup_stale_pid():
    """Remove stale PID file if process isn't running."""
    pid = _read_pid()
    if pid and not _is_process_running(pid):
        _remove_pid()
        return True
    return False


async def _run_agent():
    """Run the agent daemon with honeypot services and control socket."""
    from backend.services.honeypot_manager import (
        get_honeypot_manager,
        start_all_honeypots,
    )

    # Write PID file
    _write_pid()
    logger.info("agent_daemon_starting", pid=os.getpid())

    # Setup signal handlers for graceful shutdown
    shutdown = asyncio.Event()

    def signal_handler(signum, frame):
        logger.info("agent_shutdown_signal", signal=signum)
        shutdown.set()

    signal.signal(signal.SIGINT, signal_handler)
    signal.signal(signal.SIGTERM, signal_handler)

    manager = get_honeypot_manager()

    try:
        # Start honeypot services
        await start_all_honeypots()

        # Start control socket server
        server = await asyncio.start_server(
            lambda r, w: _handle_control(r, w, manager, shutdown),
            CONTROL_HOST,
            CONTROL_PORT,
        )
        logger.info(
            "agent_ready", host=CONTROL_HOST, port=CONTROL_PORT, pid=os.getpid()
        )
        print(f"[+] Agent daemon started (PID: {os.getpid()})")
        print(f"   Control socket: {CONTROL_HOST}:{CONTROL_PORT}")
        print("   Press Ctrl+C to stop, or use 'python -m backend.agent.main stop'")

        async with server:
            await shutdown.wait()

    except (OSError, RuntimeError, ValueError) as e:
        logger.exception("agent_daemon_error", error=str(e))
    finally:
        logger.info("agent_daemon_stopping")
        try:
            await manager.stop_all()
        except (OSError, RuntimeError, TimeoutError) as exc:
            logger.warning("agent_service_cleanup_failed", error=str(exc))
        _remove_pid()
        logger.info("agent_daemon_stopped")


def _check_port_listening(port):
    """Check if a port is actually listening."""
    try:
        for conn in psutil.net_connections(kind="inet"):
            if conn.laddr.port == port and conn.status == psutil.CONN_LISTEN:
                return True
        return False
    except (psutil.AccessDenied, psutil.Error):
        # Fallback: try to bind
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            sock.bind(("127.0.0.1", port))
            sock.close()
            return False
        except OSError:
            return True
        finally:
            try:
                sock.close()
            except OSError as exc:
                logger.debug("status_probe_socket_close_failed", error=str(exc))


def _print_status(services, daemon_status="unknown"):
    """Print comprehensive agent and service status."""
    print("\n=== HoneyTrap Agent Status ===")

    # Agent daemon status
    pid = _read_pid()
    if daemon_status == "running":
        print(f"Agent Daemon:  [RUNNING] (PID: {pid})")
    elif daemon_status == "stopped":
        print("Agent Daemon:  [STOPPED]")
    elif pid:
        if _is_process_running(pid):
            print(
                f"Agent Daemon:  [UNREACHABLE] (PID: {pid} exists but not responding)"
            )
        else:
            print(f"Agent Daemon:  [STOPPED] (stale PID: {pid})")
            _cleanup_stale_pid()
    else:
        print("Agent Daemon:  [STOPPED]")

    print("\n--- Honeypot Services ---")

    # Check actual port bindings
    all_stopped = True
    for name, port in SERVICE_PORTS.items():
        item = services.get(name, {})
        running = bool(item.get("running"))

        # Verify with actual port check
        port_listening = _check_port_listening(port)

        if port_listening:
            all_stopped = False
            status_str = "[RUNNING]"
        else:
            status_str = "[STOPPED]"

        # Show discrepancy if reported status doesn't match reality
        if running != port_listening:
            if running and not port_listening:
                status_str += " (port not bound!)"
            elif not running and port_listening:
                status_str += " (unexpected binding)"

        print(f"  {name:8} {status_str:20} (port {port})")

    # Overall status
    print()
    if daemon_status == "running" and not all_stopped:
        print("Overall:       [OK] All systems operational")
    elif all_stopped:
        print("Overall:       [STOPPED]")
    else:
        print("Overall:       [PARTIAL] Some services not running")
    print()


def _start_process():
    """Start the agent daemon process if not already running."""
    # Check if already running
    _cleanup_stale_pid()

    pid = _read_pid()
    if pid and _is_process_running(pid):
        try:
            result = _request("status")
            print(f"\n[!] Agent daemon is already running (PID: {pid})")
            return result
        except OSError:
            print(f"\n[!] Agent daemon (PID: {pid}) exists but not responding.")
            print("   It may be starting up or unresponsive.")
            return {"services": {}}

    # Start new daemon process
    print("\n[*] Starting HoneyTrap agent daemon...")
    script = [sys.executable, "-m", "backend.agent.main", "_run"]

    # Use CREATE_NEW_PROCESS_GROUP for Windows to allow daemon to continue
    # even if parent terminal is closed
    flags = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)

    try:
        # The daemon outlives this controller process. A PIPE would be closed
        # when the controller exits and later logger writes could fail with a
        # broken pipe, interrupting control requests such as stop.
        with LOG_FILE.open("ab") as log_file:
            process = subprocess.Popen(
                script,
                cwd=str(Path(__file__).resolve().parents[2]),
                stdin=subprocess.DEVNULL,
                stdout=log_file,
                stderr=subprocess.STDOUT,
                close_fds=False,
                creationflags=flags,
            )

        # Give it time to start and wait for control socket
        for attempt in range(40):
            time.sleep(0.25)
            try:
                result = _request("status", timeout=0.5)
                print("[+] Agent daemon started successfully!")
                return result
            except OSError:
                # Check if process is still alive
                if process.poll() is not None:
                    # Process died
                    print("\n[ERROR] Agent daemon failed to start!")
                    if LOG_FILE.exists():
                        print("   Recent daemon log:")
                        print(
                            "\n".join(
                                LOG_FILE.read_text(errors="replace").splitlines()[-20:]
                            )
                        )
                    return {"services": {}}
                continue

        # Timeout waiting for control socket
        print("\n[!] Agent daemon started but control socket not responding.")
        print(f"   Process PID: {process.pid}")
        print("   Check logs for errors or wait a few seconds and try status command.")
        return {"services": {}}

    except (OSError, RuntimeError, ValueError) as e:
        print(f"\n[ERROR] Failed to start agent daemon: {e}")
        return {"services": {}}


def main():
    """Main entry point for agent control."""
    parser = argparse.ArgumentParser(
        description="Manage HoneyTrap honeypot services",
        epilog="Example: python -m backend.agent.main start",
    )
    parser.add_argument(
        "command",
        choices=["start", "stop", "restart", "status", "_run"],
        help="Command to execute",
    )
    parser.add_argument(
        "service",
        nargs="?",
        choices=list(SERVICE_PORTS),
        help="Specific service to control (optional)",
    )
    args = parser.parse_args()

    if args.command == "_run":
        # Internal command: run the daemon
        asyncio.run(_run_agent())
        return

    daemon_status = "unknown"

    if args.command == "start":
        result = _start_process()
        daemon_status = "running" if result.get("ok", True) else "unknown"
    elif args.command == "status":
        try:
            result = _request("status", args.service, timeout=2.0)
            daemon_status = "running"
        except OSError:
            # Daemon not responding - check PID file
            _cleanup_stale_pid()
            result = {"services": {}}
            daemon_status = "stopped"
    elif args.command in ["stop", "restart"]:
        try:
            result = _request(args.command, args.service, timeout=2.0)
            daemon_status = "stopped" if args.command == "stop" else "running"
            if args.command == "stop":
                # Give it a moment to shut down
                time.sleep(1)
                _cleanup_stale_pid()
        except OSError:
            result = None
            daemon_status = "stopped"

        if result is None:
            if args.command == "stop":
                # Try to force stop if daemon not responding
                pid = _read_pid()
                if pid and _is_process_running(pid):
                    print(
                        f"\n[!] Daemon not responding. Force stopping process {pid}..."
                    )
                    try:
                        process = psutil.Process(pid)
                        process.terminate()
                        process.wait(timeout=5)
                        print("[+] Process terminated.")
                    except psutil.TimeoutExpired:
                        process.kill()
                        print("[!] Process force-killed.")
                    except (psutil.Error, OSError) as e:
                        print(f"[ERROR] Failed to stop process: {e}")
                _remove_pid()
                result = {"services": {}}
            else:
                print("\n[!] Daemon not responding. Cannot restart.")
                result = {"services": {}}

    _print_status(result.get("services", {}), daemon_status)


if __name__ == "__main__":
    main()
