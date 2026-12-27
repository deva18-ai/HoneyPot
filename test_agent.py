import sys
sys.path.insert(0, r'C:\Projects\HoneyPot\backend')

import asyncio
from backend.services.honeypot_manager import get_honeypot_manager

async def test():
    manager = get_honeypot_manager()
    
    # Test initial status (all should be stopped)
    status = manager.get_all_status()
    print('Initial status (all should be stopped):')
    all_stopped = True
    for name, s in status.items():
        running = s.get('running', False)
        if running:
            all_stopped = False
        print(f"  {name}: running={running}, status={s.get('status')}")
    
    if all_stopped:
        print("\n[PASS] All services initially stopped")
    else:
        print("\n[FAIL] Services already running initially")
    
    # Start all services
    print("\n--- Starting all services ---")
    await manager.start_all()
    status = manager.get_all_status()
    print('Status after start_all():')
    for name, s in status.items():
        running = s.get('running', False)
        print(f"  {name}: running={running}, status={s.get('status')}")
    
    # Check that all are running
    all_running = all(s.get('running', False) for s in status.values())
    if all_running:
        print("[PASS] All services started successfully")
    else:
        print("[FAIL] Some services failed to start")
    
    # Stop all services
    print("\n--- Stopping all services ---")
    await manager.stop_all()
    status = manager.get_all_status()
    print('Status after stop_all():')
    for name, s in status.items():
        running = s.get('running', False)
        print(f"  {name}: running={running}, status={s.get('status')}")
    
    all_stopped = all(not s.get('running', False) for s in status.values())
    if all_stopped:
        print("[PASS] All services stopped successfully")
    else:
        print("[FAIL] Some services still running")
    
    # Test status command for individual service
    print("\n--- Individual service status ---")
    individual_status = manager.get_service_status('SSH')
    print(f"SSH service: running={individual_status['running']}, status={individual_status.get('status')}, port={individual_status.get('port')}")
    
    # Test restart
    print("\n--- Restarting SSH service ---")
    await manager.restart_service('SSH')
    status = manager.get_service_status('SSH')
    print(f"SSH after restart: running={status['running']}, status={status.get('status')}")
    
    print("\n=== All agent lifecycle tests completed! ===")

asyncio.run(test())