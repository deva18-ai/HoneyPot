import sys
sys.path.insert(0, r'C:\Projects\HoneyPot\backend')

import asyncio
from backend.services.honeypot_manager import get_honeypot_manager

async def test():
    manager = get_honeypot_manager()
    status = manager.get_all_status()
    print('Initial honeypot status (should all be stopped):')
    for name, s in status.items():
        print(f'  {name}: running={s["running"]}, status={s["status"]}')

    # Start honeypots
    await manager.start_all()
    status = manager.get_all_status()
    print('\nAfter start_all():')
    for name, s in status.items():
        print(f'  {name}: running={s["running"]}, status={s["status"]}')

    # Stop honeypots
    await manager.stop_all()
    status = manager.get_all_status()
    print('\nAfter stop_all():')
    for name, s in status.items():
        print(f'  {name}: running={s["running"]}, status={s["status"]}')

    print('\nTest completed successfully!')

asyncio.run(test())