import sys
sys.path.insert(0, r'C:\Projects\HoneyPot\backend')

# Run init_db
from backend.db import init_db
import asyncio

async def run():
    await init_db()
    print("DB initialized successfully")

asyncio.run(run())