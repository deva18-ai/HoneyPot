import sys
sys.path.insert(0, r'C:\Projects\HoneyPot\backend')

import asyncio
from backend.services.honeypot_manager import get_honeypot_manager
from backend.logger import log_event
from backend.db import connect

async def test():
    print("=== Test 1: Event logging without password storage ===")
    event_id, decision = log_event(
        source_ip="127.0.0.1",
        service="SSH",
        event_type="AUTH_ATTEMPT",
        username="testuser",
        password="secret123",
        result="FAIL",
    )
    
    print(f"Event logged with ID: {event_id}")
    print(f"Decision keys: {list(decision.keys())}")
    print(f"Decision: severity={decision.get('severity', 'N/A')}, threat_score={decision.get('threat_score', 'N/A')}")
    
    # Verify the event was stored with redacted password
    with connect() as db:
        row = db.execute("SELECT password FROM events WHERE id=?", (event_id,)).fetchone()
        stored_password = row["password"] if row else None
        print(f"Password in database: {stored_password}")
        if stored_password == "***REDACTED***":
            print("SUCCESS: Raw password not stored - password is redacted!")
        else:
            print(f"INFO: Password in DB is: '{stored_password}'")
    
    print("\n=== Test 2: Honeytoken detection ===")
    event_id2, decision2 = log_event(
        source_ip="127.0.0.1",
        service="FTP",
        event_type="AUTH_ATTEMPT",
        username="hacker",
        password="HT-DECOY-PASS-92B1",  # This matches a honeytoken secret_value
        result="FAIL",
    )
    
    print(f"Event logged with ID: {event_id2}")
    print(f"Decision: severity={decision2.get('severity', 'N/A')}, threat_score={decision2.get('threat_score', 'N/A')}")
    
    # Check database for the HONEYTOKEN_TRIGGERED alert
    with connect() as db:
        alerts = db.execute(
            "SELECT * FROM alerts WHERE event_id=? AND alert_type='HONEYTOKEN_TRIGGERED'", (event_id2,)
        ).fetchall()
        print(f"HONEYTOKEN_TRIGGERED alerts found: {len(alerts)}")
        for a in alerts:
            print(f"  Alert: {a['message']}")
    
    print("\n=== Test 3: Normal event (no honeytoken) ===")
    event_id3, decision3 = log_event(
        source_ip="127.0.0.1",
        service="TELNET",
        event_type="AUTH_ATTEMPT",
        username="user3",
        password="somepassword",
        result="FAIL",
    )
    
    print(f"Event logged with ID: {event_id3}")
    print(f"Decision: severity={decision3.get('severity', 'N/A')}, threat_score={decision3.get('threat_score', 'N/A')}")
    
    # Verify no HONEYTOKEN_TRIGGERED alert
    with connect() as db:
        alerts = db.execute(
            "SELECT * FROM alerts WHERE event_id=? AND alert_type='HONEYTOKEN_TRIGGERED'", (event_id3,)
        ).fetchall()
        print(f"HONEYTOKEN_TRIGGERED alerts for normal event: {len(alerts)}")
    
    print("\n=== All tests completed! ===")

asyncio.run(test())