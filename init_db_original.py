import sys
import os
sys.path.insert(0, r'C:\Projects\HoneyPot\backend')
from backend.db import connect

DB_PATH = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'data', 'honeytrap.db')

with connect() as db:
    db.executescript(
        "PRAGMA journal_mode=WAL;"
        "CREATE TABLE IF NOT EXISTS events ("
        "id INTEGER PRIMARY KEY AUTOINCREMENT,"
        "timestamp TEXT NOT NULL,"
        "source_ip TEXT NOT NULL,"
        "service TEXT NOT NULL,"
        "event_type TEXT NOT NULL,"
        "username TEXT,"
        "password TEXT,"
        "request_path TEXT,"
        "payload TEXT,"
        "result TEXT,"
        "severity TEXT NOT NULL DEFAULT 'LOW',"
        "session_id INTEGER,"
        "fingerprint TEXT,"
        "country TEXT,"
        "threat_score INTEGER DEFAULT 0,"
        "prev_hash TEXT,"
        "event_hash TEXT"
        ");"
        "CREATE TABLE IF NOT EXISTS sessions ("
        "id INTEGER PRIMARY KEY AUTOINCREMENT,"
        "source_ip TEXT NOT NULL,"
        "service TEXT NOT NULL,"
        "started_at TEXT NOT NULL,"
        "ended_at TEXT,"
        "event_count INTEGER DEFAULT 0,"
        "risk_level TEXT DEFAULT 'LOW'"
        ");"
        "CREATE TABLE IF NOT EXISTS alerts ("
        "id INTEGER PRIMARY KEY AUTOINCREMENT,"
        "event_id INTEGER,"
        "alert_type TEXT NOT NULL,"
        "message TEXT NOT NULL,"
        "created_at TEXT NOT NULL"
        ");"
        "CREATE TABLE IF NOT EXISTS ip_stats ("
        "source_ip TEXT PRIMARY KEY,"
        "total_events INTEGER DEFAULT 0,"
        "failed_logins INTEGER DEFAULT 0,"
        "services_hit INTEGER DEFAULT 0,"
        "threat_score INTEGER DEFAULT 0,"
        "country TEXT,"
        "last_seen TEXT"
        ");"
        "CREATE TABLE IF NOT EXISTS honeytokens ("
        "id INTEGER PRIMARY KEY AUTOINCREMENT,"
        "token_name TEXT UNIQUE NOT NULL,"
        "secret_value TEXT UNIQUE NOT NULL,"
        "token_type TEXT NOT NULL DEFAULT 'credential',"
        "created_at TEXT NOT NULL,"
        "triggered_at TEXT,"
        "triggered_by_ip TEXT,"
        "triggered_count INTEGER DEFAULT 0"
        ");"
        "INSERT INTO users(username,password,role) VALUES('admin', 'honeytrap-admin', 'admin');"
        "INSERT INTO users(username,password,role) VALUES('viewer', 'honeytrap-viewer', 'viewer');"
        "INSERT INTO honeytokens(token_name,secret_value,created_at) VALUES('demo_api_key', 'HT-DEMO-API-7F3A-LOCAL', '2026-12-27T13:00:00Z');"
        "INSERT INTO honeytokens(token_name,secret_value,created_at) VALUES('decoy_password', 'HT-DECOY-PASS-92B1', '2026-12-27T13:00:00Z');"
        "COMMIT;"
    )
    print('Database initialized successfully')
    users = db.execute("SELECT * FROM users").fetchall()
    print(f'Users: {len(users)}')
    tokens = db.execute("SELECT * FROM honeytokens").fetchall()
    print(f'Honeytokens: {len(tokens)}')