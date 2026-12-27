import sys
import os
sys.path.insert(0, r'C:\Projects\HoneyPot\backend')
from backend.db import connect

DB_PATH = r'C:\Projects\HoneyPot\data\honeytrap.db'

# Delete if exists
if os.path.exists(DB_PATH):
    os.remove(DB_PATH)

with connect() as db:
    # Create all tables
    db.execute('''CREATE TABLE users (
        username TEXT PRIMARY KEY,
        password TEXT NOT NULL,
        role TEXT NOT NULL
    )''')
    db.execute("INSERT INTO users VALUES('admin', 'honeytrap-admin', 'admin')")
    db.execute("INSERT INTO users VALUES('viewer', 'honeytrap-viewer', 'viewer')")
    
    db.execute('''CREATE TABLE sessions (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        source_ip TEXT NOT NULL,
        service TEXT NOT NULL,
        started_at TEXT NOT NULL,
        ended_at TEXT,
        event_count INTEGER DEFAULT 0,
        risk_level TEXT DEFAULT 'LOW'
    )''')
    
    db.execute('''CREATE TABLE alerts (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        event_id INTEGER,
        alert_type TEXT NOT NULL,
        message TEXT NOT NULL,
        created_at TEXT NOT NULL
    )''')
    
    db.execute('''CREATE TABLE ip_stats (
        source_ip TEXT PRIMARY KEY,
        total_events INTEGER DEFAULT 0,
        failed_logins INTEGER DEFAULT 0,
        services_hit INTEGER DEFAULT 0,
        threat_score INTEGER DEFAULT 0,
        country TEXT,
        last_seen TEXT
    )''')
    
    db.execute('''CREATE TABLE honeytokens (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        token_name TEXT UNIQUE NOT NULL,
        secret_value TEXT UNIQUE NOT NULL,
        token_type TEXT NOT NULL DEFAULT 'credential',
        created_at TEXT NOT NULL,
        triggered_at TEXT,
        triggered_by_ip TEXT,
        triggered_count INTEGER DEFAULT 0
    )''')
    db.execute("INSERT INTO honeytokens (token_name, secret_value, created_at) VALUES ('demo_api_key', 'HT-DEMO-API-7F3A-LOCAL', '2026-12-27T13:00:00Z')")
    db.execute("INSERT INTO honeytokens (token_name, secret_value, created_at) VALUES ('decoy_password', 'HT-DECOY-PASS-92B1', '2026-12-27T13:00:00Z')")
    
    db.execute('''CREATE TABLE events (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp TEXT NOT NULL,
        source_ip TEXT NOT NULL,
        service TEXT NOT NULL,
        event_type TEXT NOT NULL,
        username TEXT,
        password TEXT,
        request_path TEXT,
        payload TEXT,
        result TEXT,
        severity TEXT NOT NULL DEFAULT 'LOW',
        session_id INTEGER,
        fingerprint TEXT,
        country TEXT,
        threat_score INTEGER DEFAULT 0,
        prev_hash TEXT,
        event_hash TEXT
    )''')
    
    db.execute('''CREATE TABLE mitre_techniques (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        technique_id TEXT UNIQUE NOT NULL,
        name TEXT NOT NULL,
        tactic TEXT NOT NULL,
        description TEXT,
        platform TEXT,
        detection TEXT,
        mitigation TEXT,
        sub_techniques TEXT,
        is_subtechnique BOOLEAN DEFAULT FALSE,
        parent_technique TEXT
    )''')
    
    db.commit()
    print('Database created successfully')
    
    # Verify all tables
    tables = db.execute("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name").fetchall()
    print(f'Tables: {[t[0] for t in tables]}')
    
    users = db.execute("SELECT * FROM users").fetchall()
    print(f'Users: {len(users)}')
    
    tokens = db.execute("SELECT * FROM honeytokens").fetchall()
    print(f'Honeytokens: {len(tokens)}')