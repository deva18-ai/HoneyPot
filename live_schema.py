import sqlite3

db_path = r'C:\Projects\HoneyPot\data\honeytrap.db'
c = sqlite3.connect(db_path)
c.execute('PRAGMA foreign_keys = ON')
cursor = c.cursor()

# Get all table schemas
print('=== LIVE DATABASE SCHEMA ===')
cursor.execute("SELECT name, sql FROM sqlite_master WHERE type='table' ORDER BY name")
for row in cursor.fetchall():
    print(f'\nTable: {row[0]}')
    print(f'  SQL: {row[1]}')

# Check alembic version
cursor.execute('SELECT version_num FROM alembic_version')
print(f'\nAlembic version: {cursor.fetchone()}')

# Check users table
cursor.execute('PRAGMA table_info(users)')
print(f'\nUsers columns: {cursor.fetchall()}')

# Check alerts table
cursor.execute('PRAGMA table_info(alerts)')
print(f'Alerts columns: {cursor.fetchall()}')

# Check FKs
cursor.execute('PRAGMA foreign_key_list(alerts)')
print(f'Alerts FKs: {cursor.fetchall()}')

# Check other tables
for table in ['refresh_tokens', 'incidents', 'incident_notes']:
    try:
        cursor.execute(f'PRAGMA table_info({table})')
        print(f'\n{table} columns: {cursor.fetchall()}')
        cursor.execute(f'PRAGMA foreign_key_list({table})')
        print(f'{table} FKs: {cursor.fetchall()}')
    except:
        print(f'\n{table} does not exist')

c.close()