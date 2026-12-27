import sqlite3
import os

project = r"C:\Projects\HoneyPot"
db_path = os.path.join(project, 'data', 'honeytrap.db.before-alert-fk-repair-20261227-171418.backup')

conn = sqlite3.connect(db_path)
cursor = conn.cursor()

# Get all table names
cursor.execute("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")
tables = cursor.fetchall()
print('Tables:', tables)

for table_name in [t[0] for t in tables]:
    cursor.execute(f'PRAGMA table_info({table_name})')
    columns = cursor.fetchall()
    print(f'\nTable: {table_name}')
    print('Columns:', columns)
    
    cursor.execute(f'SELECT COUNT(*) FROM {table_name}')
    count = cursor.fetchone()[0]
    print(f'Row count: {count}')
    
    if table_name == 'users':
        cursor.execute(f'SELECT * FROM {table_name}')
        rows = cursor.fetchall()
        print(f'Users data:')
        for row in rows:
            print(f'  {row}')
    
    if table_name == 'alerts':
        cursor.execute(f'SELECT * FROM {table_name}')
        rows = cursor.fetchall()
        print(f'Alerts data:')
        for row in rows:
            print(f'  {row}')

conn.close()