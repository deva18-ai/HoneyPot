import sys
sys.path.insert(0, r'C:\Projects\HoneyPot\backend')
from backend.db import connect
with connect() as db:
    tokens = db.execute('SELECT * FROM honeytokens').fetchall()
    for t in tokens:
        print(f"Token: {t['token_name']} = {t['secret_value']}")