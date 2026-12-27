import os
import re

project = r"C:\Projects\HoneyPot"
versions_dir = os.path.join(project, "backend", "alembic", "versions")

chain = {}
for fname in sorted(os.listdir(versions_dir)):
    if fname.endswith(".py"):
        fpath = os.path.join(versions_dir, fname)
        with open(fpath) as f:
            content = f.read()
        rev = down = None
        for line in content.split("\n"):
            m = re.search(r"^\s*revision:\s*\"?(\S+)\"?", line)
            if m: rev = m.group(1)
            m = re.search(r"^\s*down_revision:\s*\"?(\S+)\"?", line)
            if m: down = m.group(1)
        if rev:
            chain[fname] = {"rev": rev, "down": down}
            print(f"{fname}: rev={rev}, down={down}")