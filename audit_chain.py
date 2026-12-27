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

print("=== Migration Chain (upgrade order) ===")
current = "c82fe41b9d73"
visited = set()
while current and current not in visited:
    visited.add(current)
    found = None
    for fname, info in chain.items():
        if info["down"] == current:
            found = fname
            break
    if found is None:
        break
    print(f"  {found} (revises to {current})")
    current = chain[found]["rev"]

print()
print("=== Heads ===")
heads = [fname for fname, info in chain.items() if info["down"] is None or info["down"] not in [m["down"] for m in chain.values()]]
print(f"Heads: {heads}")
print(f"Count: {len(heads)}")

print()
print("=== All migrations ===")
for fname in sorted(chain.keys()):
    c = chain[fname]
    print(f"  {fname}: rev={c['rev']}, down={c['down']}")
PYEOF