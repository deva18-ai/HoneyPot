# HoneyPot Security Review - December 27, 2026

## Executive Summary

This review examines the recent Codex changes in the HoneyPot repository, focusing on security-critical areas including the persistent agent controller, authentication flows, credential handling, and documentation accuracy.

**Overall Status**: Several critical issues require immediate attention before production deployment.

---

## 1. Persistent Agent Controller - ⚠️ ISSUES FOUND

### Implementation Status
✅ **SAFE**: The agent control architecture is sound:
- Control socket bound to `127.0.0.1:18765` (loopback only)
- No user-supplied input is executed as shell commands
- Commands are limited to predefined operations: `start`, `stop`, `restart`, `status`
- Process lifecycle management is handled safely

### Location
- `backend/agent/process_manager.py` - Process management primitives
- `backend/agent/main.py` - Agent daemon and control socket

### Concerns
⚠️ **Missing refresh and logout endpoints**: The authentication system in `backend/api/v1/auth.py` only implements `/login`. The README documents `/refresh` and `/logout` endpoints but they don't exist in the code.

---

## 2. PID and Control Socket Handling - ✅ PASS

### Stale Process Protection
✅ **IMPLEMENTED CORRECTLY**:
- PID file checked with `psutil.Process(pid).is_running()` before claiming agent is running
- Stale PID cleanup via `_cleanup_stale_pid()` and `AgentProcessManager.cleanup_stale_state()`
- Port binding verified independently with `_check_port_listening(port)`
- Heartbeat mechanism available but not currently used in daemon mode
- Process existence checks prevent multiple instances

### Implementation Details
```python
# backend/agent/process_manager.py
def is_process_running(pid: int) -> bool:
    try:
        process = psutil.Process(pid)
        return process.is_running() and process.status() != psutil.STATUS_ZOMBIE
    except (psutil.NoSuchProcess, psutil.AccessDenied):
        return False
```

✅ No security issues identified in process management.

---

## 3. Authentication and Refresh Token Changes - ❌ CRITICAL ISSUES

### Problem 1: Missing Endpoints
❌ **CRITICAL**: The README documents these endpoints but they're not implemented:
- `POST /api/v1/auth/refresh` - Documented but missing
- `POST /api/v1/auth/logout` - Documented but missing
- `GET /api/v1/auth/me` - Documented but missing

### Problem 2: Import Error in auth.py
❌ **BROKEN**: `backend/api/v1/auth.py` imports from wrong location:
```python
from backend.core.config import get_settings, DEMO_USERS  # ❌ DEMO_USERS not in core/config.py
```

**Actual location**: `DEMO_USERS` is defined in `backend/config.py` (legacy config)

This will cause an **ImportError** at runtime.

### Problem 3: Hardcoded Demo Credentials
⚠️ **SECURITY CONCERN**: Demo users have hardcoded plaintext passwords:
```python
# backend/config.py
DEMO_USERS = {
    "admin": {"password": "honeytrap-admin", "role": "admin"},
    "viewer": {"password": "honeytrap-viewer", "role": "viewer"},
}
```

These are checked with `verify_password()` which expects hashed passwords, so the current code may not work as intended.

### Problem 4: Refresh Token Storage
✅ **CORRECT**: Refresh tokens are properly hashed before storage:
```python
# backend/api/deps.py
def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()
```

✅ Tokens include JTI (JWT ID) for rotation tracking
✅ Revocation is implemented via `revoked_at` timestamp
✅ IP address and user agent are logged for audit trail

---

## 4. Credential Redaction from Logging - ⚠️ PARTIAL

### Password Storage in Database
✅ **REDACTED** in `honeypot_manager.py`:
```python
# backend/services/honeypot_manager.py:142
event_data_copy = event_data.copy()
if "password" in event_data_copy:
    event_data_copy["password"] = "***REDACTED***"
```

✅ **REDACTED** in legacy logger:
```python
# backend/logger.py:28
safe_password = "***REDACTED***" if password else None
```

### Password in Detection Pipeline
❌ **EXPOSED**: `detector/pipeline.py` stores password from `context.event_data` directly:
```python
# Line 134
password=context.event_data.get("password"),
```

If `event_data["password"]` contains actual credentials, they will be persisted to the database unredacted.

### Password in WebSocket Broadcasts
⚠️ **UNCLEAR**: WebSocket broadcasts in `main.py` and `honeypot_manager.py` don't explicitly redact password fields before transmission. Need to verify if sensitive data is included in broadcast payloads.

### Recommendations
1. Ensure password is always `"***REDACTED***"` before entering detection pipeline
2. Add explicit password redaction to WebSocket broadcast functions
3. Audit all code paths from honeypot handlers to persistence to verify no raw passwords leak

---

## 5. Legacy Flask Implementation - ✅ SAFE

### Status
✅ **CANNOT BE ACCIDENTALLY STARTED**: The legacy Flask app in `backend/app.py` is not imported or referenced by the FastAPI application:
- `backend/main.py` imports from `backend.api.v1` only
- No imports of `backend.app` anywhere in the FastAPI stack
- Flask app requires explicit execution: `python -m backend.app` or `from backend.app import main; main()`

### Legacy Code Issues
⚠️ **LEGACY CODE STORES PASSWORDS**: The legacy Flask login handler passes raw passwords to `log_event()`:
```python
# backend/app.py:40, 52
log_event(..., password=password, ...)
```

However, since this code path is not reachable from the FastAPI app, this is a dormant issue.

### Recommendation
Consider removing or clearly marking `backend/app.py` as deprecated/legacy code to avoid confusion.

---

## 6. README Accuracy - ❌ MULTIPLE DISCREPANCIES

### Authentication Endpoints
❌ **INACCURATE**: README documents:
- `POST /api/v1/auth/refresh` - **NOT IMPLEMENTED**
- `POST /api/v1/auth/logout` - **NOT IMPLEMENTED**
- `GET /api/v1/auth/me` - **NOT IMPLEMENTED**

Only `/login` exists in `backend/api/v1/auth.py`.

### MVP Description
⚠️ **OVERSTATED**: README describes a fully-featured SOC platform with:
- Incident management with investigation views
- MITRE ATT&CK matrix integration
- Real-time WebSocket feeds
- Alert acknowledgment
- Evidence packaging

While the backend code supports these, the **dashboard React app is not included in the repository** (dashboard directory not examined). If the frontend is incomplete, the README overstates the working MVP.

### Docker Instructions
✅ **PORT EXPOSURE DOCUMENTED**: 
```yaml
# docker-compose.yml exposes ports:
ports:
  - "8000:8000"
  - "2222:2222"
  - "2121:2121"
  - "2323:2323"
  - "9090:9090"
  - "8081:8081"
```

❌ **MISSING SECURITY WARNING**: The README and docker-compose.yml do not warn against exposing honeypot ports publicly. 

**Recommended Addition**:
```yaml
# ⚠️ WARNING: Do NOT expose these ports to public internet!
# These are honeypot services designed to attract attacks.
# Run only on isolated lab networks or VMs.
# To bind only to localhost, change to:
#   ports:
#     - "127.0.0.1:2222:2222"
#     - "127.0.0.1:2121:2121"
#     ...
```

---

## 7. SQLite Database Migration Limitation - ❌ NOT DOCUMENTED

### Current State
- Database migrations exist in `alembic/versions/`
- Only one migration file: `37a16848993a_initial_migration_with_all_models.py`
- README mentions `alembic upgrade head` for initialization

### Missing Documentation
❌ **CRITICAL LIMITATION NOT DOCUMENTED**: SQLite **does not support all schema changes** that Alembic may generate:
- Cannot drop columns (without table rebuild)
- Cannot alter column types (without table rebuild)
- Limited constraint modification support

If the schema changes in the future, migrations may fail on SQLite.

### Recommended Documentation Addition

Add to README under "🔧 Configuration":

```markdown
### Database Migration Limitations (SQLite)

⚠️ **SQLite Migration Constraints**: 

The default SQLite database has limited schema migration support:
- ❌ Cannot drop columns
- ❌ Cannot modify column types
- ❌ Limited constraint changes

**For production use**, consider PostgreSQL:
```bash
# .env
DATABASE_URL=postgresql+asyncpg://user:pass@localhost:5432/honeytrap
```

**To migrate an existing SQLite database** to PostgreSQL:
1. Export data: `python scripts/export_sqlite.py`
2. Update DATABASE_URL to PostgreSQL
3. Run migrations: `alembic upgrade head`
4. Import data: `python scripts/import_data.py`

**Breaking schema changes** may require manual database recreation:
```bash
# Backup existing data
cp data/honeytrap.db data/honeytrap.db.backup

# Drop and recreate
rm data/honeytrap.db
alembic upgrade head
```
```

---

## 8. Docker Port Exposure Warnings - ❌ INSUFFICIENT

### Current Documentation
✅ The README includes a general warning:
> **⚠️ Safety**: Run HoneyTrap only on a private/isolated lab network or VM. Do not expose it to the public Internet without explicit approval.

### Issues
❌ **Docker-specific warnings missing**: The docker-compose.yml exposes all ports to `0.0.0.0` by default, making services accessible from any network interface.

❌ **No localhost binding example**: Users unfamiliar with Docker may not know how to restrict to localhost only.

### Recommended Enhancement

Update docker-compose.yml with comments:

```yaml
services:
  app:
    # ⚠️ SECURITY WARNING: These ports are bound to 0.0.0.0 by default!
    # This exposes honeypot services to your entire network.
    # 
    # For LOCAL-ONLY access, change to:
    #   - "127.0.0.1:2222:2222"
    #   - "127.0.0.1:2121:2121"
    #   ...
    # 
    # NEVER expose these ports to the public internet without firewall rules!
    ports:
      - "8000:8000"      # API (should be accessible)
      - "2222:2222"      # SSH honeypot (DANGEROUS if public)
      - "2121:2121"      # FTP honeypot (DANGEROUS if public)
      - "2323:2323"      # Telnet honeypot (DANGEROUS if public)
      - "9090:9090"      # DB honeypot (DANGEROUS if public)
      - "8081:8081"      # HTTP honeypot (DANGEROUS if public)
```

---

## Critical Issues Summary

### Must Fix Before Production

1. **❌ Authentication Endpoints Missing**
   - Implement `/api/v1/auth/refresh` endpoint
   - Implement `/api/v1/auth/logout` endpoint  
   - Implement `/api/v1/auth/me` endpoint
   - OR remove them from README if not needed

2. **❌ Import Error in auth.py**
   - Fix: `from backend.config import DEMO_USERS` (not from core.config)
   - OR move DEMO_USERS to core/config.py properly

3. **❌ Password Leakage Risk in Detection Pipeline**
   - Verify `detector/pipeline.py` receives redacted passwords only
   - Add explicit redaction before pipeline entry if needed

4. **❌ Docker Security Warning**
   - Add prominent warnings to docker-compose.yml about port exposure
   - Provide localhost-only binding example

5. **❌ SQLite Migration Limitations**
   - Document SQLite schema change limitations
   - Provide migration/upgrade path documentation

### Should Fix (Medium Priority)

6. **⚠️ Demo User Password Hashing**
   - Pre-hash DEMO_USERS passwords or use plaintext comparison
   - Current code may fail auth checks

7. **⚠️ Legacy Flask Code**
   - Remove `backend/app.py` or mark as deprecated
   - Avoid confusion about which entrypoint to use

8. **⚠️ README Accuracy**
   - Update README to reflect implemented endpoints only
   - Clarify MVP vs. documented features

---

## Positive Security Findings

✅ **Agent process management is secure** - No command injection, bound to localhost
✅ **Refresh tokens properly hashed** - SHA-256 before storage
✅ **Token revocation implemented** - Logout functionality exists in backend/api/deps.py
✅ **Argon2 password hashing** - Strong password hashing for user accounts
✅ **Most password redaction works** - Credentials redacted in honeypot_manager.py
✅ **Flask app safely isolated** - Cannot accidentally start legacy code
✅ **Stale process detection** - PID files verified before trusting

---

## Recommended Next Steps

1. Fix critical authentication import error
2. Implement missing auth endpoints or remove from docs
3. Audit and test password redaction through entire event pipeline
4. Add Docker security warnings to docker-compose.yml
5. Document SQLite limitations and migration strategy
6. Consider removing deprecated Flask app code
7. Test demo user authentication flow end-to-end

---

## Conclusion

The agent controller and process management implementation is **safe and well-designed**. However, **authentication is incomplete** and has an import error that will cause runtime failures. The password redaction strategy is mostly correct but needs verification in the detection pipeline. Documentation overstates current capabilities and lacks critical warnings about Docker port exposure and SQLite migration limitations.

**Recommendation**: Do not deploy to production until authentication endpoints are implemented and password handling is audited through all code paths.

---

**Review Date**: December 27, 2026  
**Reviewed By**: Kiro AI Agent  
**Repository**: C:\Projects\HoneyPot  
**Last Commit**: 5ab4025 "Updated Securechain"
