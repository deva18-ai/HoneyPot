# HoneyTrap Security Review ? December 27, 2026

## Scope and result

This review checks the current working tree after CI stabilization and MVP
security fixes. It is based on source inspection and local tests, not a
production penetration test. No external scan or public exposure was performed.

The older Kiro findings about the `DEMO_USERS` import and missing auth routes
are stale. `DEMO_USERS` is defined in the retained legacy `backend/config.py`;
FastAPI auth routes are in `backend/api/v1/auth.py`. No hardcoded demo password
is present there.

## Confirmed implementation

### Authentication and authorization

- `POST /api/v1/auth/register` creates Viewer users only. The registration
  schema does not accept a role.
- Login accepts username or email, verifies Argon2 hashes, and returns 401 for
  invalid credentials.
- Short-lived access JWTs are returned in the response. Refresh JWTs are put
  in an HttpOnly cookie; the database stores only their SHA-256 digest.
- Refresh and logout require a matching CSRF cookie/header. Refresh consumes
  and rotates the old token; replay is rejected.
- `GET/PATCH /api/v1/auth/me` and `POST /api/v1/auth/change-password` exist.
  Password changes revoke refresh sessions.
- User management and agent-control routes require Admin. Viewer attempts
  return 403. Protected APIs and both WebSocket feeds require authentication.
- No password recovery/reset, email verification, MFA, or invite route exists.
  Already issued access tokens remain valid until expiry after logout or
  password change; refresh sessions are revoked.

### Password handling

The detector pipeline, direct event API, and local honeypot event persistence
store `***REDACTED***` for password fields. Pipeline tests confirm that the
returned context is also redacted; synthetic credentials did not appear in
stored event password fields or captured logs. Event broadcasts omit password
fields. Raw credential input is transiently available to classification so
weak-credential detection can operate. Avoid placing credentials in other
free-text event fields such as `payload` or `username`.

### Agent and network boundaries

- The agent control socket listens on `127.0.0.1:18765` and accepts only fixed
  lifecycle operations: `start`, `stop`, `restart`, and `status`. Client text
  is not passed to a shell.
- SSH, FTP, Telnet, and synthetic DB listeners bind to `127.0.0.1`.
- CORS uses explicit loopback origins with credentialed requests. The settings
  validator rejects wildcard and non-loopback origins.
- Docker Compose host port mappings bind to `127.0.0.1`. The Dockerfile's
  `0.0.0.0` listener is inside the container namespace; keep host mappings
  loopback-only and do not expose honeypot services publicly.
- `SECRET_KEY` must contain at least 32 characters in every environment.
  Compose requires operator-supplied `POSTGRES_PASSWORD` and
  `GRAFANA_ADMIN_PASSWORD`; hardcoded Compose database and Grafana passwords
  were removed.

### Demo accounts and legacy Flask code

FastAPI demo seeding is disabled by default, ships no password, and runs only
when explicitly enabled with configured credentials. Seeded passwords use
Argon2 hashes. Existing matching accounts are not updated by the seed script.
The separate legacy Flask application (`backend/app.py`) is not used by the
FastAPI dashboard. Its optional demo credentials come from
`LEGACY_DEMO_ADMIN_PASSWORD` and `LEGACY_DEMO_VIEWER_PASSWORD`, are compared in
memory, and must not be set to shared/default values. Its SQLite event logger
redacts its password column before persistence. Do not run both apps against
one database file.

## Database migration

FastAPI `create_all` does not add columns to existing tables. The migration
chain adds nullable `events.classification` when absent and conditionally
creates indexes only when older tables contain the needed columns. Existing
event rows are preserved and new classification values are NULL. The c03
migration downgrade intentionally leaves the column in place. This does not
make every historic Flask schema equivalent to the FastAPI schema.

Migration was run against a temporary SQLite copy of a representative older
database. It started without `events.classification`, retained its three event
rows, added the column, advanced Alembic revision, and passed
`PRAGMA integrity_check`. The user's database was not migrated or modified.
Back up a real database first. For rollback, stop the app and restore the exact
pre-migration backup; Alembic downgrade is not the data rollback procedure.

## CI and local verification

The failed workflow on commit `bd91c15` had these causes:

1. Tests ran `uv pip install --system -e ".[dev]"`, but that commit had no
   Python project metadata, so dependency installation failed before tests.
   The root cause is fixed by adding valid project metadata and package
   discovery; the original editable `.[dev]` install now succeeds locally. Flask
   was added because the retained Flask app imports it.
2. Ruff 0.17.8 reported 257 violations in the Lint & Type Check job, including
   dependency defaults (B008), broad/silent exception handling (BLE001/S110),
   timezone modernization (UP017), unused imports (F401), and formatting/import
   issues. Ruff rules are not suppressed in project configuration; dependency
   defaults and flagged exception handlers were corrected.

MyPy 2.5.0 did not fit the project's SQLAlchemy plugin configuration, and
SQLAlchemy 2.1 removed `sqlalchemy.ext.mypy.plugin`. CI now pins MyPy 1.19.1 and
SQLAlchemy to 2.0.x; Ruff is pinned to 0.17.8.

Executed locally on Windows PowerShell: Ruff lint and formatting passed; MyPy
passed for 53 source files; backend pytest passed 23 tests; frontend build and
lint passed. File-backed temporary-database auth tests covered registration,
role restrictions, login, cookie/CSRF, refresh rotation/replay, profile update,
password change, logout invalidation, and Admin/Viewer authorization. Agent
start/status/stop and dashboard active/offline status passed on localhost; all
four agent listeners closed after stop.

## Remaining limitations

- This is a local MVP, not a hardened public-facing service. Keep all host
  bindings on loopback.
- Password recovery/reset, MFA, email verification, and access-token
  revocation are absent.
- The agent has no HTTP honeypot or heartbeat recovery. Some dashboard
  controls are placeholders. The local control socket relies on loopback
  isolation and has no separate authentication.
- Legacy Flask has separate configuration and database behavior; it is outside
  the FastAPI dashboard auth boundary.
- Current tests emit Pydantic and pytest-asyncio deprecation warnings. They do
  not fail the suite.
- Docker Compose was source-reviewed but not launched. It requires local
  operator-supplied secrets and loopback-only host bindings.
