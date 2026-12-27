# HoneyTrap v2.0
## Advanced Honeypot Intrusion Detection & SOC Platform

HoneyTrap is a defensive, local-only honeypot system that exposes fake services, records attacker activity, classifies threats using MITRE ATT&CK framework, calculates threat scores, and provides a professional SOC-grade dashboard for incident investigation.

### ⚠️ Safety
Run HoneyTrap only on a private/isolated lab network or VM. Do not expose it to the public Internet without explicit approval. Use only synthetic credentials and test only systems you own or are authorized to test.

---

## 🚀 Features

### Honeypot Services
- **SSH** (port 2222) - Full SSH banner, auth emulation
- **FTP** (port 2121) - FTP auth sequence
- **Telnet** (port 2323) - Telnet login emulation
- **Database** (port 9090) - PostgreSQL banner probe
- **Legacy HTTP decoys** - Flask `/decoy/files` route; no HTTP honeypot listener is started by the current agent

### Detection & Classification
- **10 Attack Categories**: Brute Force, Credential Stuffing, Port Scan, Service Scan, Web Recon, Exploit Attempt, Credential Abuse, Lateral Movement, Data Exfil, C2
- **Weighted Threat Scoring** (0-100): Velocity, reputation, target sensitivity, success rate, honeytoken triggers, MITRE severity
- **MITRE ATT&CK Mapping**: 46+ techniques across 14 tactics
- **Behavioral Analysis**: Event sequencing, stage detection (Initial Access → Execution → Persistence → etc.)
- **Anomaly Detection**: Statistical spike detection, baseline profiling

Several dashboard pages are MVP views. Service toggle/configuration controls and
some reporting/settings controls are placeholders; review each screen before
relying on it for operational changes.

### Incident Management
- **Auto-correlation**: Groups related events by IP + time window
- **Investigation View**: Timeline, behavior tree, evidence, MITRE panel
- **Evidence Packaging**: Payloads, transcripts, hash-chain verification
- **Notes & Tagging**: Collaboration, campaign linking
- **Status Workflow**: Open → In Progress → Acknowledged → Resolved/Closed

### SOC Dashboard (React + TypeScript + Tailwind)
- **Threat Overview**: KPI cards, attack trends, distribution, top attackers, service heatmap
- **Incidents**: Filterable, sortable, paginated with bulk actions
- **Events**: Real-time feed with WebSocket, advanced filtering
- **Investigation**: Timeline visualization, behavior tree, evidence, MITRE details
- **IP Analysis**: Geo/ASN enrichment, reputation, event history, block/unblock
- **Services**: Health monitoring, configuration, banner customization
- **Alerts**: Real-time, acknowledgment, bulk operations
- **MITRE ATT&CK**: Matrix view, technique details, coverage reporting
- **Reports**: CSV/JSON export, scheduled generation
- **Settings**: Profile, security (password/API keys), notifications, service config, detection tuning

### Architecture
```
┌─────────────┐     ┌──────────────────┐     ┌─────────────────┐
│  ATTACKER   │────▶│  HONEYPOT LAYER  │────▶│ EVENT COLLECTOR │
└─────────────┘     │ SSH │ FTP │ HTTP │     └────────┬────────┘
                    │ Telnet │ DB   │                  │
                    └──────────────────┘                  ▼
                                              ┌──────────────────┐
                                              │ DETECTION PIPELINE│
                                              │ Enrich → Classify │
                                              │ → Score → Map →   │
                                              │ Alert → Persist   │
                                              └────────┬─────────┘
                                                       ▼
                                              ┌──────────────────┐
                                              │  INCIDENT MGR    │
                                              │ Correlate → Build │
                                              │ → Evidence → MITRE│
                                              └────────┬─────────┘
                                                       ▼
                                              ┌──────────────────┐
                                              │   SOC DASHBOARD  │
                                              │ React + TS + WS  │
                                              └──────────────────┘
```

---

## 📦 Quick Start

### Prerequisites
- Python 3.11+
- Node.js 18+ (for dashboard)
- Redis (optional, for caching/queue)

### Backend Setup
```powershell
# From the repository root. Never replace an existing .env.
if (-not (Test-Path .venv)) { py -m venv .venv }
if (-not (Test-Path .env)) { Copy-Item .env.example .env }
# Set a random 32-byte key for this PowerShell session. This does not write to
# or overwrite .env; put a generated value there manually for repeatable use.
$secretBytes = [byte[]]::new(32)
[System.Security.Cryptography.RandomNumberGenerator]::Fill($secretBytes)
$env:SECRET_KEY = [Convert]::ToBase64String($secretBytes)
.\.venv\Scripts\python.exe -m pip install -r requirements.txt

# Back up an existing database before applying migrations (see below).
.\.venv\Scripts\python.exe -m alembic -c backend\alembic.ini upgrade head
.\.venv\Scripts\python.exe -m backend.scripts.seed_mitre

# Terminal 1: FastAPI backend, localhost only
.\.venv\Scripts\python.exe -m uvicorn backend.main:app --host 127.0.0.1 --port 8080
```

### Local agent

In a second PowerShell terminal, from the repository root:

```powershell
.\.venv\Scripts\python.exe -m backend.agent.main start
.\.venv\Scripts\python.exe -m backend.agent.main status
.\.venv\Scripts\python.exe -m backend.agent.main stop
```

The current agent MVP starts SSH, FTP, Telnet, and a synthetic DB listener on
loopback. The HTTP honeypot listed above is not implemented by this agent. The
agent stores its PID under `data/agent/`, writes daemon output to
`data/agent/agent.log`, and uses a loopback control socket. It has no
heartbeat-based recovery.
Dashboard service status uses the local agent control socket, and Admin service
toggles call that socket through the API. Docker Compose currently
starts the API, PostgreSQL, Redis, Prometheus, and Grafana; it does not start
the local agent, so the published honeypot container ports are not active in
that setup. The React dashboard is run separately with Vite.

### Dashboard Setup
```powershell
Set-Location dashboard
npm install
.\node_modules\.bin\vite.cmd --host 127.0.0.1 --port 5173 --strictPort
# OR build static assets to backend/dashboard
npm run build
```

### Docker (localhost only)

Every published Compose port is bound to `127.0.0.1`. Never change host
bindings to `0.0.0.0` or expose honeypot services to a LAN or the Internet.
Compose requires `SECRET_KEY`, `POSTGRES_PASSWORD`, and
`GRAFANA_ADMIN_PASSWORD` in `.env`; use an alphanumeric PostgreSQL password so
it is safe in the Compose URL. The Compose sample does not start the independent
local agent, so its honeypot port mappings do not start honeypot listeners.
```powershell
docker compose up -d --build
```

---

## 🔧 Configuration

| Variable | Description | Default |
|----------|-------------|---------|
| `SECRET_KEY` | Random JWT signing key; at least 32 characters in every environment | required |
| `DATABASE_URL` | SQLAlchemy async connection string | `sqlite+aiosqlite:///./data/honeytrap.db` |
| `CORS_ORIGINS` | Credentialed browser origins; explicit localhost JSON array only | `http://127.0.0.1:5173`, `http://localhost:5173` |
| `REDIS_URL` | Redis for caching/queue | `redis://localhost:6379/0` |
| `BRUTE_FORCE_THRESHOLD` | Failed logins before alert | 5 |
| `SCAN_SERVICE_THRESHOLD` | Services hit before scan alert | 3 |
| `TELEGRAM_BOT_TOKEN` | Bot token for alerts | - |
| `SMTP_HOST` | Email server for alerts | - |

### Existing SQLite databases

FastAPI startup calls SQLAlchemy `create_all`; it creates missing tables but
does not add columns to existing tables. Alembic revision
`c03f58a07a1e_add_event_classification` adds nullable `events.classification`
when absent. Earlier index creation is also guarded when an older table lacks
indexed columns. Existing event rows remain and receive a NULL classification.
The profile migration adds `users.full_name`. This does not convert every
historical legacy Flask schema to the current FastAPI schema.

Stop the backend and agent before migration. Create a unique backup and verify
it before upgrading:

```powershell
$backup = ".\data\honeytrap.db.$(Get-Date -Format yyyyMMdd-HHmmss).backup"
Copy-Item -LiteralPath .\data\honeytrap.db -Destination $backup
Get-Item -LiteralPath $backup | Select-Object FullName, Length
.\.venv\Scripts\python.exe -m alembic -c backend\alembic.ini upgrade head
```

Rollback by stopping the app, keeping the migrated file, and restoring the
exact backup path printed above:

```powershell
Copy-Item -LiteralPath .\data\honeytrap.db -Destination .\data\honeytrap.db.after-migration
Copy-Item -LiteralPath $backup -Destination .\data\honeytrap.db -Force
```

The migration downgrade intentionally leaves `events.classification` in place
to avoid discarding data. Restore the backup for rollback; do not rely on
Alembic downgrade to reverse this data-preserving migration. Test an older file
copy first and keep the backup until the API and dashboard have been checked.

---

## Implemented scope and known limitations

The FastAPI MVP implements Viewer self-registration, login, access and refresh
tokens, refresh rotation, CSRF validation, logout, current-user/profile
endpoints, password changes, Admin-only user management, and authenticated
WebSocket feeds. Public registration always creates a Viewer. Passwords are
stored as Argon2 hashes; refresh-token records store SHA-256 digests.

There is no email verification, password recovery/reset, MFA, or account invite
flow. A lost password cannot be recovered through the application, including by
an Admin. Logout and password changes revoke refresh sessions; access tokens
already issued remain valid until their short expiry. The local agent runs only
SSH, FTP, Telnet, and a synthetic DB listener on loopback. It has no HTTP
honeypot, heartbeat recovery, or remote control socket. Dashboard status reads
the actual agent control socket; several other dashboard service/settings
controls remain placeholders.

`backend/app.py` is retained legacy Flask code, separate from the current
FastAPI dashboard. Its optional demo login credentials come only from
`LEGACY_DEMO_ADMIN_PASSWORD` and `LEGACY_DEMO_VIEWER_PASSWORD`. Do not use
shared/default values or run it against the same database as FastAPI.

## 📡 API Endpoints

### Authentication
- `POST /api/v1/auth/register` - Public Viewer registration (JSON; requires accepted terms)
- `POST /api/v1/auth/login` - Login using form fields `username` (email or username) and `password`
- `POST /api/v1/auth/refresh` - Rotate the HttpOnly refresh cookie; requires `X-CSRF-Token`
- `POST /api/v1/auth/logout` - Authenticated logout; revokes refresh cookie and requires `X-CSRF-Token`
- `GET /api/v1/auth/me` - Current profile (access token required)
- `PATCH /api/v1/auth/me` - Update current full name and email
- `POST /api/v1/auth/change-password` - Verify current password, change password, revoke sessions
- `GET /api/v1/users` - Search/list users (Admin only)
- `POST /api/v1/users` - Create user (Admin only)
- `PATCH /api/v1/users/{id}` - Change role, status, name, or email (Admin only)
- `GET /api/v1/services/status` - Current agent status (authenticated)
- `POST /api/v1/services/{service}/{start|stop|restart}` - Agent control (Admin only)

Public registration always creates a Viewer account. Admin-created accounts use
the separate `/api/v1/users` endpoint. Refresh tokens are not returned in JSON
or stored in browser storage; the dashboard keeps only the short-lived access
token in memory.

### Dashboard
- `GET /api/v1/dashboard/stats` - Dashboard KPIs
- `GET /api/v1/dashboard/threat-overview` - Threat overview data

### Events
- `GET /api/v1/events` - Paginated events (filterable)
- `GET /api/v1/events/{id}` - Single event
- `GET /api/v1/events/stats/summary` - Event statistics
- `GET /api/v1/events/stats/trend` - Time-series trend

### Incidents
- `GET /api/v1/incidents` - Paginated incidents (filterable)
- `GET /api/v1/incidents/{id}` - Full incident with relations
- `GET /api/v1/incidents/{id}/timeline` - Event timeline
- `GET /api/v1/incidents/{id}/evidence` - Evidence list
- `GET /api/v1/incidents/{id}/mitre` - MITRE technique details
- `PATCH /api/v1/incidents/{id}` - Update incident
- `POST /api/v1/incidents/{id}/notes` - Add note
- `POST /api/v1/incidents/{id}/evidence` - Add evidence

### IP Analysis
- `GET /api/v1/ip-stats` - Paginated IP statistics
- `GET /api/v1/ip-stats/{ip}` - IP details
- `GET /api/v1/ip-stats/{ip}/events` - IP event history
- `POST /api/v1/ip-stats/{ip}/block` - Block IP
- `POST /api/v1/ip-stats/{ip}/unblock` - Unblock IP

### Alerts
- `GET /api/v1/alerts` - Paginated alerts
- `GET /api/v1/alerts/stats/summary` - Alert statistics
- `PATCH /api/v1/alerts/{id}/acknowledge` - Acknowledge
- `POST /api/v1/alerts/bulk-acknowledge` - Bulk acknowledge

### MITRE ATT&CK
- `GET /api/v1/mitre` - Paginated techniques
- `GET /api/v1/mitre/tactics` - Tactic list with counts
- `GET /api/v1/mitre/matrix` - Full matrix
- `GET /api/v1/mitre/coverage` - Detection coverage

### Reports
- `GET /api/v1/reports/export/csv` - Events CSV
- `GET /api/v1/reports/export/incidents/csv` - Incidents CSV
- `GET /api/v1/reports/export/json` - Events JSON
- `GET /api/v1/reports/list` - Generated reports

### WebSocket
- `WS /ws/events` - Authenticated event feed; access token sent as a WebSocket subprotocol
- `WS /ws/alerts` - Authenticated alert feed; access token sent as a WebSocket subprotocol

---

## 🧪 Testing

CI installs the project and development dependencies from `pyproject.toml`; Flask is included for the
retained legacy app. Ruff 0.17.8 and MyPy 1.19.1 are pinned in CI. SQLAlchemy
is constrained to 2.0.x because SQLAlchemy 2.1 removed the configured ORM MyPy
plugin.

```bash
# Backend tests (PowerShell)
.\.venv\Scripts\python.exe -m pytest backend\tests tests -v

# Dashboard checks
Set-Location dashboard
npm run build
npm run lint
```

---

## 📁 Project Structure

```
HoneyTrap/
├── backend/
│   ├── api/v1/           # FastAPI routes (auth, events, incidents, etc.)
│   ├── core/             # Config, security, lifespan
│   ├── db/               # Database session, models
│   ├── models/           # SQLAlchemy models
│   ├── schemas/          # Pydantic schemas
│   ├── services/         # Business logic (incident_manager, honeypot_manager)
│   ├── scripts/          # Seed scripts, maintenance
│   └── main.py           # FastAPI app entry point
├── dashboard/
│   ├── src/
│   │   ├── components/   # React components (layout, UI)
│   │   ├── pages/        # Page components
│   │   ├── context/      # React context (Auth, WebSocket)
│   │   ├── services/     # API client
│   │   ├── hooks/        # Custom hooks
│   │   ├── types/        # TypeScript types
│   │   └── utils/        # Helpers
│   └── package.json
├── detector/
│   ├── pipeline.py       # Detection pipeline stages
│   ├── classifiers/      # Attack classification
│   ├── scoring/          # Threat scoring
│   └── intelligence/     # MITRE mapping, threat intel
├── honeypots/            # Socket service handlers
├── alembic/              # Database migrations
├── tests/                # Pytest tests
├── requirements.txt      # Python dependencies
├── docker-compose.yml
├── Dockerfile
└── README.md
```

---

## Demo accounts

FastAPI demo seeding is disabled by default. No default demo passwords are shipped; credentials must be supplied explicitly.
To explicitly configure local demo accounts, use a PowerShell terminal from the
repository root and supply private values interactively:

```powershell
$env:DEMO_SEED_ENABLED = 'true'
$env:DEMO_ADMIN_EMAIL = 'admin.local@example.com'
$adminSecret = Read-Host 'Set local demo Admin password (12+ chars, letter and number)' -AsSecureString
$env:DEMO_ADMIN_PASSWORD = [System.Net.NetworkCredential]::new('', $adminSecret).Password
$env:DEMO_VIEWER_EMAIL = 'viewer.local@example.com'
$viewerSecret = Read-Host 'Set local demo Viewer password (12+ chars, letter and number)' -AsSecureString
$env:DEMO_VIEWER_PASSWORD = [System.Net.NetworkCredential]::new('', $viewerSecret).Password
.\.venv\Scripts\python.exe -m backend.scripts.seed_demo_users
Remove-Item Env:DEMO_SEED_ENABLED, Env:DEMO_ADMIN_EMAIL, Env:DEMO_ADMIN_PASSWORD, Env:DEMO_VIEWER_EMAIL, Env:DEMO_VIEWER_PASSWORD
```

The explicit seed command creates missing accounts with Argon2 hashes and skips
existing accounts without re-enabling or changing them. Sign in using the email
and password you configured. Keep these values local and do not reuse them.

### Roles

- **Admin**: full dashboard access, account management, service control, alert
  acknowledgment, incident changes, and system settings.
- **Viewer**: read-only dashboard statistics, events, alerts, incidents, threat
  analysis, MITRE views, and reports. Backend dependencies reject user changes,
  alert acknowledgment, service control, IP blocks, and incident mutations.

---

## ??? Security Notes

- FastAPI user passwords use Argon2id; `SECRET_KEY` must be at least 32
  characters in every environment.
- Password fields are redacted from event persistence and returned event data;
  synthetic credential tests found no credential in application logs. Do not
  put credentials into free-text payloads.
- Refresh tokens are HttpOnly cookies, hashed in the database, rotated, and
  protected by a double-submit CSRF check. Secure cookies are enabled outside
  development/test. Access tokens remain valid until expiry after logout.
- Protected API routes and both WebSocket feeds require authentication. CORS
  allows explicit loopback origins only and uses credentialed requests.
- Demo seeding is opt-in and requires per-account environment values. No
  default FastAPI admin account or password exists.
- Docker Compose ports remain bound to `127.0.0.1`; do not publish services
  publicly. Compose requires operator-supplied database and Grafana passwords.
- The app does not provide password recovery/reset, MFA, or email verification.

### Legacy Flask application

`backend/app.py` is a separate legacy Flask implementation. FastAPI does not
import it, but it can be started explicitly with `python -m backend.app`. It
retains environment-configured demo login behavior and a SQLite event logger.
The logger redacts submitted passwords before writing events. Use the FastAPI commands
above for the current dashboard MVP and do not run both applications against
the same database.

---

## 📄 License

Educational/Research use only. Not for production deployment without security review.

---

## 🤝 Contributing

1. Fork the repository
2. Create feature branch
3. Run tests: `pytest` and `npm test`
4. Submit PR with description

---

## 📞 Support

For issues, check:
- `alembic upgrade head` for database
- `docker-compose logs` for container issues
- Browser console for dashboard errors
- Backend logs at `logs/honeytrap.log`
