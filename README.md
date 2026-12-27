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
# From the repository root. Keep any existing .env.
py -m venv .venv
if (-not (Test-Path .env)) { Copy-Item .env.example .env }
.\.venv\Scripts\python.exe -m pip install -r requirements.txt

# The additive user-profile migration is safe to apply after reviewing a backup.
# Existing SQLite data is never dropped or recreated by this command.
.\.venv\Scripts\python.exe -m alembic upgrade head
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
```bash
cd dashboard
npm install
npm run dev -- --host 127.0.0.1  # http://127.0.0.1:5173
# OR build static assets to backend/dashboard
npm run build
```

### Docker (localhost only)

The Compose file binds published ports to `127.0.0.1`. Do not change these
bindings to `0.0.0.0` or expose honeypot ports to a LAN or the Internet.
```bash
docker-compose up -d --build
```

---

## 🔧 Configuration

| Variable | Description | Default |
|----------|-------------|---------|
| `SECRET_KEY` | JWT signing key (REQUIRED in production) | - |
| `DATABASE_URL` | SQLAlchemy async connection string | `sqlite+aiosqlite:///./data/honeytrap.db` |
| `REDIS_URL` | Redis for caching/queue | `redis://localhost:6379/0` |
| `BRUTE_FORCE_THRESHOLD` | Failed logins before alert | 5 |
| `SCAN_SERVICE_THRESHOLD` | Services hit before scan alert | 3 |
| `TELEGRAM_BOT_TOKEN` | Bot token for alerts | - |
| `SMTP_HOST` | Email server for alerts | - |

### Existing SQLite databases

FastAPI startup calls SQLAlchemy `create_all`; it creates missing tables but
does not upgrade existing tables. The Alembic history contains an initial
FastAPI schema and an index revision, but does not migrate the older Flask
SQLite schema. The existing `data/honeytrap.db` was observed without
`events.classification`, which causes current event queries and persistence to
fail. Preserve existing data, make a separate backup, and review or write a
data-preserving migration for that exact schema before using it. Do not delete
or recreate an existing database as a shortcut.

The current authentication change adds `users.full_name` through Alembic.
Back up an existing database before running `alembic upgrade head`. The older
SQLite database may also need a separate reviewed migration for other missing
FastAPI columns such as `events.classification`; the user-profile migration
does not repair unrelated legacy schema differences.

---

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

Demo seeding is disabled by default. The repository contains no demo passwords.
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

## 🛡️ Security Notes

- Registered FastAPI user passwords are hashed with Argon2id
- Honeypot event credentials are redacted before persistence
- Short-lived access tokens held in memory; refresh tokens are HttpOnly cookies
  with SameSite=Lax, CSRF double-submit validation, rotation, and revocation
- Signup, login, refresh, and password change are rate limited
- Legacy Flask SQLite logger uses WAL mode and an event hash chain
- No external connections without explicit configuration
- FastAPI bearer tokens are required on protected API routes and WebSockets
- No CSP, HSTS, or secure-cookie middleware is configured on the FastAPI app

### Legacy Flask application

`backend/app.py` is a separate legacy Flask implementation. FastAPI does not
import it, but it can be started explicitly with `python -m backend.app`. It
retains separate demo login behavior and a SQLite event logger. The logger
redacts submitted passwords before writing events. Use the FastAPI commands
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
