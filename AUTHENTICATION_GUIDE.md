# HoneyTrap Authentication and User Management

## Account creation

`POST /api/v1/auth/register` accepts `full_name`, `email`, `password`, and
`terms_accepted`. Email is validated and normalized. Passwords must contain at
least 12 characters, including a letter and a number. Public registration
always creates a Viewer account. Duplicate email addresses are rejected.

Admins create other accounts through `POST /api/v1/users`. This endpoint
requires an authenticated Admin and hashes the password with Argon2. Account
listing/search and role/status changes are also Admin-only. There is no hard
delete endpoint. Disabling an account revokes access immediately; disabling or
demoting the only active Admin is rejected.

## Password storage

Only Argon2 password hashes are stored in `users.password_hash`. User response
schemas do not contain that field. Password change requires the current
password, rejects reuse of the same password, stores a new Argon2 hash, revokes
all refresh sessions, and clears the browser refresh cookies.

## Browser session

1. Login submits email or username and password as OAuth2 form fields.
2. The response contains a short-lived access token. The refresh token is sent
   only as an HttpOnly cookie with SameSite=Lax and a production Secure flag.
3. The dashboard stores the access token in memory only. On page reload it
   exchanges the refresh cookie for a new access token.
4. Refresh and logout require a matching `X-CSRF-Token` header and readable
   `honeytrap_csrf` cookie. Refresh tokens are stored in the database as SHA-256
   digests, rotated on use, and cannot be reused after consumption.
5. Logout revokes the current refresh token and clears both cookies. A password
   change revokes all refresh sessions for that user.

The API is expected to be served same-origin with the dashboard or through the
included Vite `/api` proxy. In production, serve it over HTTPS so Secure cookies
are enabled (`ENVIRONMENT` must not be `development`, `dev`, or `test`).

## Roles and enforcement

- **Admin** may manage users, operate agent services, acknowledge alerts, edit
  incidents, and access system settings. Admin can also use all read views.
- **Viewer** may read dashboard statistics, events, alerts, incidents, threat
  analysis, MITRE data, and reports. Viewer cannot modify accounts, events,
  incidents, alerts, IP blocks, or honeypot service state.
- Existing **Analyst** accounts remain supported for compatibility. They retain
  the existing analysis-focused dashboard links; they do not receive Admin
  account management or service control.

Frontend route guards and navigation visibility are convenience controls.
FastAPI dependencies enforce the corresponding privileges independently.

## Demo accounts

Seeding is disabled by default and never runs during application startup. The
explicit command `python -m backend.scripts.seed_demo_users` requires
`DEMO_SEED_ENABLED=true` plus `DEMO_ADMIN_EMAIL`, `DEMO_ADMIN_PASSWORD`,
`DEMO_VIEWER_EMAIL`, and `DEMO_VIEWER_PASSWORD`. Passwords must satisfy the same
minimum policy as registration. The script hashes passwords and skips existing
accounts without changing their role or active status. Do not put production
credentials in source control or commit `.env` values.

## Recovery

There is no password-reset email provider or recovery-token flow configured.
The UI explains this rather than claiming a reset email was sent. An Admin can
create a replacement account; an account password can be changed by its owner
after signing in. There is no Admin password override endpoint.

## Database migration

The profile adds a `full_name` column to `users` through the additive Alembic
revision `4bf08dbe3c1a`. Back up an existing database before running
`python -m alembic -c backend/alembic.ini upgrade head`. Do not delete or
recreate an existing database as a migration shortcut. Older Flask SQLite files
can still lack unrelated FastAPI columns; this migration does not repair those
schema differences.

## API endpoint summary

| Endpoint | Access | Purpose |
|---|---|---|
| `POST /api/v1/auth/register` | Public, rate limited | Create a Viewer account |
| `POST /api/v1/auth/login` | Public, rate limited | Issue access token and refresh cookies |
| `POST /api/v1/auth/refresh` | Refresh cookie + CSRF | Rotate refresh session |
| `POST /api/v1/auth/logout` | Access token + CSRF | Revoke current refresh session |
| `GET /api/v1/auth/me` | Authenticated | Read current profile |
| `PATCH /api/v1/auth/me` | Authenticated | Update own name and email |
| `POST /api/v1/auth/change-password` | Authenticated, rate limited | Change password and revoke sessions |
| `GET /api/v1/users` | Admin | Search and list accounts |
| `POST /api/v1/users` | Admin | Create an account with selected role |
| `PATCH /api/v1/users/{id}` | Admin | Change name, email, role, or active state |
| `GET /api/v1/services/status` | Authenticated | Read local agent status |
| `POST /api/v1/services/{service}/{action}` | Admin | Start, stop, or restart local service |

## Local verification

Use the repository backend tests, dashboard tests, build, and lint commands:

```powershell
.\.venv\Scripts\python.exe -m pytest backend\tests tests -q
Push-Location dashboard
npm test
npm run build
npm run lint
Pop-Location
```
