[![CI](https://github.com/Sloth-on-meth/DoorOpener/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Sloth-on-meth/DoorOpener/actions/workflows/ci.yml)
[![Docker Build](https://github.com/Sloth-on-meth/DoorOpener/actions/workflows/docker-build.yml/badge.svg?branch=main)](https://github.com/Sloth-on-meth/DoorOpener/actions/workflows/docker-build.yml)
![Version 1.16.0](https://img.shields.io/badge/version-1.16.0-blue?style=flat-square)
[![ko-fi](https://ko-fi.com/img/githubbutton_sm.svg)](https://ko-fi.com/Q5Q81T7CVO)

<details>
  <summary><strong>🚨 Help Wanted (expand)</strong></summary>

**Home Assistant Add-on:** I couldn't figure out how to package this as a proper HA add-on. If you know how, please open a PR. Any solution must keep standalone Docker usage working.

</details>

---

# 🚪 DoorOpener

A web-based keypad for controlling smart door locks via Home Assistant. PIN-protected with per-user codes, SSO login, rate limiting, and a dark glassmorphism UI.

<img width="1920" height="923" alt="keypad" src="https://github.com/user-attachments/assets/51f2e836-578d-4782-9156-3ba6e6752b59" />
<img width="1197" height="462" alt="admin" src="https://github.com/user-attachments/assets/edb8a1ab-0767-43fa-9238-0ccd41e1b4fd" />
<img width="1198" height="759" alt="image" src="https://github.com/user-attachments/assets/d84d9835-3a79-4be8-aebc-51fbe7f157ae" />

## Features

- Visual 3×4 keypad that submits on its own 2 seconds after the last digit (or press ✓)
- Per-user PINs (4–8 digits), stored in a JSON user store
- Random PIN generator in the add-user form; it never reuses an existing PIN (including disabled users') or an obvious one like 1111 or 1234
- Admin dashboard — user management, audit logs, leaderboard, 24-hour activity chart
- Public notice — admin can post a message displayed above the keypad
- Custom background image — upload, preview, and reset from the admin panel
- OIDC/SSO login (Authentik) with PKCE and optional pinless door open
- Pushbullet notifications — users can report problems directly from the keypad
- Terminal-style "ACCESS GRANTED" animation on successful open
- Audio feedback (success chimes, failure sounds) and haptic on mobile
- Real-time battery monitoring for Zigbee devices (polls every 60 s)
- Multi-layer rate limiting: per-IP (per /64 network for IPv6), per-session, and global; applies to both PIN and admin auth endpoints
- Brute-force lockout with visual countdown on the keypad
- Security headers: CSP with per-request nonces, CSRF protection on all admin mutations, clickjacking prevention
- Dashboard HTML is only rendered server-side when the admin session is authenticated
- PWA — installable, works offline via service worker
- Optional page title (e.g. building name) displayed above the keypad
- Supports `switch`, `lock`, and `input_boolean` HA entities
- User migration tool — move users from legacy `config.ini [pins]` to the JSON store via the admin UI
- Test mode for safe development without triggering the actual door

---

## Quick Start

### Docker Compose (recommended)

```yaml
services:
  dooropener:
    image: ghcr.io/sloth-on-meth/dooropener:latest
    container_name: dooropener
    env_file: .env
    ports:
      - "${DOOROPENER_BIND:-127.0.0.1}:${DOOROPENER_PORT:-6532}:${DOOROPENER_PORT:-6532}"
    volumes:
      - ./config.ini:/app/config.ini   # must be writable: the admin page saves settings here
      - ./users.json:/app/users.json
      - ./logs:/app/logs
    restart: unless-stopped
```

```bash
git clone https://github.com/Sloth-on-meth/DoorOpener.git && cd DoorOpener
cp config.ini.example config.ini   # edit with your HA URL, token, entity
cp .env.example .env               # set FLASK_SECRET_KEY at minimum
touch users.json                   # must exist, or Docker creates a folder with this name
docker compose up -d
```

The published image is multi-architecture (`linux/amd64` and `linux/arm64`), so the same compose file works on an ARM64 board, such as a Raspberry Pi running a 64-bit OS. 32-bit ARM systems (`linux/arm/v7`) are not supported.

Image tags: `latest` is the newest release, `v1.16.0` and similar pin one release, and `main` is the newest merged code that has not been released yet.

Then open `http://localhost:6532` on the Docker host, or the URL configured on your reverse proxy. The port is published on `127.0.0.1` by default; see `DOOROPENER_BIND` below if you need it reachable directly.

### Build locally

```bash
docker build -t dooropener:latest .
touch users.json   # must exist, or Docker creates a folder with this name
docker run -d --env-file .env \
  -v $(pwd)/config.ini:/app/config.ini \
  -v $(pwd)/users.json:/app/users.json \
  -v $(pwd)/logs:/app/logs \
  -p 127.0.0.1:6532:6532 dooropener:latest
```

### Without Docker

```bash
pip install -r requirements.txt
python app.py
```

Clients are assumed to connect directly, so `X-Forwarded-*` headers are ignored. If you put a reverse proxy in front, set `trusted_proxies = 1` under `[server]` in `config.ini`; otherwise all visitors share the proxy's IP and its rate limit.

To run the tests: `pip install -r requirements-dev.txt && pytest`.

---

## Configuration

### .env

```bash
FLASK_SECRET_KEY=<64 hex chars>   # required, min 16 chars; python -c "import secrets; print(secrets.token_hex(32))"
DOOROPENER_PORT=6532          # default 6532
DOOROPENER_BIND=127.0.0.1     # interface docker-compose publishes the port on (keep local behind a reverse proxy)
DOOROPENER_TRUSTED_PROXIES=1  # reverse proxies whose X-Forwarded-For is trusted; 0 if clients connect directly (default 1 in Docker, otherwise 0)
TZ=Europe/Amsterdam           # default UTC
PUID=1000                     # aligns container user to your host user
PGID=1000
UMASK=002
SESSION_COOKIE_SECURE=true    # set false only for local HTTP dev
```

> The image follows the linuxserver.io `PUID`/`PGID` convention. On startup, the entrypoint drops privileges to the specified user so logs are written with your host uid — no manual `chown` needed.

### config.ini

Keep comments on their own line: text after a value is read as part of the value.

```ini
[HomeAssistant]
url = http://homeassistant.local:8123
token = your_long_lived_access_token
switch_entity = switch.your_door_opener
# Battery sensor; defaults to sensor.<device>_battery
# battery_entity = sensor.your_door_battery
# Custom CA for self-signed HA certs
# ca_bundle = /etc/dooropener/ha-ca.pem

[admin]
# Replace with a real password or a Werkzeug hash; startup rejects this placeholder.
# Generate a hash with:
#   python -c "from werkzeug.security import generate_password_hash as g; print(g('your password'))"
admin_password = change-me

[server]
# Only used without Docker; in Docker set DOOROPENER_PORT in .env
port = 6532
# WARNING: if true, door will NOT open — dev only
test_mode = false
# Displayed above keypad; omit to hide
# page_title = Sunset Apartments
# Alternative to FLASK_SECRET_KEY env var
# secret_key = ...
# Enable 6-7 easter egg
67mode = false

[security]
# Failed attempts per IP before block
max_attempts = 5
block_time_minutes = 5
max_global_attempts_per_hour = 50
# Failed attempts per session before block
session_max_attempts = 3
# Admin dashboard session ends this many hours after login
admin_session_hours = 12
# ...or this many days when "remember me" is ticked
admin_remember_days = 30

[pushbullet]
# Enables problem-report button on keypad
# api_token = your_pushbullet_token
```

> **`test_mode`**: A startup warning is logged and a banner is shown in the admin panel when this is `true`. Never leave it enabled in production — the door will silently succeed without opening.

### Self-signed Home Assistant certificate

Mount your CA bundle and point `ca_bundle` at it:

```yaml
volumes:
  - ./certs/ha-ca.pem:/etc/dooropener/ha-ca.pem:ro
```

```ini
[HomeAssistant]
ca_bundle = /etc/dooropener/ha-ca.pem
```

Alternatively, set `REQUESTS_CA_BUNDLE=/etc/dooropener/ha-ca.pem` as an environment variable.

---

## User Management

DoorOpener stores users in `users.json`. Manage them through the admin dashboard — no restarts needed.

**Admin UI features:**
- Create, edit, delete users
- Activate / deactivate without deletion
- View creation date, last used, and open count
- Migrate legacy users from `config.ini [pins]` to the JSON store (individually or all at once)
- Clear all logs
- 24-hour activity bar chart and leaderboard

### Migrating from config.ini pins

If you previously defined users under `[pins]` in `config.ini`, the admin dashboard shows a **Migrate** button next to each legacy user. Migrating moves the user into `users.json` with full metadata tracking and removes them from `config.ini`. Use **Migrate All** to do this in bulk.

---

## Public Notice

The admin panel includes a **Public Notice** field. Whatever you write there is displayed in a banner above the keypad — useful for "Door out of service" messages or access hours. Clear the field to hide the banner.

---

## Background Image

Upload a custom background image (JPEG, PNG, GIF, or WebP, max 10 MB) from the admin panel. The original default background is preserved and can be restored at any time with the **Reset** button. Uploaded images are stored in `logs/background/` (so they survive container updates through the existing `./logs` volume), or in `DOOROPENER_BACKGROUND_DIR` if you set it; the bundled default is never modified.

---

## Pushbullet Notifications

Set `[pushbullet] api_token` in `config.ini` to enable the problem-report button on the keypad. Users can send short messages (max 500 chars) to your Pushbullet account, rate-limited to 3 reports per IP per hour.

---

## OIDC / SSO (Authentik)

```ini
[oidc]
enabled = false
issuer = https://auth.example.com/application/o/dooropener
client_id = your_client_id
client_secret = your_client_secret
redirect_uri = https://your.domain/oidc/callback

# SSO users in this group are logged in to the admin dashboard.
# If user_group is set, admins must be in that group too
# Leave empty = no admin access through SSO; the admin password still works
admin_group = dooropener-admins

# Group allowed to open the door via OIDC (leave empty = all authenticated users)
user_group = dooropener-users

# If true, OIDC users must still enter a PIN (no pinless open)
require_pin_for_oidc = false
```

When OIDC is enabled, a **Login with SSO** button appears on the keypad. Authenticated users in `user_group` can open the door without a PIN (unless `require_pin_for_oidc = true`). The OIDC flow uses PKCE (`S256`) and validates state and nonce parameters.

Opening without a PIN only works from DoorOpener's own page, so another site on your domain can't use a visitor's login. If it is refused with "it did not come from this site", make sure your reverse proxy passes the original `Host` header (or sets `X-Forwarded-Host`), or that `redirect_uri` has the address visitors use.

> If running behind a reverse proxy over HTTP for local dev, set `SESSION_COOKIE_SECURE=false` so the browser sends the session cookie.

### Troubleshooting: the admin page reloads and asks for the password again

The password was accepted but your browser did not keep the login session. This happens when DoorOpener is opened over **plain HTTP** (for example `http://192.168.1.10:6532` on a NAS) while `SESSION_COOKIE_SECURE=true` (the default): browsers refuse to store a `Secure` cookie over HTTP, except on `localhost`. Either open it over HTTPS (for example behind a reverse proxy that sends `X-Forwarded-Proto: https`), or, on a network you trust, set `SESSION_COOKIE_SECURE=false` in `.env` and restart. The login page now says this when it happens, and the server logs a warning on the first such login.

---

## API

| Method | Path | Auth | Description |
|--------|------|------|-------------|
| `GET` | `/` | — | Keypad UI |
| `POST` | `/open-door` | — | Open the door (`{"pin": "1234"}`) |
| `GET` | `/battery` | — | Battery level for configured Zigbee device |
| `GET` | `/auth/status` | — | Current OIDC auth state |
| `POST` | `/report-problem` | — | Send a problem report via Pushbullet |
| `GET` | `/health` | — | Health check — returns `{"status": "ok"}` |
| `GET` | `/login` | — | Initiate OIDC login flow |
| `GET` | `/oidc/callback` | — | OIDC redirect callback |
| `GET` | `/oidc/logout` | — | OIDC logout and session clear |
| `GET` | `/admin` | — | Admin UI (dashboard HTML only rendered when authenticated) |
| `POST` | `/admin/auth` | — | Admin password login |
| `GET` | `/admin/check-auth` | — | Check admin session state |
| `POST` | `/admin/logout` | Admin | End admin session |
| `GET` | `/admin/notice` | — | Get current public notice |
| `POST` | `/admin/notice` | Admin | Set or clear public notice |
| `GET` | `/admin/background` | Admin | Check if custom background is set |
| `POST` | `/admin/background` | Admin | Upload background image |
| `DELETE` | `/admin/background` | Admin | Reset background to default |
| `GET` | `/admin/logs` | Admin | Audit log entries (JSON) |
| `POST` | `/admin/logs/clear` | Admin | Clear logs |
| `GET` | `/admin/users` | Admin | User list (JSON) |
| `POST` | `/admin/users` | Admin | Create user |
| `PUT` | `/admin/users/<name>` | Admin | Update user |
| `DELETE` | `/admin/users/<name>` | Admin | Delete user |
| `POST` | `/admin/users/<name>/migrate` | Admin | Migrate user from config.ini to JSON store |
| `GET` | `/admin/generate-pin?length=4-8` | Admin | Random PIN no user has (default 6 digits) |
| `POST` | `/admin/users/migrate-all` | Admin | Migrate all config-only users |

---

## Easter Egg

Type `6767` on the keypad and wait 2 seconds to trigger a full-screen 6-7 animation with confetti, an 8-bit fanfare, and haptic feedback.

PINs that start with `6767` still work: keep typing and the animation doesn't play. If someone's PIN is exactly `6767`, they press ✓ (or Enter) before the animation starts.

Enable in `config.ini`:

```ini
[server]
67mode = true
```

Disabled by default. When off, typing `6767` does nothing special; the animation code is still part of `static/index.js`, but never runs.

---

## License

MIT — see [LICENSE](LICENSE).
