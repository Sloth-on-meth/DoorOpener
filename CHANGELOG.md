## Unreleased

### 🐛 Bug Fixes
- **Refusal messages fit on phones and stay long enough to read.** "Invalid PIN. Session blocked for 5 minutes" ran off the screen and disappeared before it finished typing. It is also visible now when the page is scrolled down.
- **The Edit User dialog stays open when saving fails**, with the error and what you typed. Double-clicking Confirm sends one request, in every admin dialog.
- **A failed admin logout says so** and keeps the dashboard open. It used to show the login form while you were still logged in.
- **Logs or users that can't be loaded show an error**, not an empty list.
- **The notice and test mode banners are readable in light mode.**
- **The corner buttons no longer cover keypad keys on small screens.** They now sit below the keypad there.
- **The report dialog keeps the keyboard to itself.** Digits and Tab reached the keypad behind it and could submit a PIN.
- **Refreshing the logs keeps the user filter.**

### ⚡ Improvements
- **The admin log comes in pages of 100**, filtered and sorted on the server, and older entries are no longer cut off at 5000.
- **Better screen reader and keyboard support in the admin page:** labels, real tabs with arrow keys, announced messages, and a reachable background image picker.
- `favicon.ico` went from 214 KB to 4 KB, and unused styles are gone.

## v[1.16.0] - 2026-12-29

### ⚠️ Upgrade notes
- **The app refuses to start if `switch_entity` is not a `switch.`, `lock.`, `input_boolean.` or `group.` entity.** Other types never worked: Home Assistant accepted the call and did nothing.
- **`config.ini` should be mounted writable.** The README example used `:ro`, which makes saving settings from the admin page fail.
- **Without Docker, `trusted_proxies` now defaults to 0.** If you run `python app.py` behind a reverse proxy, set `trusted_proxies = 1` under `[server]`. If clients connect directly, remove `trusted_proxies = 1` from your `config.ini`: the old example file included it, and it leaves the rate limits open to forged headers. Docker setups don't change.
- **The `latest` Docker tag now only moves when a release is published.** It used to be rebuilt on every merge to `main`. To keep getting unreleased builds, switch to the new `main` tag.
- **Admins have to log in once more after this update**, because existing sessions are not tied to an admin password yet.

### 🔐 Security & Hardening
- **Opening the door no longer resets the admin login lockout.** Both used the same failure counters, so anyone with a door PIN could guess the admin password without ever being blocked. Admin login now has its own counters, and its failures count toward the brute-force alert.
- **IPv6 clients are rate-limited per /64 network** instead of per address. One connection has a whole /64, so every guess could come from a fresh address and was never blocked.
- **Another site on the same domain can no longer open the door through a visitor's SSO login.** Opening without a PIN now only works from DoorOpener's own page; requests from anywhere else get a `403` and an audit log entry.
- **Forged `X-Forwarded-For` headers no longer get around the rate limits when running without Docker.** One proxy was trusted by default, so a direct caller could pick a new IP for every PIN guess.
- **Logging out of the admin page ends that session on the server.** A copied cookie used to keep working for up to 30 days. Logouts are kept in `logs/revoked_admin_sessions.json`.
- **Changing `admin_password` logs out every admin**, including "remember me" and SSO admin sessions. They used to stay valid for up to 30 days. SSO admins can sign in again as usual.
- **Requests without cookies no longer fill the memory.** Each one stored a new session for 24 hours, even while its address was blocked, and the restart that follows running out of memory clears every lockout. Only failed attempts are stored now, for at most 10,000 addresses and 10,000 sessions.

### 🐛 Bug Fixes
- **A door that is missing or unavailable in Home Assistant is reported as a failure**, not logged as "Door opened".
- **A Home Assistant fault shows "SERVICE_ERROR" with the reason on the keypad**, not "ACCESS_DENIED", so people don't think their PIN is wrong.
- **Only the admin page checks GitHub for updates.** Every keypad visitor's browser used to contact GitHub and could show "Update available".
- **An expired SSO login counts as signed out**, so the page shows the login button instead of an "Open with SSO" button that fails.
- **Users migrated while `config.ini` is read-only can be edited and deactivated.** Deleting one is refused while its old PIN is still in `config.ini`, since that PIN would start working again.
- **SSO logout works when the provider can't be reached.** You are logged out of DoorOpener and returned to the keypad with a short message, instead of a raw JSON error.
- **The dashboard includes rotated log files**, so history no longer drops to zero every 1 MB. The log table shows the newest 5000 entries. Clearing logs covers the rotated files too.
- **The keypad waits 2 seconds before submitting on its own** (was 0.7), so a pause while typing a longer PIN doesn't count as a wrong attempt. Eight digits still submit right away.
- **The keypad stays locked until the lockout countdown ends.** It used to unlock about a second in, and a physical keyboard was never locked.
- **An expired admin session goes back to the login page** with a message, instead of showing "No users found" and an empty log.
- **PINs starting with `6767` can be typed with `67mode` on.** The animation cleared the keypad at the fourth digit; it now plays only after a 2-second pause on exactly `6767`. A PIN that is exactly `6767` needs ✓ or Enter.
- **One typo after a lockout no longer locks the keypad again for twice as long.** The failure count was only cleared by a correct PIN, so every wrong PIN after the first lockout doubled it (5, 10, 20, 40 minutes). A lockout now clears the count, so one typo afterwards is just a typo. Repeated rounds of wrong PINs still make the lockouts longer.
- **Saving a setting in the admin page keeps the comments and layout of `config.ini`.** The whole file used to be regenerated without them. Comments that were already lost don't come back.
- **Notice lines starting with `#` or `;` survive a restart.** They were read back as comments. In `config.ini` such a line is now stored with a backslash in front (`\#`).
- **Enabling OIDC with missing settings logs an error** naming them, instead of silently hiding the SSO button.
- **A locked-out admin sees "Too many failed attempts"** on the login page. It said "Invalid admin password" even when the password was right.
- **The Add User dialog stays open when saving fails**, for example on a PIN that is already in use. It shows the error and keeps what you typed.
- **Requests with the wrong type of value get a `400`.** A numeric admin password caused a `500`, and `"active": "false"` (text instead of `false`) left a user active. The same check covers the other admin forms and the problem report.

### ✨ Features
- **Statistics tab in the admin page:** the last 14 days, time of day, a weekday-by-hour heatmap, most active users and security blocks. Test-mode entries are left out of the numbers.
- **Admin logs are split into Door, Security, Admin and System**, with a readable label for each event.
- **The keypad has a button to show the typed PIN**, and says when the device is offline or the server has a problem. The typed PIN is kept so you can retry.
- **Edit User can generate a PIN**, like Add User.
- **The keypad and the admin dialogs work better with a keyboard and a screen reader.**

### 🔒 Reliability
- **A full disk no longer empties `users.json`.** Saves check for free space first, and backups are kept in the log folder.
- **The app no longer hangs on battery polling** when Home Assistant doesn't answer.
- **Repeated refused requests can't push real entries out of the audit log.** Changes to the notice, test mode and background are now logged too.
- **Updates to the app's scripts and styles load right away** instead of running old scripts from the browser's cache.

### 🛠️ Technical
- **Removed an unused 4 MB file (`static/background.jpg`) and resized the app icons** to the 192x192 and 512x512 the manifest declares; both used to point at one 1.1 MB 1024x1024 image. Uploaded and default backgrounds are unaffected.
- Test tools moved to `requirements-dev.txt`, so they are no longer in the Docker image. Added the MIT `LICENSE` file the README links to.

## v[1.15.0] - 2026-11-05

### ⚠️ Upgrade notes (changed defaults)
- **The Docker port is now published on `127.0.0.1` by default** (#42). If you reach DoorOpener directly from another machine with no reverse proxy, set `DOOROPENER_BIND=0.0.0.0` and `DOOROPENER_TRUSTED_PROXIES=0` in `.env`.
- **The app refuses to start with a placeholder or short secret key, or a default admin password** (#45). `FLASK_SECRET_KEY` / `[server] secret_key` must be at least 16 characters and not an example value, and `admin_password` must not be `admin123`, `admin`, `password` and similar. `admin_password` may now be a Werkzeug hash. `DOOROPENER_ALLOW_INSECURE_DEFAULTS=true` skips the checks for local development.
- **Admin sessions now expire on the server** (#60): after 12 hours, or 30 days with "remember me" (`[security] admin_session_hours`, `admin_remember_days`). Admins log in again after that.
- **Over plain HTTP, set `SESSION_COOKIE_SECURE=false`** or the admin page will accept the password and ask for it again (#39, #68). The login page now says so and the server logs a warning.

### 🔐 Security & Hardening
- **Rate limits key on the client IP only** (#42). They used a hash of the IP plus `User-Agent`/`Accept-Language`, so changing a header reset the counter. New `DOOROPENER_TRUSTED_PROXIES` / `[server] trusted_proxies` (default 1) sets how many reverse proxies' `X-Forwarded-For` is trusted, so a client reaching the port directly can no longer forge its IP.
- **The global failure lockout is replaced by an alert and per-IP backoff** (#43). After 50 failed attempts in an hour every PIN, including valid ones, was refused, so anyone could lock everyone out. It now writes a `GLOBAL_THRESHOLD` audit entry and sends one Pushbullet alert; each consecutive block for the same client doubles (capped at 24 hours) and resets on a successful login.
- **A disabled account's PIN no longer bypasses the failure counters** (#44): it is counted and answered exactly like any wrong PIN (401), so it can't be used to probe which PINs belong to real accounts. The audit log still records `DISABLED_USER`.
- **OIDC callbacks with a missing state or nonce are rejected** (#61). The checks compared with `!=`, which passes when both sides are missing.
- **Request bodies are capped** (#62): 64 KiB for every endpoint except the background upload (10 MB plus overhead). Larger requests get a `413`.
- **Home Assistant failures after a valid PIN are written to the audit log** (#63), with the failure class but never the URL.
- **The User-Agent "suspicious request" filter is removed** (#64). It blocked `curl`, `wget`, bots and very short agents with a 403, which stopped nobody determined and broke scripts, Shortcuts and monitors.
- **Static files can be cached, with revalidation** (#65). Every response was `no-store`, so the background image (up to 10 MB) was re-downloaded on every load. Dynamic and admin responses stay `no-store`.

### 🐛 Bug Fixes
- **OIDC login denied by group policy now returns 403** instead of 401 (#69, #70, #71): `abort(403)` was swallowed by a broad `except`.
- **A failed save of the notice or test mode no longer leaves the change in memory** (#70, #71). The next unrelated save used to write it to disk, so an admin told that disabling test mode failed could find it disabled after a restart.
- **The admin login no longer loops silently** when the browser drops the session cookie (#39, #68).

### ✨ Features
- **`linux/arm64` image** (#57, #59): `ghcr.io/sloth-on-meth/dooropener` is now published for `linux/amd64` and `linux/arm64` (Raspberry Pi 4/5 and other 64-bit ARM boards; 32-bit ARM is not supported). A pull-request check builds both platforms before merge.

### 🛠️ Technical
- The users store reuses `atomic_write_text` instead of its own copy of the backup/restore logic (#66).

### 🧪 Tests
- 336 tests (up from 150), coverage 97%. New suites cover the whole OIDC flow, the admin settings, background, report and migration endpoints, `/open-door` blocking and the Home Assistant call (#67). `app.py` coverage went from 69% to 89%.

## v[1.14.2] - 2026-10-07

### 🐛 Bug Fixes
- **Editing users failed with `Permission denied: '/app/users.json.bak'`** (#41, #53) — with `users.json` bind-mounted as a single file, the in-place fallback created its backup next to the file, in a root-owned `/app` the app can't write to. The backup now lives beside the temp file (already writable), is created with restrictive permissions (it no longer inherits `users.json`'s mode, which could leave a world-readable copy of every PIN in `/tmp`), is kept if restoring it also fails, and the error then names where it is. The `USERS_STORE_PATH` directory-mount workaround is no longer needed.
- **Audit log silently stopped after "Clear test entries"** (#46) — the log file was replaced while the log handler kept writing to the old, unlinked file, so every later entry was lost until restart. The swap now happens under the handler lock and the handler reopens the file. `/admin/logs` also honours `DOOROPENER_LOG_DIR`.
- **Non-ASCII digits caused a 500** (#49) — `str.isdigit()` accepts digits like Arabic-Indic ones, which then made `hmac.compare_digest` raise. PINs must now be ASCII digits (a clean `400 Invalid PIN format`, counted as a failed attempt).
- **`%` in config values** (#50) — `config.set()` raised for a value like a notice of "50% off" (a 500), and a `%` in `admin_password` broke startup. `ConfigParser` interpolation is now disabled.
- **Flaky battery cache on a freshly booted host** (#54) — the cache started at timestamp `0.0` and `time.monotonic()` counts from boot, so a host up for under 30s served the empty initial entry (`{"level": null}`) instead of fetching. This also made `test_battery_route` fail intermittently in CI.

### 🔐 Security & Hardening
- **`users.json` access is serialised** (#47) — a lock around every load-modify-save stops a concurrent `touch_user()` from writing back a stale snapshot and undoing an admin edit (for example re-enabling a just-disabled user). Every public method is locked, including ones added later.
- **An unreadable `users.json` no longer re-enables disabled users** (#48) — the fallback used `config.ini` PINs wholesale. It now derives access from the last good snapshot (read or write), so disables, PIN changes and creations since the last login are honoured. A wrong PIN is also still counted when the store is unreadable instead of raising before the rate-limit counters.
- **`config.ini` is written atomically** (#51) — it was truncated and rewritten in place, so a crash or full disk mid-write could corrupt the file holding the HA token and admin password. New `atomic_io.atomic_write_text` handles read-only directories and single-file bind mounts, and keeps its backup private.
- **The service worker no longer caches `/admin/*`, `/auth/status` or `/battery`** (#52) — only the app shell and `/static/` are cached, so user lists, audit logs and auth state aren't left in Cache Storage or replayed offline after logout. The cache version is bumped so existing entries are purged.

### ⚠️ Changed behaviour
- A PIN that is not valid ASCII digits now gets `400` instead of causing a `500` (#49).
- If `users.json` is corrupt **and has never loaded since startup**, nobody can open the door until the file is fixed (previously it fell back to `config.ini` PINs, which could re-enable disabled users) (#48).
- Admin pages and the battery display no longer work offline; the keypad shell and static assets still do (#52).

### 🧪 Tests
- 150 tests (up from 108), including regression tests that fail on the previous code: real-permissions reproduction of #41, audit-log survival after a clear (including a concurrent writer), concurrent store access, ASCII-only PINs, `%` in config via the real `ConfigParser`, atomic config writes, and the service worker running in a Node harness.

## v[1.14.1] - 2026-07-08

### 🐛 Bug Fixes
- **`users.json` could be silently wiped on a transient read error** — `UsersStore._load_file()` caught any read/parse failure (disk full, corruption, permission hiccup) and quietly reset the in-memory store to empty. Since every mutation loads then immediately re-saves, the very next login or admin edit would permanently persist that empty state, erasing every user. It now raises instead of swallowing the error, so callers fail loudly and the on-disk data is never overwritten. An empty/missing file is still treated as a legitimate fresh start.
- **`_save_atomic()` cross-device fallback wasn't atomic** — the fallback path (used when `users.json` is a single-file bind mount) truncated the destination file before the copy was known to succeed. It now backs up the existing file first and restores it if the write fails partway, and fsyncs before the atomic rename.

### 🧹 Chore
- **Removed orphaned `blueprints/` refactor** — `blueprints/admin.py`, `blueprints/auth.py`, and `blueprints/door.py` duplicated routes already served inline by `app.py` but were never registered (`register_blueprint()` was never called), leaving ~1000 lines of dead, untested code that also broke the CI coverage gate.
- **Removed a stray legacy `mqtt_test.py`** debug script that had been resurrected at the repo root; it depended on an uninstalled `paho` package and broke both `ruff` (pre-commit) and pytest collection (its `_test.py` suffix made pytest try to import it as a test module).

## v[1.14.0] - 2026-06-30

### 🔐 Security & Hardening
- **Pinned to a single Gunicorn worker** — `Dockerfile` changed from `--workers 2 --threads 2` to `--workers 1 --threads 4`. The brute-force/rate-limit counters live in process memory, so running multiple workers multiplied the effective allowed attempts (and the global hourly cap). Concurrency is preserved via threads. A comment in the `Dockerfile` documents why this must stay at one worker.
- **Bounded rate-limit memory growth** — added a self-throttled `_cleanup_rate_limit_state()` (runs at most once every 5 minutes from the `before_request` hook). Last-seen times are recorded in `get_client_identifier`, and the sweep evicts idle IP/session/identifier keys from the rate-limit `defaultdict`s, drops expired block timestamps, and prunes the problem-report window. These structures previously only ever grew — a slow memory-exhaustion vector under long uptime or IP/session rotation.

### ⚡ Performance
- **Battery reads are cached server-side** — `/battery` is wrapped in a 30s TTL cache (`_fetch_battery_level()` does the actual upstream read). The keypad page polls every 60s per open client; the cache collapses N concurrent clients into at most one Home Assistant read per window.
- **Battery polling pauses when the tab is hidden** — polling now starts/stops on `visibilitychange`, so a backgrounded keypad stops hitting the server (and HA); it resumes with an immediate fetch when the tab is shown again.

### 🛠️ Technical
- **`open_door` deduplicated (~250 fewer lines)** — extracted `log_attempt()`, `_ha_service_url()`, `_enforce_active_block()`, and `_send_open_command()`. The two near-identical ~75-line HA-call blocks (OIDC + PIN) collapsed into one helper, the two block-enforcement blocks into one, and ~20 inline log dicts into `log_attempt()` calls. Side benefit: OIDC test-mode opens now also call `touch_user`, consistent with the PIN path.
- **Consolidated logging setup** — `logging.basicConfig` now runs once up front (console + `door_access.log`), the application `logger` is assigned a single time (no more triple reassignment / `__name__` shadowing), and the audit logger keeps its dedicated `log.txt` handler.

### 🐛 Bug Fixes
- **`.env.example` default port** — corrected from `5000` to `6532` to match the rest of the app.

### 🧪 Tests
- Added a regression test asserting two `/battery` requests within the TTL trigger only one upstream call; the battery cache is reset per-test in `conftest.py`.

---

## v[1.13.1] - 2026-04-09

### ✨ Features
- **Test mode toggle in admin panel** — enable/disable test mode live from the admin dashboard without editing `config.ini`; change is persisted to config and takes effect immediately
- **Test mode banner on keypad page** — when test mode is active a visible amber banner ("🧪 TEST MODE — door will not open") appears above the keypad so users know the door is inactive

### 🐛 Bug Fixes
- **Admin page JS crash on unauthenticated load** — dashboard event listeners ran unconditionally at page load, throwing `Cannot read properties of null` when the dashboard elements weren't rendered (unauthenticated session); listeners are now guarded behind element existence checks
- **`docker-compose.yml`: `config.ini` mounted read-only** — the test mode toggle (and any other admin-panel config writes) silently failed because `config.ini` was mounted `:ro`; changed to `:rw`

### 🎨 UI/UX
- **CSP compliance: removed all inline `style=` attributes from templates** — pin-dot animation delays moved to CSS `nth-child` rules; report modal icon extracted to a CSS class; eliminates a flood of CSP `style-src` violations in the browser console

---

## v[1.13.0] - 2026-04-09

### 🔐 Security
- **Fix: CSRF token missing for OIDC admin logins** — admins authenticating via SSO were never issued an `admin_csrf_token`, causing all subsequent CSRF-protected admin endpoints to fail or be bypassable
- **Dashboard HTML now gated server-side** — the full admin UI (forms, API endpoint names, JS) is only rendered in the HTTP response when the session is authenticated; unauthenticated requests receive the login form only
- **Fix: unauthenticated `GET /admin/background`** — endpoint now requires admin auth
- **IP-based rate limiting on `/admin/auth`** — the previous session-only limit (3 attempts) could be bypassed by opening multiple browser sessions; failures now also increment a per-IP counter so multi-session brute force is blocked
- **Replaced `imghdr` with `filetype`** — `imghdr` was removed from the Python stdlib in 3.13 and is unmaintained; `filetype` uses proper magic-byte detection
- **Removed obsolete `X-XSS-Protection` header** — superseded by CSP in all modern browsers; the header was a no-op and removed to reduce noise
- **`test_mode` warnings** — a `WARNING` is now logged at startup and a banner is shown in the admin panel when `test_mode = true` is set, making it harder to accidentally leave enabled in production
- **`FLASK_DEBUG` warning** — enabling the Werkzeug interactive debugger now logs a prominent warning noting the RCE risk

### ✨ Features
- **Public notice** — admins can post a short message (e.g. "Door out of service") that appears as a banner above the keypad; managed from the admin panel without a restart
- **Custom background image** — upload a JPEG/PNG/GIF/WebP background from the admin panel (max 10 MB); the original default is preserved and can be restored at any time
- **Pushbullet problem reporting** — when a `[pushbullet] api_token` is configured, a report button appears on the keypad; users can send short messages to the admin, rate-limited to 3 per IP per hour
- **Optional page title** — set `[server] page_title` in `config.ini` to display a building/site name above the keypad

### 🎨 UI/UX
- Terminal-style "ACCESS GRANTED" animation on successful door open
- "Access denied" popup with scan line animation and ambient glow
- Page-bounce body animation when the Easter egg is triggered
- Toast notifications for door access errors
- Gear icon navigation button on the admin dashboard
- GitHub link button in the admin panel footer
- Admin panel layout refactored for better responsiveness across notice, background, stats, and leaderboard sections

### ⚙️ CI & Infrastructure
- CodeQL SARIF upload action bumped to v4
- Removed Sysdig scan workflow
- Dockerfile base updated to Python 3.12

### 📦 Dependencies
- `requests` 2.32.5 → 2.33.0
- `authlib` 1.6.7 → 1.6.9
- `filetype 1.2.0` added (replaces `imghdr`)

---

## v[1.11.0] - 2026-03-08

### 🎨 UI/UX
- **Dark mode** — full automatic dark theme via `prefers-color-scheme: dark`, covering keypad, battery widget, admin gear, PIN display, and all interactive states
- **Battery widget overhaul** — fill bar now correctly clips to the reported percentage using `overflow: hidden` + child `width: %`; null and out-of-range values render as 0% with a grey fill instead of broken display; widget auto-polls every 60 seconds without page reload
- **Keypad disabled state** — buttons grey out (`opacity: 0.35`, `pointer-events: none`) and become non-interactive for the full duration of a brute-force block countdown
- **GPU-accelerated popup animation** — access-granted/denied popups now animate with `transform: translateY()` instead of `top`, eliminating layout reflow on every frame
- **PIN placeholder** — "Enter PIN" placeholder no longer inherits `letter-spacing: 8px`; spacing is applied only to entered dot characters

### 🛠️ Technical
- **Atomic user store writes** — `users.json` is written via `tempfile.mkstemp` + `os.replace`, preventing file corruption if the process crashes mid-write
- **CSS consolidation** — merged two duplicate `.container` blocks and two duplicate `@media (max-width: 480px)` blocks; all inline styles moved to named CSS classes
- **Popup deduplication** — `showAccessDeniedPopup` and `showAccessGrantedPopup` unified into a single `showAccessPopup(id)` helper

### 🧪 Tests
- 13 new tests covering previously uncovered paths:
  - `/admin/check-auth` (authenticated and unauthenticated)
  - `/admin/logs/clear` (all modes, missing file, invalid mode, unauthenticated)
  - PIN length boundaries (too short, too long, empty, non-JSON body)
  - `UsersStore.effective_pins` with inactive users and invalid PINs in the store

### ⚙️ CI
- Python matrix expanded to **3.10 + 3.12**
- Pip caching added to all jobs
- `bandit` now fails the build on medium+ severity findings (removed `|| true`)
- `ruff` lint job no longer uses `continue-on-error`; `ruff format --check` step added
- Docker login switched from `GHCR_PAT` secret to `GITHUB_TOKEN` (no secret management needed)
- All actions pinned to `@v4` / `setup-python@v5`
- Redundant `pycodestyle` workflow removed (superseded by ruff)

---

## v[1.10.1] - 2025-12-09

### 🎨 UI/UX
- Added a fully responsive mobile view for the Users admin tab.
  - Users are rendered as touch-friendly cards on small screens with status badges and action buttons.
  - The desktop table remains unchanged; mobile now switches to cards for readability.

### 🐞 Fixes
- Corrected CSS so only the logs table is hidden on phones (users table/cards remain visible).
- Minor README cleanup (removed outdated notice).

---

## v[1.10.0] - 2025-09-16


> **⚠️ BREAKING CHANGE**: Starting with v1.10.0, user management has been completely redesigned with a new JSON-based user store. **Existing users in `config.ini` [pins] section need to be migrated!**

## 🔄 **Migration Required**

**If you have users configured in `config.ini` [pins] section:**

1. **Update to v1.10.0** (your existing users will continue to work temporarily)
2. **Access Admin Panel** → Navigate to `http://your-dooropener:5000/admin`
3. **Go to Users Tab** → Click on the "Users" tab in the admin interface
4. **Click "Migrate All"** → This will move all your config.ini users to the new JSON store
5. **Verify Migration** → Check that all users appear in the Users tab with "store" source

**Benefits of Migration:**
- ✅ Edit user PINs without restarting the container
- ✅ Activate/deactivate users instantly
- ✅ Track usage statistics ("Times Used" counter)
- ✅ Full user management via web interface
- ✅ No more manual config.ini editing

**⚠️ Important:** The `config.ini` [pins] section will be **deprecated** in a future version. Migrate now to avoid disruption!

---

## 🔧 **Migration Guide for v1.10.0**

**If you're upgrading from a previous version, follow these steps:**

### 1. **Update Docker Compose**

Add the new `users.json` volume bind and make `config.ini` read-write:

```yaml
services:
  dooropener:
    image: ghcr.io/sloth-on-meth/dooropener:latest
    volumes:
      - ./config.ini:/app/config.ini:rw  # ⚠️ Changed from :ro to :rw
      - ./users.json:/app/users.json    # 🆕 New volume for user data
      - ./logs:/app/logs
    # ... rest of your config
```

### 2. **Start Container & Migrate Users**

**Note:** The app will automatically create `users.json` when needed - no manual file creation required!

```bash
# Start the updated container
docker-compose up -d

# Access admin panel 
# Go to Users tab → Click "Migrate All" button
```

### 3. **Verify Migration**

- Check that all users appear in the Users tab with "store" source
- Test that PINs still work
- Your `config.ini` [pins] section will be automatically cleaned up

**Why these changes?**
- `config.ini:rw` - Allows automatic removal of migrated users from config
- `users.json` - New persistent storage for user data with advanced features

---

### 👥 User Management & Migration System
- **NEW**: Complete admin UI for user management with tabbed interface (Logs/Users)
- **NEW**: JSON-based user store (`users.json`) with atomic operations and host persistence
- **NEW**: "Migrate All" functionality to bulk migrate config-only users from `config.ini` to JSON store
- **NEW**: Full CRUD operations for JSON store users (Create, Edit, Delete, Activate/Deactivate)
- **NEW**: Toast notifications throughout admin UI replacing blocking alert dialogs
- **NEW**: Log management with "Clear All Logs" functionality
- **NEW**: Button busy states with inline progress indicators for long-running operations
- **NEW**: Usage tracking - "Times Used" counter for each user showing door access frequency
- **IMPROVED**: User PIN resolution now prioritizes JSON store over config.ini entries
- **IMPROVED**: Migration process removes users from config.ini after successful JSON store creation
- **IMPROVED**: Admin UI uses modern modals and responsive design patterns
- **IMPROVED**: "Migrate All" button intelligently shows/hides based on available config-only users
- **BREAKING**: Individual user migration removed - use "Migrate All" for bulk operations
- **DEPRECATION**: config.ini [pins] section will be removed in a future version - migrate to JSON store

### 🔧 Technical Improvements
- Added `users.json` volume bind in docker-compose.yml for data persistence
- Simplified config.ini writing to avoid temporary file permission issues
- Enhanced error handling and logging for user management operations
- Added `user_exists()` method to UsersStore class
- Improved admin session authentication across all user management endpoints
- Added `times_used` counter that increments on successful door access
- Enhanced `touch_user()` method with usage tracking and backward compatibility

### 📝 Migration Instructions
- Existing config.ini [pins] users can be migrated via Admin → Users → "Migrate All"
- Migration preserves existing PINs and removes entries from config.ini
- JSON store users gain full management capabilities (edit PIN, activate/deactivate)
- Usage statistics are automatically tracked for all JSON store users
- No downtime required - config and JSON users work simultaneously during transition

## v[1.9.0] - 2025-09-16

### 🔐 TLS & Self‑Signed Certificates
- Added support for trusting a custom CA bundle for Home Assistant HTTPS requests.
- New `[HomeAssistant] ca_bundle` option in `config.ini` allows pointing to a PEM bundle.
- When set and readable, all HA `requests.get/post` calls use `verify=<ca_bundle>`.
- When not set, default system trust store is used (`verify=True`).
- README updated with Docker compose mount examples and env var alternatives (`REQUESTS_CA_BUNDLE`, `SSL_CERT_FILE`).

### 🛡️ Security Headers
- Introduced per‑request CSP nonce and applied it to inline scripts in `templates/index.html` and `templates/admin.html`.
- CSP tightened to rely on nonces for scripts, with a safe fallback when nonce generation fails.

### 🔑 OIDC Logout Behavior
- Restored 500 responses when the OIDC well‑known or `end_session_endpoint` is missing to align with tests/expectations.

### 🧪 Tests
- Added SSL tests to ensure `verify=True` by default (no ca_bundle) and `verify=<path>` when a bundle is configured for both GET and POST HA calls.
- Adjusted admin auth tests to accept non‑blocking delay responses (HTTP 429) for progressive delays before blocking.

### 📝 CI & Linting
- pycodestyle step is now non‑blocking in CI (`continue-on-error: true`), emitting warnings instead of failing the job.
- Fixed PEP 8 style (E203/E302) and Ruff issues (`Response` typing, removed unused import).

### 📦 Version
- Bumped version to 1.9.0.

## v[1.8.0] - 2025-09-11

### 🚀 PWA & Installability
- Added Web App Manifest and Service Worker to enable install on mobile/desktop.
- Register Service Worker on load; added in-app "Install App" button (Android/Chrome).
- Manifest and icons wired; Apple touch icon supported via existing favicon.

### 🎛️ Keypad & UX
- Auto-submit is now debounced: users can type 4–8 digits; submit fires after a short pause.
- Keyboard auto-repeat is ignored to prevent floods from held keys.
- Submission lock prevents concurrent requests.
- "ACCESS GRANTED / DENIED" popups now appear above the glass card.

### 🔒 Security & Blocking
- Enforce active blocks even when a correct PIN or valid OIDC session is used.
- Persist session block across workers via signed cookie (`blocked_until_ts`).
- All block responses now include `blocked_until` (epoch seconds) for client countdowns.
- Frontend shows a live countdown toast until the block expires.

### 🧪 Tests
- Added tests verifying:
  - Correct PIN during active block still returns 429 and includes `blocked_until`.
  - Persisted session block denies OIDC pinless open and includes `blocked_until`.

### 🛠️ CI & Linting
- Removed Black from CI to avoid repo-vs-image formatting differences.
- `lint` job now runs Ruff only; separate pycodestyle workflow runs style checks without formatting.

### 📦 Version
- Bumped version to 1.8.0.

---

## v[1.7.0] - 2025-09-08

### 🔒 Security Enhancements (OIDC & App)
- OIDC now fully gated: all OIDC functionality is disabled unless the OAuth client is initialized and `enabled=true` in `[oidc]`.
- Added CSRF protection via `state` and replay protection via `nonce` in the OIDC flow.
- Enabled PKCE (`S256`).
- Strict token validation: issuer (`iss`) check, audience (`aud`) supports list or string, expiration (`exp`) and not‑before (`nbf`) with 60s leeway.
- Session fixation protection: session is cleared after successful token validation before setting auth data.
- Pinless open only when: OIDC enabled, session valid (non‑expired), user in allowed group (if configured), and `require_pin_for_oidc=false`.
- Hardened security headers: strong CSP, `frame-ancestors 'none'`, `object-src 'none'`, `base-uri 'none'`, `Permissions-Policy`, strict referrer policy, and no‑cache on dynamic endpoints.
- Admin login protected with progressive delays and temporary session blocking; all attempts are now audit‑logged.

### 🧪 Tests & CI
- Expanded OIDC tests: state/nonce, expired session behavior, pinless success, invalid state rejection, login redirect behavior, and OIDC gating.
- CI pushes Docker image to GHCR on every push using `docker/login-action` with PAT or `GITHUB_TOKEN` fallback.

### 🐳 Docker & Runtime
- Adopted linuxserver.io‑style `PUID`/`PGID`/`UMASK` pattern for painless host permissions.
- New `entrypoint.sh` aligns runtime user/group to host IDs, ensures `/app/logs` is writable, applies umask, then drops privileges via `gosu`.
- Fixed Debian package availability in `python:3.9-slim` (trixie) by installing `passwd` (provides `useradd`/`groupadd`) instead of `shadow`.
- `docker-compose.yml` updated to include `PUID`, `PGID`, `UMASK` envs; `config.ini` stays read‑only; `logs/` is writeable.

### 📝 Logging & Observability
- Switched to `RotatingFileHandler` for both access and audit logs to prevent unbounded growth.
- All logs centralized under `/app/logs/` (mount `./logs:/app/logs`).

### 🎨 UI/UX
- Frontend SSO button visibility now strictly follows backend `oidc_enabled` flag.
- Added missing `openDoorWithSSO()` function to make SSO button functional.

### 📚 Documentation
- README refreshed with compose example, `PUID/PGID/UMASK`, `SESSION_COOKIE_SECURE`, and logging paths in linuxserver.io style.
- `.env.example` updated with new envs.
- `config.ini.example` gains optional `[oidc] public_key` for local token signature validation.

### 🙏 Acknowledgements
- Thanks to @hanneshier for the idea and contributions around the OIDC flow.
- Thanks to @remijn for fixing my docker build flow

---

## v[1.6.0] - 2025-09-04

### 🚀 Features & Improvements
- **Configurable Security Parameters**: All rate limiting and blocking thresholds are now settable in `[security]` section of `config.ini`.
- **Dynamic Security Settings**: Security values (max attempts, block time, etc) are now loaded from config, not hardcoded.
- **Improved Error Messaging**: On door open failure, users are prompted with 'Please contact the administrator.'
- **Documentation**: README and config.ini.example updated for new security features.
- **UI/JS Polish**: Minor bugfixes and cleanup for keypad and error handling.
- **Version bump to 1.6.0**

---

## v[1.5.0] - 2025-09-04

### 🛠️ Maintenance & Release Preparation
- Removed deprecated `repository.json` file.
- Moved `favicon-192.png` into the `static/` directory for better asset organization.
- Updated documentation and project structure to clarify Home Assistant add-on compatibility and standalone usage requirements.
- General code review and preparation for v1.5 release.

---

## v[1.4.0] - 2025-09-03

### 🆙 Dependency Updates
- Updated all core dependencies to latest stable versions (Flask 3.1.2, requests 2.32.5, Werkzeug 3.1.3, pytz 2025.2) for improved security and compatibility.

### ♻️ Maintenance
- General codebase maintenance and preparation for future features.

---

# Changelog

## v[1.3.0] - 2025-09-03

### 🚀 Features & Improvements
- Now you do not have to build anymore - ghcr setup!
### 🐛 Bug Fixes
- api error

---

## v[1.2.0] - 2025-09-02

### 🔒 Enhanced Security Features

#### ✨ New Security Improvements
- **Multi-Layer Rate Limiting** - Session-based (3 attempts), IP-based (5 attempts), and global (50/hour) protection
- **Enhanced IP Detection** - Uses `request.remote_addr` instead of spoofable client headers
- **Session Tracking** - Unique session identifiers prevent easy bypass of rate limits
- **Suspicious Request Detection** - Blocks requests with missing/bot User-Agent headers
- **Composite Identifiers** - IP + User-Agent/language fingerprinting for better tracking

#### 🎨 Visual Interface Improvements
- **Visual Keypad Interface** - Replaced text input with responsive 3x4 grid keypad (0-9, backspace, enter)
- **Auto-Submit PIN Entry** - Door opens automatically when valid PIN length (4-8 digits) is entered
- **Perfect Alignment** - PIN display and keypad visually centered and width-matched
- **Keyboard Support** - Physical keyboard input (0-9, Backspace, Enter) works alongside touch

#### 🔊 Audio & Feedback Features
- **Success Sound** - Ascending chime sequence using Web Audio API
- **Failure Sound** - "Womp womp" descending trombone effect for invalid attempts
- **Visual Feedback** - Button animations, haptic vibration, toast notifications
- **Responsive Design** - Optimized for both desktop and mobile devices

#### 🧪 Testing & Development
- **Test Mode** - Safe testing without physical door operation (`test_mode = true` in config.ini)
- **Simulated Success** - Shows success messages and logs without Home Assistant API calls
- **Full Feature Testing** - All keypad, audio, and security features work in test mode

#### 🌍 Timezone Support
- **Environment Variable** - Set `TZ` environment variable for local timezone (default: UTC)
- **Consistent Logging** - All timestamps in logs use the configured timezone
- **Docker Integration** - Timezone configuration through docker-compose environment

#### 🛠️ Technical Improvements
- **Enhanced Logging** - Session IDs, composite identifiers, and detailed status tracking
- **Progressive Security** - Multiple blocking mechanisms with different thresholds
- **Dependency Updates** - Added pytz for robust timezone handling

#### 🐛 Bug Fixes
- Fixed variable reference errors in logging statements
- Resolved import conflicts with configparser
- Improved error handling in security functions

---

## [1.1.0] - 2025-09-02

### 🔧 Configuration Improvements

#### ✨ New Features
- **Environment Variable Port Configuration** - Port can now be configured via `DOOROPENER_PORT` environment variable
- **Flexible Configuration Priority** - Environment variables take precedence over config.ini settings
- **Docker Environment Integration** - Seamless port configuration through .env files and docker-compose

#### 🛠️ Technical Improvements
- **Simplified Docker Setup** - Removed complex startup scripts in favor of environment variable approach
- **Better Configuration Management** - Clear priority order: ENV var → config.ini → default fallback
- **Enhanced Documentation** - Updated README with environment variable best practices

#### 📝 Configuration Priority Order
1. `DOOROPENER_PORT` environment variable (highest priority)
2. `config.ini` `[server]` `port` setting
3. Default fallback: 6532

#### 🐛 Bug Fixes
- Fixed Docker container not respecting config.ini port settings
- Improved port configuration consistency between host and container

---

## [1.0.0] - 2025-09-02

### 🎉 Initial Release

#### ✨ Features
- **Modern Glass Morphism UI** - Premium frosted glass interface with backdrop blur effects
- **Per-User PIN Authentication** - Individual PINs for each resident/user
- **Zigbee Device Integration** - Automatic device detection and real-time battery monitoring
- **Admin Dashboard** - Password-protected admin panel with audit logging
- **Rate Limiting & Security** - Per-IP progressive delays and brute-force protection
- **Docker Containerization** - Complete Docker setup with health checks and resource limits
- **Responsive Design** - Optimized for desktop, tablet, and mobile devices

#### 🔐 Security Features
- Per-IP rate limiting with progressive delays (1s, 2s, 4s, 8s, 16s)
- 5-minute IP lockout after 5 failed attempts
- Secure session management with HTTPOnly cookies
- Input validation and sanitization
- Comprehensive audit logging

#### 🔧 Technical Features
- Home Assistant API integration
- MQTT battery level monitoring
- Real-time status updates
- Custom background image support
- Haptic feedback on mobile devices
- Toast notifications for user feedback

#### 📱 User Interface
- Glass morphism design with backdrop filters
- Color-coded battery indicators
- Interactive button states with animations
- Mobile-optimized touch interface
- Admin access via floating gear icon

#### 🐳 Docker Support
- Multi-stage Docker build
- Health checks and restart policies
- Resource limits (0.5 CPU cores, 256MB RAM)
- Log rotation and volume mounts
- Environment-based configuration

### 🐛 Known Issues
- Admin login persistence: Sessions don't persist across page refreshes
- SESSION_COOKIE_SECURE set to False for local HTTP development

### 🔧 Configuration
- Supports any Home Assistant switch entity
- Configurable user PINs via config.ini
- Customizable admin password
- Environment variable support for secrets
