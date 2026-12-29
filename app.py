#!/usr/bin/env python3
"""
DoorOpener Web Portal
--------------------
A secure Flask web app to open a door via Home Assistant API, with visual keypad interface,
enhanced multi-layer security, timezone support, and comprehensive brute force protection.
"""

import functools
import hashlib
import hmac
import ipaddress
import json
import logging
import os
import secrets
import tempfile
import threading
import time
import traceback
from collections import defaultdict
from configparser import ConfigParser
from datetime import datetime, timedelta, timezone
from logging.handlers import RotatingFileHandler
from urllib.parse import urlsplit

import filetype
import pytz
import requests
import werkzeug.exceptions
from flask import (
    Flask,
    abort,
    g,
    jsonify,
    redirect,
    render_template,
    request,
    send_file,
    send_from_directory,
    session,
    url_for,
)
from werkzeug.exceptions import HTTPException, RequestEntityTooLarge
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.security import check_password_hash

import config_file
from atomic_io import atomic_write_text
from log_events import compute_stats, read_entries
from users_store import UsersStore, is_valid_pin, pins_equal

try:
    from authlib.integrations.flask_client import OAuth
    from authlib.jose import jwt
except Exception:
    OAuth = None

APP_VERSION = "1.16.0"

# Values that must never be used as a signing key: anything in a public repo or example file
# lets an attacker forge session cookies (including admin_authenticated=True).
MIN_SECRET_KEY_LENGTH = 16
_PLACEHOLDER_SECRETS = {
    "your-secret-key-here",
    "change-me-to-something-long-and-random",
    "changeme",
    "change-me",
    "secret",
    "secret_key",
    "dev",
    "test",
}
_PLACEHOLDER_ADMIN_PASSWORDS = {
    "admin123",
    "admin",
    "password",
    "changeme",
    "change-me",
    "change-me-to-a-real-password",
    "your_admin_password",
    "",
}
_ALLOW_INSECURE = os.environ.get("DOOROPENER_ALLOW_INSECURE_DEFAULTS", "").lower() == "true"


def _reject_weak_secret(value: str, source: str) -> None:
    if _ALLOW_INSECURE:
        return
    if value.strip().lower() in _PLACEHOLDER_SECRETS or len(value) < MIN_SECRET_KEY_LENGTH:
        raise RuntimeError(
            f"Refusing to start: {source} is a placeholder or shorter than {MIN_SECRET_KEY_LENGTH} characters, "
            "so session cookies could be forged. Generate one with: "
            'python -c "import secrets; print(secrets.token_hex(32))"'
        )


# --- Timezone Setup ---
# Get timezone from environment variable, default to UTC
TZ = os.environ.get("TZ", "UTC")
try:
    TIMEZONE = pytz.timezone(TZ)
    logging.getLogger("dooropener").info(f"Using timezone: {TZ}")
except pytz.exceptions.UnknownTimeZoneError:
    logging.getLogger("dooropener").warning(f"Unknown timezone '{TZ}', falling back to UTC")
    TIMEZONE = pytz.UTC
    TZ = "UTC"


def get_current_time():
    """Get current time in the configured timezone"""
    return datetime.now(TIMEZONE)


# --- Logging Setup ---
# Use a dedicated logs directory and rotate logs to avoid unbounded growth.
# Allow overriding via DOOROPENER_LOG_DIR for tests or special deployments.
log_dir = os.environ.get("DOOROPENER_LOG_DIR") or os.path.join(os.path.dirname(__file__), "logs")
try:
    os.makedirs(log_dir, exist_ok=True)
except Exception as e:
    logging.getLogger("dooropener").error(f"Could not create log directory: {e}")
log_path = os.path.join(log_dir, "log.txt")

# Configure the root logger once: console + rotating operational log.
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
    handlers=[
        logging.StreamHandler(),
        RotatingFileHandler(os.path.join(log_dir, "door_access.log"), maxBytes=1_000_000, backupCount=3),
    ],
)

# General-purpose application logger (propagates to the root handlers above).
logger = logging.getLogger("dooropener")
logger.setLevel(logging.INFO)

# Dedicated logger for door attempts (machine-readable audit trail in log.txt).
attempt_logger = logging.getLogger("door_attempts")
attempt_logger.setLevel(logging.INFO)
_attempt_handler = RotatingFileHandler(log_path, maxBytes=1_000_000, backupCount=5)
_attempt_handler.setFormatter(logging.Formatter("%(asctime)s - %(message)s"))
attempt_logger.handlers = [_attempt_handler]

# --- Flask App Setup ---
app = Flask(__name__)
# Prefer fixed secret from environment; fallback to temporary random (will be overridden by config.ini later if present)
_env_secret = os.environ.get("FLASK_SECRET_KEY")
if _env_secret:
    _reject_weak_secret(_env_secret, "FLASK_SECRET_KEY")
    app.secret_key = _env_secret
    app.config["RANDOM_SECRET_WARNING"] = False
else:
    app.secret_key = secrets.token_hex(32)
    app.config["RANDOM_SECRET_WARNING"] = True

# Configure secure session cookies
# Allow overriding SESSION_COOKIE_SECURE via env for local HTTP/dev setups
_secure_cookie = os.environ.get("SESSION_COOKIE_SECURE", "true").lower() == "true"
app.config.update(
    SESSION_COOKIE_SECURE=_secure_cookie,  # Only send over HTTPS when true
    SESSION_COOKIE_HTTPONLY=True,  # Prevent XSS access to cookies
    # Sent to this exact host only; a Domain cookie would also go to every subdomain.
    SESSION_COOKIE_DOMAIN=None,
    # Lax keeps other sites out, but not other subdomains of the same site: /open-door checks the origin
    # itself. Strict would break the redirect back from the SSO provider.
    SESSION_COOKIE_SAMESITE="Lax",
    PERMANENT_SESSION_LIFETIME=timedelta(days=30),  # Default permanent session duration
)

# --- Configuration ---
# interpolation=None: '%' is a legal character in passwords/notices; with the default
# interpolation it makes config.set()/get() raise.
config = ConfigParser(interpolation=None)
config_path = os.path.join(os.path.dirname(__file__), "config.ini")
config.read(config_path)
config_file.unescape_values(config)


# Held for a whole change -> save -> (on failure) roll back, so no other request sees or saves a change
# that is about to be undone.
_config_lock = threading.RLock()


def set_config_option_and_save(section: str, option: str, value) -> None:
    """Set (or, with value=None, remove) one option and persist it.

    If saving fails for any reason, the in-memory config is put back as it was before raising.
    Otherwise the next unrelated save (another setting, a user migration) would silently write a
    change the admin was told had failed.
    """
    with _config_lock:
        if not config.has_section(section):
            config.add_section(section)
        previous = config.get(section, option, fallback=None)
        if value is None:
            config.remove_option(section, option)
        else:
            config.set(section, option, value)
        try:
            save_config()
        except Exception:
            if previous is None:
                config.remove_option(section, option)
            else:
                config.set(section, option, previous)
            raise


def save_config() -> None:
    """Persist the current in-memory config to disk without risking a truncated file.

    Only the lines of changed values are rewritten, so comments and layout stay as they are.
    config.ini holds the HA token and admin password, so a crash mid-write must not corrupt it.
    Note: If config.ini is mounted read-only, this will raise a PermissionError or OSError.
    """
    try:
        with open(config_path, encoding="utf-8", newline="") as f:  # newline="": keep the line endings
            current = f.read()
    except (FileNotFoundError, UnicodeDecodeError):
        current = ""
    atomic_write_text(config_path, config_file.render(current, config), backup_dir=log_dir)


# If no env secret key was provided, allow overriding the temporary random with config.ini
if not _env_secret:
    try:
        _cfg_secret = config.get("server", "secret_key", fallback=None)
        if _cfg_secret:
            _reject_weak_secret(_cfg_secret, "[server] secret_key")
            app.secret_key = _cfg_secret
            app.config["RANDOM_SECRET_WARNING"] = False
        elif app.config.get("RANDOM_SECRET_WARNING"):
            logging.getLogger("dooropener").warning(
                "FLASK_SECRET_KEY not set and no [server] secret_key in config.ini; "
                "sessions may become invalid across restarts or multiple workers."
            )
    except RuntimeError:
        raise
    except Exception as e:  # nosec B110 - logging warning is best-effort; failure is non-critical
        logging.getLogger("dooropener").warning(f"Could not read secret_key from config.ini: {e}")

# Per-user PINs from [pins] section (baseline, read-only)
user_pins = dict(config.items("pins")) if config.has_section("pins") else {}

# JSON-backed users store (overrides and new users). Path can be overridden in tests via env.
USERS_STORE_PATH = os.environ.get("USERS_STORE_PATH", os.path.join(os.path.dirname(__file__), "users.json"))
users_store = UsersStore(USERS_STORE_PATH, backup_dir=log_dir)


def get_effective_user_pins() -> dict:
    """Merge config.ini [pins] with JSON store users (active only)."""
    try:
        return users_store.effective_pins(user_pins)
    except Exception:
        # Don't just fall back to config.ini: that would re-enable users disabled in the store.
        logger.exception("Users store unreadable; using degraded PIN set (known-disabled users excluded)")
        return users_store.degraded_pins(user_pins)


# Admin Configuration
admin_password = config.get("admin", "admin_password", fallback=None)
if not admin_password:
    raise RuntimeError(
        "No admin password configured. Set [admin] admin_password in config.ini or ensure the config file exists."
    )
_HASH_PREFIXES = ("scrypt:", "pbkdf2:")


def _admin_password_is_default() -> bool:
    """True if admin_password is a known default, either verbatim or as a hash of one."""
    if admin_password.strip().lower() in _PLACEHOLDER_ADMIN_PASSWORDS:
        return True
    if admin_password.startswith(_HASH_PREFIXES):
        return any(check_password_hash(admin_password, candidate) for candidate in _PLACEHOLDER_ADMIN_PASSWORDS)
    return False


if _admin_password_is_default() and not _ALLOW_INSECURE:
    raise RuntimeError(
        "Refusing to start: [admin] admin_password is still a well-known default. Set a real password "
        "(or a hash: python -c \"from werkzeug.security import generate_password_hash as g; print(g('...'))\")."
    )


def verify_admin_password(candidate: str) -> bool:
    """Check a login attempt against admin_password, which may be plaintext or a werkzeug hash.

    Plaintext is compared as bytes: hmac.compare_digest raises TypeError on non-ASCII str.
    """
    if admin_password.startswith(_HASH_PREFIXES):
        return check_password_hash(admin_password, candidate)
    return hmac.compare_digest(candidate.encode("utf-8"), admin_password.encode("utf-8"))


@functools.lru_cache(maxsize=4)
def _derive_password_stamp(password: str, key: bytes) -> str:
    # scrypt is slow on purpose, and this runs on every admin request: hence the cache.
    return hashlib.scrypt(password.encode("utf-8"), salt=b"admin-password-stamp:" + key, n=2**14, r=8, p=1).hex()


def _admin_password_stamp() -> str:
    """Identifies the configured admin password; stored in admin sessions so changing it ends them.

    Session cookies are signed but readable, so this is salted with the secret key and slow to
    compute: a plain hash would let anyone holding a cookie guess the password offline.
    """
    key = app.secret_key if isinstance(app.secret_key, bytes) else app.secret_key.encode("utf-8")
    return _derive_password_stamp(admin_password, key)


# Server Configuration
server_port = int(os.environ.get("DOOROPENER_PORT", config.getint("server", "port", fallback=6532)))
test_mode = config.getboolean("server", "test_mode", fallback=False)

# Number of reverse proxies in front of the app whose X-Forwarded-* headers we trust. Every rate
# limit keys on the client IP, so trusting more hops than actually exist lets any caller who can
# reach the port directly pick their own IP via a forged X-Forwarded-For. 0 = no proxy (use the
# socket address) and is the default, because the app itself listens on all interfaces. The Docker
# image sets DOOROPENER_DEFAULT_TRUSTED_PROXIES=1: its port is meant to be reached through a single
# reverse proxy such as Traefik/nginx/Caddy. It is only a default, so config.ini still overrides it.
# Select the source first and parse only that value, so a bad INI entry can't break startup when
# the environment override is valid.
_env_proxies = os.environ.get("DOOROPENER_TRUSTED_PROXIES")
if _env_proxies is not None:
    TRUSTED_PROXIES = int(_env_proxies)
else:
    TRUSTED_PROXIES = config.getint(
        "server", "trusted_proxies", fallback=int(os.environ.get("DOOROPENER_DEFAULT_TRUSTED_PROXIES", "0"))
    )
if TRUSTED_PROXIES > 0:
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=TRUSTED_PROXIES, x_proto=TRUSTED_PROXIES, x_host=TRUSTED_PROXIES)
if test_mode:
    logging.getLogger("dooropener").warning(
        "TEST MODE ENABLED — the door will NOT open. "
        "Disable [server] test_mode in config.ini before deploying to production."
    )

# OIDC Configuration
oidc_enabled = config.getboolean("oidc", "enabled", fallback=False)
oidc_issuer = config.get("oidc", "issuer", fallback=None)
oidc_client_id = config.get("oidc", "client_id", fallback=None)
oidc_client_secret = config.get("oidc", "client_secret", fallback=None)
oidc_redirect_uri = config.get("oidc", "redirect_uri", fallback=None)
oidc_admin_group = config.get("oidc", "admin_group", fallback="")
oidc_user_group = config.get("oidc", "user_group", fallback="")
require_pin_for_oidc = config.getboolean("oidc", "require_pin_for_oidc", fallback=False)


def _oidc_problem():
    """Why OIDC can't be used although it is enabled, or None if it can."""
    if OAuth is None:
        return "the Authlib package could not be imported"
    settings = {
        "issuer": oidc_issuer,
        "client_id": oidc_client_id,
        "client_secret": oidc_client_secret,
        "redirect_uri": oidc_redirect_uri,
    }
    missing = [name for name, value in settings.items() if not value]
    return f"missing [oidc] setting(s): {', '.join(missing)}" if missing else None


oauth = None
_oidc_error = _oidc_problem() if oidc_enabled else None
if _oidc_error:
    logger.error(f"OIDC is enabled but SSO login is unavailable: {_oidc_error}")
if oidc_enabled and not _oidc_error:
    try:
        oauth = OAuth(app)
        oauth.register(
            name="authentik",
            server_metadata_url=f"{oidc_issuer}/.well-known/openid-configuration",
            client_id=oidc_client_id,
            client_secret=oidc_client_secret,
            client_kwargs={
                "scope": "openid email profile groups",
                # Enable PKCE
                "code_challenge_method": "S256",
            },
        )
        logger.info("OIDC (Authentik) client registered with PKCE support")
    except Exception as e:
        logger.error(f"Failed to register OIDC client: {e}")
        oauth = None

# Home Assistant Configuration
ha_url = config.get("HomeAssistant", "url", fallback="http://homeassistant.local:8123")
ha_token = config.get("HomeAssistant", "token", fallback=None)
if not ha_token:
    raise RuntimeError("No Home Assistant token configured. Set [HomeAssistant] token in config.ini.")
entity_id = config.get("HomeAssistant", "switch_entity")  # Backward compatible; can be lock or switch
# "group" is a Home Assistant group of switches: switch.turn_on expands it to its members.
SUPPORTED_ENTITY_DOMAINS = ("switch", "lock", "input_boolean", "group")


def _reject_unsupported_entity(entity: str) -> None:
    """Refuse an entity we have no working service call for.

    Home Assistant answers 200 to switch.turn_on for e.g. a button entity and does nothing, so every
    attempt would look like a success while the door stays shut.
    """
    domain, _, name = entity.partition(".")
    if domain not in SUPPORTED_ENTITY_DOMAINS or not name:
        raise RuntimeError(
            f"Unsupported [HomeAssistant] switch_entity '{entity}'. Use a switch., lock. or input_boolean. entity "
            "(wrap anything else, such as a button or script, in a template switch in Home Assistant)."
        )


_reject_unsupported_entity(entity_id)
battery_entity = config.get(
    "HomeAssistant",
    "battery_entity",
    fallback=f"sensor.{entity_id.split('.')[1]}_battery",
)

# Optional custom CA bundle (PEM) to trust self-signed HA certificates
ha_ca_bundle = config.get("HomeAssistant", "ca_bundle", fallback="").strip()
if ha_ca_bundle and not os.path.exists(ha_ca_bundle):
    logging.getLogger("dooropener").warning(
        f"Configured HomeAssistant ca_bundle not found: {ha_ca_bundle}. Falling back to system trust store."
    )
    ha_ca_bundle = ""

# Extract device name from entity
if "." in entity_id:
    device_name = entity_id.split(".")[1]
else:
    device_name = entity_id

# Headers for HA API requests
ha_headers = {"Authorization": f"Bearer {ha_token}", "Content-Type": "application/json"}

# Short-lived cache of the last battery read, shared across all polling clients.
BATTERY_CACHE_TTL = 30  # seconds
# ts starts at -inf, not 0.0: time.monotonic() counts from boot, so with 0.0 a host (or CI runner)
# up for less than BATTERY_CACHE_TTL would treat the empty initial entry as a fresh cache hit.
_battery_cache: dict = {"level": None, "ts": float("-inf")}
# Held while one request refreshes the cache. The app has only a few worker threads, so letting every
# polling keypad wait on an unresponsive Home Assistant would leave none to open the door.
_battery_fetch_lock = threading.Lock()
BATTERY_TIMEOUT = 3  # seconds
ENTITY_CHECK_TIMEOUT = 3  # seconds

# --- Enhanced Security & Rate Limiting ---
ip_failed_attempts = defaultdict(int)
ip_blocked_until = defaultdict(lambda: None)
session_failed_attempts = defaultdict(int)
session_blocked_until = defaultdict(lambda: None)
global_failed_attempts = 0
global_last_reset = get_current_time()
# Consecutive blocks per client key, used for exponential backoff (reset on a successful auth).
block_strikes = defaultdict(int)
MAX_BLOCK_TIME = timedelta(hours=24)

# Last-seen times (monotonic seconds, oldest first) of the addresses and sessions the dicts above hold
# state for. Only a failed attempt adds an entry: a client that drops its cookies gets a new session ID on
# every request, so storing something per request would let it fill the memory. Idle entries are swept,
# and MAX_TRACKED_CLIENTS caps each dict. The caps are separate so that a flood of new sessions can't
# push out the block on the address it comes from.
_rate_limit_last_seen: dict[str, float] = {}  # by address
_session_last_seen: dict[str, float] = {}  # by session ID
_rate_limit_lock = threading.RLock()
MAX_TRACKED_CLIENTS = 10_000
_last_cleanup_mono = time.monotonic()
RATE_LIMIT_CLEANUP_INTERVAL = 300  # seconds between sweeps

# Audit entries an unauthenticated client can produce without limit: refused requests while blocked,
# and malformed ones. log.txt rotates by size, so writing one line per request would let anyone push
# the real history (who opened the door) out of every rotated file within seconds. Each of these is
# written at most once per AUDIT_REPEAT_INTERVAL per client; the next line says how many were skipped.
AUDIT_REPEAT_INTERVAL = 60  # seconds
_THROTTLED_AUDIT_STATUSES = {
    "SESSION_BLOCKED",
    "IP_BLOCKED",
    "BLOCK_ENFORCED",
    "INVALID_FORMAT",
    "CROSS_ORIGIN",
    "EXCEPTION",
    "ADMIN_SESSION_BLOCKED",
    "ADMIN_IP_BLOCKED",
}
_audit_repeats: dict[tuple, list] = {}  # (status, client key) -> [monotonic time last written, skipped since]
_audit_repeats_lock = threading.Lock()

# Pushbullet configuration
pushbullet_token = config.get("pushbullet", "api_token", fallback="").strip()

# Rate limiting for problem reports: max 3 per IP per hour
_report_timestamps: dict[str, list] = defaultdict(list)
REPORT_LIMIT = 3
REPORT_WINDOW = timedelta(hours=1)

# Load security settings from config
MAX_ATTEMPTS = config.getint("security", "max_attempts", fallback=5)
BLOCK_TIME = timedelta(minutes=config.getint("security", "block_time_minutes", fallback=5))
MAX_GLOBAL_ATTEMPTS_PER_HOUR = config.getint("security", "max_global_attempts_per_hour", fallback=50)
SESSION_MAX_ATTEMPTS = config.getint("security", "session_max_attempts", fallback=3)
# Admin sessions are stateless signed cookies, so the server enforces their age itself rather than
# trusting the cookie's expiry (a stolen cookie would otherwise stay valid for its full lifetime).
ADMIN_SESSION_MAX_AGE = timedelta(hours=config.getint("security", "admin_session_hours", fallback=12))
ADMIN_REMEMBER_MAX_AGE = timedelta(days=config.getint("security", "admin_remember_days", fallback=30))

# --- Background image paths ---
STATIC_DIR = os.path.join(app.root_path, "static")
# The default background ships in the image and is never written to.
BACKGROUND_DEFAULT_PATH = os.path.join(STATIC_DIR, "background_default.jpg")
# Uploaded backgrounds need a directory the runtime user can write to and that survives container
# recreation. The app directory is neither (it is owned by root in the image and rebuilt on every
# pull), so by default they go in a subfolder of the log directory: the one location the standard
# compose file mounts and the entrypoint hands to the runtime user. Override with
# DOOROPENER_BACKGROUND_DIR.
BACKGROUND_DIR = os.path.abspath(os.environ.get("DOOROPENER_BACKGROUND_DIR") or os.path.join(log_dir, "background"))
CUSTOM_BACKGROUND_STEM = "custom_background"
ALLOWED_IMAGE_TYPES = {"jpg", "png", "gif", "webp"}
MAX_BACKGROUND_SIZE = 10 * 1024 * 1024  # 10 MB
# Request body caps. Every endpoint except the background upload takes a tiny JSON body (a PIN,
# a password, a short message), so those get a small limit; the upload gets room for its file plus
# multipart overhead. Without a cap, the unauthenticated endpoints would buffer any body sent.
MAX_JSON_BODY = 64 * 1024
MAX_UPLOAD_BODY = MAX_BACKGROUND_SIZE + 1024 * 1024
app.config["MAX_CONTENT_LENGTH"] = MAX_UPLOAD_BODY

IMAGE_MIMETYPES = {"jpg": "image/jpeg", "png": "image/png", "gif": "image/gif", "webp": "image/webp"}


def _custom_background():
    """Return (path, extension) of the newest uploaded background, or None if there is none."""
    found = []
    for ext in IMAGE_MIMETYPES:
        path = os.path.join(BACKGROUND_DIR, f"{CUSTOM_BACKGROUND_STEM}.{ext}")
        if os.path.isfile(path):
            found.append((os.path.getmtime(path), path, ext))
    if not found:
        return None
    _, path, ext = max(found)
    return path, ext


def _remove_custom_backgrounds(keep=None):
    """Delete uploaded backgrounds (all of them, or all but `keep`). Raises OSError on failure."""
    for ext in IMAGE_MIMETYPES:
        path = os.path.join(BACKGROUND_DIR, f"{CUSTOM_BACKGROUND_STEM}.{ext}")
        if path != keep and os.path.isfile(path):
            os.remove(path)


@app.route("/static/background.jpg")
def background_image():
    """The page background: the uploaded image if there is one, otherwise the bundled default.

    Registered on the exact URL the templates already use, so it takes precedence over Flask's
    generic /static route and no template changes. Conditional requests (ETag/Last-Modified) are
    handled by Flask, so an unchanged image costs a 304.
    """
    custom = _custom_background()
    if custom:
        path, ext = custom
        return send_file(path, mimetype=IMAGE_MIMETYPES[ext])
    return send_from_directory(STATIC_DIR, "background_default.jpg", mimetype="image/jpeg")


@app.route("/service-worker.js")
def service_worker():
    """Serve the service worker at the root scope for PWA installation."""
    try:
        return send_from_directory(
            os.path.join(app.root_path, "static"),
            "service-worker.js",
            mimetype="application/javascript",
        )
    except Exception:
        abort(404)


@app.route("/manifest.webmanifest")
def manifest_file():
    """Serve the web app manifest with the correct MIME type."""
    try:
        return send_from_directory(
            os.path.join(app.root_path, "static"),
            "manifest.webmanifest",
            mimetype="application/manifest+json",
        )
    except Exception:
        abort(404)


def rate_limit_key(ip):
    """The key an address is rate-limited under: the address itself, or its /64 network for IPv6.

    A single IPv6 connection normally owns a whole /64 (2**64 addresses), so counting per address
    would give an attacker a fresh failure counter for every guess.
    """
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return ip
    if addr.version == 4:
        return ip
    if addr.ipv4_mapped:
        return str(addr.ipv4_mapped)
    return str(ipaddress.ip_network((int(addr), 64), strict=False))


def get_client_identifier():
    """Get client identifier using multiple factors for better security"""
    # request.remote_addr is the only attacker-independent factor (given a correct
    # TRUSTED_PROXIES setting); everything else a client sends can be varied per request.
    primary_ip = request.remote_addr

    # Create session-based identifier if available
    session_id = session.get("_session_id")
    if not session_id:
        session_id = secrets.token_hex(16)
        session["_session_id"] = session_id

    # The throttling identifier must NOT include client-controlled headers (User-Agent,
    # Accept-Language): rotating them would hand an attacker a fresh failure counter per request.
    identifier = rate_limit_key(primary_ip)

    # Keep the state of a client that is still active, but never create any here: see
    # _rate_limit_last_seen.
    with _rate_limit_lock:
        for seen, key in ((_rate_limit_last_seen, identifier), (_session_last_seen, session_id)):
            if key in seen:
                _mark_seen(seen, key)

    return primary_ip, session_id, identifier


def _admin_key(key):
    """The key admin logins are counted under. Separate from the door's: opening the door clears the
    door counters, so sharing them would give anyone with a PIN unlimited admin password guesses."""
    return f"admin:{key}"


def _mark_seen(seen, key):
    """Move `key` to the newest end of `seen`."""
    seen.pop(key, None)
    seen[key] = time.monotonic()


def _active_block(blocked_until, key, now):
    """When the block on `key` ends, or None if it isn't blocked. Reading never adds an entry."""
    until = blocked_until.get(key)
    return until if until and now < until else None


def _forget_client(key):
    """Drop all rate-limit state stored under `key` (an address or a session ID)."""
    with _rate_limit_lock:
        for state in (
            _rate_limit_last_seen,
            _session_last_seen,
            ip_failed_attempts,
            session_failed_attempts,
            ip_blocked_until,
            session_blocked_until,
            block_strikes,
        ):
            state.pop(key, None)


def record_client_failure(identifier, session_id):
    """Count one failed attempt against the address and the session."""
    with _rate_limit_lock:
        ip_failed_attempts[identifier] += 1
        session_failed_attempts[session_id] += 1
        _mark_seen(_rate_limit_last_seen, identifier)
        _mark_seen(_session_last_seen, session_id)
        _enforce_client_cap(_rate_limit_last_seen, ip_blocked_until)
        _enforce_client_cap(_session_last_seen, session_blocked_until)


def _enforce_client_cap(seen, blocked_until):
    """Once `seen` is over MAX_TRACKED_CLIENTS, forget a tenth of its clients, so that the scan isn't
    repeated on every request. The longest idle go first, and blocked ones only if nothing else is left."""
    if len(seen) <= MAX_TRACKED_CLIENTS:
        return
    now = get_current_time()
    # The newest is the client that just failed: its block is set after this, so it must stay.
    # sorted() is stable, so each group stays oldest first.
    candidates = sorted(list(seen)[:-1], key=lambda key: _active_block(blocked_until, key, now) is not None)
    for key in candidates[: len(seen) - MAX_TRACKED_CLIENTS * 9 // 10]:
        _forget_client(key)


def _cleanup_rate_limit_state():
    """Evict idle per-client rate-limit entries to bound memory use.

    Throttled to run at most once per RATE_LIMIT_CLEANUP_INTERVAL. Keys idle longer
    than the longest meaningful window (the maximum backoff block and the global hourly window) are
    safe to drop: by then any block has expired and the global counter has reset.
    """
    global _last_cleanup_mono
    now_mono = time.monotonic()
    if now_mono - _last_cleanup_mono < RATE_LIMIT_CLEANUP_INTERVAL:
        return
    _last_cleanup_mono = now_mono

    now = get_current_time()
    # Must outlast the longest block we can hand out (exponential backoff caps at MAX_BLOCK_TIME),
    # otherwise an idle client's block could be evicted and forgotten before it expires.
    ttl_seconds = max(BLOCK_TIME.total_seconds(), MAX_BLOCK_TIME.total_seconds(), 3600) + 600
    cutoff = now_mono - ttl_seconds

    with _rate_limit_lock:
        for last_seen in (_rate_limit_last_seen, _session_last_seen):
            for k in [k for k, seen in last_seen.items() if seen < cutoff]:
                _forget_client(k)

    # Always drop already-expired block timestamps, even for recently-seen keys.
    for blocked in (ip_blocked_until, session_blocked_until):
        for k in [k for k, v in list(blocked.items()) if v is not None and v < now]:
            blocked.pop(k, None)

    # Forget clients whose repeated audit entries have long stopped.
    with _audit_repeats_lock:
        for k in [k for k, (written, _) in _audit_repeats.items() if now_mono - written > RATE_LIMIT_CLEANUP_INTERVAL]:
            del _audit_repeats[k]

    # Prune the problem-report sliding window.
    report_cutoff = now - REPORT_WINDOW
    for ip in list(_report_timestamps.keys()):
        recent = [t for t in _report_timestamps[ip] if t > report_cutoff]
        if recent:
            _report_timestamps[ip] = recent
        else:
            del _report_timestamps[ip]


def add_security_headers(response):
    """Add security headers for reverse proxy deployment.
    Note: HSTS should be set by your TLS-terminating reverse proxy.
    """
    # MIME sniffing & legacy XSS
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    # Modern browser policies
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = (
        "geolocation=(), microphone=(), camera=(), payment=(), usb=(), "
        "magnetometer=(), gyroscope=(), fullscreen=(self), "
        "browsing-topics=(), run-ad-auction=(), join-ad-interest-group=(), "
        "private-aggregation=(), attribution-reporting=(), compute-pressure=()"
    )
    response.headers["X-Permitted-Cross-Domain-Policies"] = "none"
    response.headers["Cross-Origin-Opener-Policy"] = "same-origin"

    nonce = getattr(g, "csp_nonce", "")
    # Only the admin page checks GitHub for a newer release
    connect_src = "'self' https://api.github.com" if request.path == "/admin" else "'self'"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        f"script-src 'self' 'nonce-{nonce}'; "
        f"style-src 'self' 'nonce-{nonce}'; "
        "img-src 'self' data:; "
        "font-src 'self'; "
        f"connect-src {connect_src}; "
        "object-src 'none'; base-uri 'none'; frame-ancestors 'none'"
    )

    if request.path.startswith("/static/"):
        # Static files (the background image can be 10 MB) may be cached, but must be revalidated:
        # the admin can replace background.jpg without changing its URL. Flask sends an ETag and
        # Last-Modified, so an unchanged file costs a 304 instead of a full download.
        response.headers["Cache-Control"] = "no-cache"
    else:
        # Prevent caching of dynamic/admin JSON endpoints to avoid stale auth state
        response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
        response.headers["Pragma"] = "no-cache"
    return response


def _notify_admin(title, body):
    """Best-effort Pushbullet alert to the admin. Never raises."""
    if not pushbullet_token:
        return
    try:
        resp = requests.post(
            "https://api.pushbullet.com/v2/pushes",
            headers={"Access-Token": pushbullet_token, "Content-Type": "application/json"},
            json={"type": "note", "title": title, "body": body},
            timeout=8,
        )
        # requests.post() returns normally on HTTP errors; surface a rejected alert to operators.
        resp.raise_for_status()
    except requests.RequestException as e:
        logger.error(f"Pushbullet alert failed: {e}")


def record_global_failure(primary_ip=None, session_id=None, now=None):
    """Count one failed attempt toward the global hourly total.

    Crossing MAX_GLOBAL_ATTEMPTS_PER_HOUR raises an alert (audit log + Pushbullet, once per
    window) but deliberately does NOT lock out valid PINs: client IPs are the only thing we can
    key on, so a hard global cutoff would let anyone with 50 junk guesses deny the door to every
    legitimate user for the rest of the hour. Per-IP exponential backoff does the throttling.
    """
    global global_failed_attempts, global_last_reset
    now = now or get_current_time()
    if now - global_last_reset > timedelta(hours=1):
        global_failed_attempts = 0
        global_last_reset = now
    global_failed_attempts += 1
    if global_failed_attempts == MAX_GLOBAL_ATTEMPTS_PER_HOUR:
        log_attempt(
            "GLOBAL_THRESHOLD",
            f"{MAX_GLOBAL_ATTEMPTS_PER_HOUR} failed attempts this hour across all clients",
            primary_ip=primary_ip,
            session_id=session_id,
            now=now,
        )
        _notify_admin(
            "DoorOpener: possible brute force",
            f"{MAX_GLOBAL_ATTEMPTS_PER_HOUR} failed PIN or admin login attempts in the last hour "
            f"(latest from {primary_ip}).",
        )


def next_block_duration(key):
    """Block length for `key`: BLOCK_TIME doubled per previous consecutive block, capped at 24h.

    Callers also clear the failure counter, so the client starts with a fresh set of attempts once
    the block ends instead of being blocked again, for twice as long, by a single typo.
    A session block must not clear the IP counter: a client that drops its cookie after every
    session block would then never reach the IP limit. An IP block clears both.
    """
    strikes = block_strikes[key]
    block_strikes[key] = strikes + 1
    return min(BLOCK_TIME * (2 ** min(strikes, 10)), MAX_BLOCK_TIME)


def _minutes(delta):
    return max(1, int(delta.total_seconds() // 60))


def validate_pin_input(pin):
    try:
        if not isinstance(pin, str):
            raise ValueError("PIN must be a string")
        if not is_valid_pin(pin):
            return False, None
        return True, pin
    except Exception as e:
        logger.error(f"Error validating PIN input: {e}")
        return False, None


@app.before_request
def limit_request_body():
    """Reject oversized request bodies before any view reads them."""
    limit = MAX_UPLOAD_BODY if request.path == "/admin/background" else MAX_JSON_BODY
    # Applies to bodies with no Content-Length (chunked) too: Werkzeug enforces it while reading.
    request.max_content_length = limit
    if request.content_length is not None and request.content_length > limit:
        raise RequestEntityTooLarge()


@app.errorhandler(RequestEntityTooLarge)
def handle_request_too_large(_err):
    return jsonify({"status": "error", "message": "Request body too large"}), 413


class InvalidInput(ValueError):
    """A JSON request field has the wrong type. The message is shown to the client."""


@app.errorhandler(InvalidInput)
def handle_invalid_input(err):
    return jsonify({"status": "error", "error": str(err), "message": str(err)}), 400


def _json_object(silent=True) -> dict:
    """The request body as a dict. A missing or unparseable body counts as empty, unless silent is
    False: then Flask answers 400 or 415."""
    body = request.get_json(silent=silent)
    if body is None:
        return {}
    if not isinstance(body, dict):
        raise InvalidInput("Request body must be a JSON object")
    return body


def _string_field(body: dict, name: str, default=None):
    """body[name], or default when it is absent or null."""
    value = body.get(name)
    if value is None:
        return default
    if not isinstance(value, str):
        raise InvalidInput(f"{name} must be a string")
    return value


def _bool_field(body: dict, name: str, default=None):
    """body[name], or default when it is absent. Only JSON true and false are accepted:
    bool("false") is True, which would do the opposite of what was asked."""
    if name not in body:
        return default
    value = body[name]
    if not isinstance(value, bool):
        raise InvalidInput(f"{name} must be true or false")
    return value


@app.before_request
def set_csp_nonce():
    g.csp_nonce = secrets.token_hex(16)
    # Opportunistic, self-throttled sweep of idle rate-limit state.
    _cleanup_rate_limit_state()


@app.after_request
def after_request(response):
    return add_security_headers(response)


@app.route("/")
def index():
    easter_egg_enabled = config.getboolean("server", "67mode", fallback=False)
    page_title = config.get("server", "page_title", fallback="").strip()
    notice = config.get("server", "notice", fallback="").strip()
    return render_template(
        "index.html",
        oidc_enabled=bool(oauth),
        require_pin_for_oidc=require_pin_for_oidc,
        easter_egg_enabled=easter_egg_enabled,
        csp_nonce=g.csp_nonce,
        page_title=page_title,
        notice=notice,
        test_mode=test_mode,
        pushbullet_enabled=bool(pushbullet_token),
    )


def _fetch_battery_level():
    """Read the battery level from Home Assistant. Returns an int 0-100, or None when
    there is no battery sensor or the value is unavailable/invalid."""
    try:
        url = f"{ha_url}/api/states/{battery_entity}"
        response = requests.get(url, headers=ha_headers, timeout=BATTERY_TIMEOUT, verify=(ha_ca_bundle or True))
        if response.status_code == 404:
            # Entity doesn't exist — lock has no battery sensor, ignore silently
            return None
        if response.status_code != 200:
            logger.debug(f"Battery fetch returned {response.status_code} for {battery_entity}")
            return None
        battery_level = response.json().get("state")
        if battery_level is None:
            return None
        try:
            battery_float = float(battery_level)
        except (ValueError, TypeError):
            logger.debug(f"Invalid battery level format: {battery_level}")
            return None
        if 0 <= battery_float <= 100:
            return int(battery_float)
        logger.debug(f"Battery level out of range: {battery_float}")
        return None
    except Exception as e:
        logger.debug(f"Exception fetching battery: {e}")
        return None


@app.route("/battery")
def battery():
    """Get battery level from Home Assistant, cached briefly.

    The keypad page polls this every 60s per open client; the cache collapses N
    concurrent clients into at most one upstream read per BATTERY_CACHE_TTL window.
    While one client's request is refreshing the value, the others get the previous one
    immediately instead of waiting on Home Assistant too.
    """
    if time.monotonic() - _battery_cache["ts"] >= BATTERY_CACHE_TTL and _battery_fetch_lock.acquire(blocking=False):
        try:
            level = _fetch_battery_level()
            _battery_cache["level"] = level
            # Stamped after the read, so a slow failure is also cached for the full TTL.
            _battery_cache["ts"] = time.monotonic()
        finally:
            _battery_fetch_lock.release()
    return jsonify({"level": _battery_cache["level"]})


def log_admin_action(details, status="ADMIN_SETTING"):
    """Record a change made from the admin dashboard in the audit log.

    Call it only once the change has actually been applied. Avoid the phrase "TEST MODE" in
    ``details``: "Clear logs > test entries only" deletes every line containing it, which would
    erase the record of test mode being switched on.
    """
    attempt_logger.info(
        json.dumps(
            {
                "timestamp": get_current_time().isoformat(),
                "ip": get_client_identifier()[0],
                "user": "ADMIN",
                "status": status,
                "details": details,
            }
        )
    )


def _audit_repeats_to_report(status, ip):
    """None if this entry repeats one written less than AUDIT_REPEAT_INTERVAL ago and must be skipped,
    otherwise the number of entries skipped since the last one that was written."""
    now_mono = time.monotonic()
    with _audit_repeats_lock:
        seen = _audit_repeats.get((status, ip))
        if seen and now_mono - seen[0] < AUDIT_REPEAT_INTERVAL:
            seen[1] += 1
            return None
        _audit_repeats[(status, ip)] = [now_mono, 0]
        return seen[1] if seen else 0


def log_attempt(status, details, *, user="UNKNOWN", primary_ip=None, session_id=None, now=None, extra=None):
    """Write a single structured entry to the door-attempt audit log (log.txt).

    Statuses in _THROTTLED_AUDIT_STATUSES are written at most once a minute per client.
    """
    ip = primary_ip if primary_ip is not None else request.remote_addr
    if status in _THROTTLED_AUDIT_STATUSES:
        skipped = _audit_repeats_to_report(status, rate_limit_key(ip))
        if skipped is None:
            return
        if skipped:
            details = f"{details} (+{skipped} more not logged)"
    entry = {
        "timestamp": (now or get_current_time()).isoformat(),
        "ip": ip,
        "session": session_id[:8] if session_id else "unknown",
        "user": user,
        "status": status,
        "details": details,
    }
    if extra:
        entry.update(extra)
    attempt_logger.info(json.dumps(entry))


def _ha_service_url():
    """Return the Home Assistant service URL appropriate for the configured entity."""
    if entity_id.startswith("lock."):
        return f"{ha_url}/api/services/lock/unlock"
    if entity_id.startswith("input_boolean."):
        return f"{ha_url}/api/services/input_boolean/turn_on"
    return f"{ha_url}/api/services/switch/turn_on"


def _entity_not_reacting(response):
    """Why the door cannot have opened although Home Assistant accepted the call, or None.

    Home Assistant answers 200 even when the entity is missing or offline. The body lists the states
    that changed; if ours is not in it, look the entity up. An unchanged state alone is no failure (a
    lock can report late, a switch can already be on), and neither is a lookup that fails.
    """
    try:
        changed = response.json()
    except Exception:
        return None
    if not isinstance(changed, list) or any(isinstance(c, dict) and c.get("entity_id") == entity_id for c in changed):
        return None
    try:
        state = requests.get(
            f"{ha_url}/api/states/{entity_id}",
            headers=ha_headers,
            timeout=ENTITY_CHECK_TIMEOUT,
            verify=(ha_ca_bundle or True),
        )
        if state.status_code == 404:
            return f"{entity_id} does not exist in Home Assistant"
        if state.status_code == 200 and state.json().get("state") == "unavailable":
            return f"{entity_id} is unavailable in Home Assistant"
    except Exception as e:
        logger.warning(f"Could not check the state of {entity_id} after opening: {type(e).__name__}")
    return None


def _enforce_active_block(session_id, identifier, now, primary_ip, user):
    """If the session or IP is currently blocked, log it and return a (response, 429)
    tuple; otherwise return None. Shared by the PIN and OIDC success paths."""
    blocks = (_active_block(session_blocked_until, session_id, now), _active_block(ip_blocked_until, identifier, now))
    if not any(blocks):
        return None

    blocked_until = max(filter(None, blocks))
    remaining = int((blocked_until - now).total_seconds())

    log_attempt(
        "BLOCK_ENFORCED",
        f"Access blocked for {remaining} more seconds",
        user=user,
        primary_ip=primary_ip,
        session_id=session_id,
        now=now,
    )
    return (
        jsonify(
            {
                "status": "error",
                "message": "Too many failed attempts. Please try again later.",
                "blocked_until": blocked_until.timestamp(),
            }
        ),
        429,
    )


def _send_open_command(matched_user, primary_ip, session_id, now, *, via_oidc=False):
    """Open the door via Home Assistant (or simulate in test mode), log the result and
    return a Flask JSON response. Shared by the PIN and OIDC pinless success paths."""
    suffix = " via OIDC" if via_oidc else ""
    display_name = matched_user.capitalize() if isinstance(matched_user, str) else "User"

    def _record_success(test):
        detail = f"Door opened (TEST MODE){suffix}" if test else f"Door opened{suffix}"
        log_attempt("SUCCESS", detail, user=matched_user, primary_ip=primary_ip, session_id=session_id, now=now)
        try:
            users_store.touch_user(matched_user)
        except Exception:
            logger.exception("Error updating touch_user for door open")

    if test_mode:
        _record_success(test=True)
        return jsonify(
            {
                "status": "success",
                "message": f"Door open command sent (TEST MODE).\nWelcome home, {display_name}!",
            }
        )

    try:
        response = requests.post(
            _ha_service_url(),
            headers=ha_headers,
            json={"entity_id": entity_id},
            timeout=10,
            verify=(ha_ca_bundle or True),
        )
        response.raise_for_status()
        if response.status_code == 200:
            reason = _entity_not_reacting(response)
            if reason:
                log_attempt("FAILURE", reason, user=matched_user, primary_ip=primary_ip, session_id=session_id, now=now)
                return jsonify({"status": "error", "message": "The door is not responding"}), 502
            _record_success(test=False)
            return jsonify(
                {
                    "status": "success",
                    "message": f"Door open command sent.\nWelcome home, {display_name}!",
                }
            )
        reason = f"Home Assistant API error: {response.status_code}"
        log_attempt("FAILURE", reason, user=matched_user, primary_ip=primary_ip, session_id=session_id, now=now)
        return jsonify({"status": "error", "message": reason}), 500
    except requests.RequestException as e:
        logger.error(f"Error communicating with Home Assistant: {e}")
        # A valid PIN that did not open the door must be visible in the audit trail, which is what
        # admins read, not only in the application log. Record the failure class, never the
        # exception text (it can contain the Home Assistant URL).
        status_code = getattr(getattr(e, "response", None), "status_code", None)
        reason = (
            f"Home Assistant API error: {status_code}"
            if status_code is not None
            else f"Home Assistant unreachable ({type(e).__name__})"
        )
        log_attempt("FAILURE", reason, user=matched_user, primary_ip=primary_ip, session_id=session_id, now=now)
        return jsonify({"status": "error", "message": "Failed to contact Home Assistant"}), 502
    except Exception as e:
        reason = "Internal server error during API call"
        log_attempt(
            "API_FAILURE",
            reason,
            user=matched_user,
            primary_ip=primary_ip,
            session_id=session_id,
            now=now,
            extra={"exception": str(e), "traceback": traceback.format_exc()},
        )
        return jsonify({"status": "error", "message": reason}), 500


def _url_host(url):
    """Host and port of a URL, without the port if it is the default one: browsers leave that out."""
    parts = urlsplit(url)
    host = parts.netloc.lower()
    return host.removesuffix({"http": ":80", "https": ":443"}.get(parts.scheme, ""))


def _is_same_origin_request():
    """Whether this request came from DoorOpener's own pages.

    SameSite cookies are still sent by other subdomains of the same site (and other ports on the same
    host), so a login cookie alone does not show that the visitor meant to open the door.
    """
    # Set by the browser and out of reach of page scripts. Compares what the browser sees, so it stays
    # right behind a proxy that rewrites the Host header. Browsers leave it out over plain HTTP.
    fetch_site = request.headers.get("Sec-Fetch-Site")
    if fetch_site:
        return fetch_site == "same-origin"

    origin = request.headers.get("Origin")
    if origin:
        try:
            origin_host = _url_host(origin)
            own_hosts = {request.host.lower(), _url_host(oidc_redirect_uri or "")}
        except ValueError:
            return False
        return bool(origin_host) and origin_host in own_hosts

    # Neither header: not a current browser. Requiring JSON still stops a page elsewhere, since a
    # browser asks permission (CORS preflight) before sending that cross-origin, and never gets it.
    return request.is_json


def _refuse_cross_origin(primary_ip, session_id, now):
    """Log and refuse a door request sent by a page that is not ours."""
    log_attempt(
        "CROSS_ORIGIN",
        "Refused a door request sent by another website",
        primary_ip=primary_ip,
        session_id=session_id,
        now=now,
    )
    return jsonify({"status": "error", "message": "Request refused: it did not come from this site"}), 403


@app.route("/open-door", methods=["POST"])
def open_door():
    try:
        primary_ip, session_id, identifier = get_client_identifier()
        now = get_current_time()

        # The browser says another site sent this. Refused before anything is counted, so that site
        # can't use up the visitor's PIN attempts either.
        if request.headers.get("Sec-Fetch-Site") in ("cross-site", "same-site"):
            return _refuse_cross_origin(primary_ip, session_id, now)

        # Enforce session-based blocking stored in signed cookie (persists across workers)
        sess_block_ts = session.get("blocked_until_ts")
        if sess_block_ts and time.time() < float(sess_block_ts):
            remaining = int(float(sess_block_ts) - time.time())
            log_attempt(
                "SESSION_BLOCKED",
                f"Session blocked for {remaining} more seconds (persisted)",
                primary_ip=primary_ip,
                session_id=session_id,
                now=now,
            )
            return (
                jsonify(
                    {
                        "status": "error",
                        "message": "Too many failed attempts. Please try again later.",
                        "blocked_until": float(sess_block_ts),
                    }
                ),
                429,
            )

        # Check in-memory session-based blocking (fallback when running single-worker)
        session_block = _active_block(session_blocked_until, session_id, now)
        if session_block:
            remaining = (session_block - now).total_seconds()
            log_attempt(
                "SESSION_BLOCKED",
                f"Session blocked for {int(remaining)} more seconds",
                primary_ip=primary_ip,
                session_id=session_id,
                now=now,
            )
            return (
                jsonify(
                    {
                        "status": "error",
                        "message": "Too many failed attempts. Please try again later.",
                        "blocked_until": session_block.timestamp(),
                    }
                ),
                429,
            )

        # Check IP-based blocking (fallback)
        ip_block = _active_block(ip_blocked_until, identifier, now)
        if ip_block:
            remaining = (ip_block - now).total_seconds()
            log_attempt(
                "IP_BLOCKED",
                f"IP blocked for {int(remaining)} more seconds",
                primary_ip=primary_ip,
                session_id=session_id,
                now=now,
            )
            return (
                jsonify(
                    {
                        "status": "error",
                        "message": "Too many failed attempts. Please try again later.",
                        "blocked_until": ip_block.timestamp(),
                    }
                ),
                429,
            )

        # Determine if OIDC session can open without PIN
        # OIDC must be fully enabled (oauth registered), otherwise treat as unauthenticated
        oidc_auth = bool(oauth) and bool(session.get("oidc_authenticated"))

        # Check token expiration
        oidc_session_expired = False
        if oidc_auth and _oidc_session_expired():
            # OIDC session has expired, clear all relevant session data
            session.pop("oidc_authenticated", None)
            session.pop("oidc_user", None)
            session.pop("oidc_groups", None)
            session.pop("oidc_exp", None)
            oidc_auth = False  # Reset flag for the rest of the function
            oidc_session_expired = True
            logger.warning(f"OIDC session for IP {primary_ip} has expired. Re-authentication required.")

        oidc_groups = session.get("oidc_groups", [])
        oidc_user = session.get("oidc_user")
        oidc_user_allowed = (not oidc_user_group) or (oidc_user_group in oidc_groups)

        data = request.get_json(force=True, silent=True)
        pin_from_request = data.get("pin") if data else None

        # If session expired and no PIN provided, return a clear error instead of confusing "PIN required"
        if oidc_session_expired and not pin_from_request:
            return jsonify({"status": "error", "message": "Session expired. Please log in again."}), 401

        # If no PIN provided but OIDC user is authenticated and allowed, proceed without PIN
        if (not pin_from_request) and oidc_auth and oidc_user_allowed and not require_pin_for_oidc:
            # Only the login cookie vouches for this request, so it must come from our own page. A PIN
            # needs no such proof: another site would have to know it.
            if not _is_same_origin_request():
                return _refuse_cross_origin(primary_ip, session_id, now)

            # Re-check block state right before granting access
            blocked = _enforce_active_block(session_id, identifier, now, primary_ip, oidc_user or "UNKNOWN")
            if blocked is not None:
                return blocked

            matched_user = oidc_user or "oidc-user"
            # Reset failed attempts upon authorized OIDC use (no active block reached here)
            _forget_client(identifier)
            _forget_client(session_id)

            return _send_open_command(matched_user, primary_ip, session_id, now, via_oidc=True)

        # If we reach here, require a PIN (either because provided or policy demands it)
        if not data or "pin" not in data:
            logger.warning("No PIN provided in request body")
            return jsonify({"status": "error", "message": "PIN required"}), 400

        # Validate PIN format
        pin_valid, validated_pin = validate_pin_input(pin_from_request)
        if not pin_valid:
            # Increment all counters on invalid input
            record_client_failure(identifier, session_id)
            record_global_failure(primary_ip, session_id, now)

            reason = "Invalid PIN format"  # Error message
            log_attempt("INVALID_FORMAT", reason, primary_ip=primary_ip, session_id=session_id, now=now)
            return jsonify({"status": "error", "message": reason}), 400

        pin_from_request = validated_pin
        matched_user = None

        # Check PIN against user database (effective set)
        for user, user_pin in get_effective_user_pins().items():
            if pins_equal(pin_from_request, user_pin):
                matched_user = user
                break

        if matched_user:
            # Enforce any active block even on correct PIN before proceeding
            blocked = _enforce_active_block(session_id, identifier, now, primary_ip, matched_user)
            if blocked is not None:
                return blocked

            # Reset failed attempts on successful auth (no active block reached here)
            _forget_client(identifier)
            _forget_client(session_id)
            session.pop("blocked_until_ts", None)

            return _send_open_command(matched_user, primary_ip, session_id, now)
        else:
            # A PIN belonging to a disabled account is treated exactly like any other wrong PIN
            # (same counters, same response). Answering differently, or skipping the counters,
            # would let an attacker probe which PINs belong to real accounts for free. The audit
            # log still records which account it was.
            disabled_user = users_store.find_disabled_user_by_pin(pin_from_request)

            # Failed authentication - increment all counters
            record_client_failure(identifier, session_id)
            record_global_failure(primary_ip, session_id, now)

            # Check session-based blocking first (harder to bypass)
            if session_failed_attempts[session_id] >= SESSION_MAX_ATTEMPTS:
                duration = next_block_duration(session_id)
                session_blocked_until[session_id] = now + duration
                session_failed_attempts[session_id] = 0
                # Also persist in signed session cookie so block applies across workers
                session["blocked_until_ts"] = (get_current_time() + duration).timestamp()
                reason = f"Invalid PIN. Session blocked for {_minutes(duration)} minutes"
            elif ip_failed_attempts[identifier] >= MAX_ATTEMPTS:
                duration = next_block_duration(identifier)
                ip_blocked_until[identifier] = now + duration
                ip_failed_attempts[identifier] = 0
                session_failed_attempts[session_id] = 0
                reason = f"Invalid PIN. Access blocked for {_minutes(duration)} minutes"
            else:
                reason = "Invalid PIN"

            if disabled_user:
                log_attempt(
                    "DISABLED_USER",
                    f"Access denied: account disabled ({reason})",
                    user=disabled_user,
                    primary_ip=primary_ip,
                    session_id=session_id,
                    now=now,
                )
            else:
                log_attempt("AUTH_FAILURE", reason, primary_ip=primary_ip, session_id=session_id, now=now)
            # Include blocked_until if a block is now active
            resp = {"status": "error", "message": reason}
            active_block = _active_block(session_blocked_until, session_id, now) or _active_block(
                ip_blocked_until, identifier, now
            )
            if active_block:
                resp["blocked_until"] = active_block.timestamp()
            return jsonify(resp), 401

    except HTTPException:
        # e.g. 413 from the body-size cap: let Flask render it instead of logging a 500
        raise
    except Exception as e:
        try:
            primary_ip, session_id, _ = get_client_identifier()
        except Exception:
            primary_ip = request.remote_addr
            session_id = "unknown"

        log_attempt(
            "EXCEPTION",
            f"Exception in open_door: {e}",
            primary_ip=primary_ip,
            session_id=session_id if session_id != "unknown" else None,
        )
        return jsonify({"status": "error", "message": "Internal server error"}), 500


@app.route("/admin")
def admin():
    is_authenticated = _admin_session_valid()
    return render_template(
        "admin.html",
        oidc_enabled=bool(oauth),
        app_version=APP_VERSION,
        csp_nonce=g.csp_nonce,
        is_authenticated=is_authenticated,
        test_mode=test_mode,
    )


# --- OIDC (Authentik) Routes ---
@app.route("/login")
def login_redirect():
    if not oauth:
        # Fallback to local login page
        return redirect(url_for("admin"))

    # Generate a random state and store it in the session
    session["oidc_state"] = secrets.token_hex(16)

    # Generate a random nonce and store it in the session
    session["oidc_nonce"] = secrets.token_hex(16)

    # Start OIDC flow with the generated state and nonce
    _redirect_uri = oidc_redirect_uri or url_for("oidc_callback", _external=True)
    return oauth.authentik.authorize_redirect(
        redirect_uri=_redirect_uri,
        state=session["oidc_state"],
        nonce=session["oidc_nonce"],
    )


@app.route("/oidc/callback")
def oidc_callback():
    if not oauth:
        return redirect(url_for("admin"))
    try:
        # Validate the state parameter to prevent CSRF attacks. Both values must be present:
        # a plain `!=` would accept a callback with no state when the session has none either.
        expected_state = session.pop("oidc_state", None)
        received_state = request.args.get("state")
        if not expected_state or not received_state or not hmac.compare_digest(received_state, expected_state):
            abort(401, "Invalid state")

        # Authorize the access token from the OIDC provider
        token = oauth.authentik.authorize_access_token()

        # Extract the ID token and claims
        id_token = token.get("id_token")
        claims = {}
        try:
            # Authlib stores parsed claims at token['userinfo'] or use userinfo() call
            claims = token.get("userinfo") or oauth.authentik.parse_id_token(token)
        except Exception:
            try:
                claims = oauth.authentik.userinfo(token=token)
            except Exception:
                claims = {}

        # Validate the nonce value to prevent replay attacks (both sides must be present, as above)
        expected_nonce = session.pop("oidc_nonce", None)
        received_nonce = claims.get("nonce")
        if (
            not expected_nonce
            or not isinstance(received_nonce, str)
            or not received_nonce
            or not hmac.compare_digest(received_nonce, expected_nonce)
        ):
            abort(401, "Invalid nonce")

        # Verify the ID token signature and claims
        public_key = config.get("oidc", "public_key", fallback=None)
        if public_key:
            try:
                claims = jwt.decode(id_token, key=public_key)
                # Validate signature, expiration, audience, etc.
                claims.validate()
            except Exception as e:
                logger.error(f"ID token validation error: {e}")
                return abort(401)

        # Validate the audience (aud) claim to ensure the token is intended for this application
        aud = claims.get("aud")
        aud_valid = False
        if isinstance(aud, list):
            aud_valid = oidc_client_id in aud
        else:
            aud_valid = aud == oidc_client_id
        if not aud_valid:
            logger.error(f"Invalid audience: {aud}")
            abort(401, "Invalid audience")

        # Validate issuer (iss) matches configured issuer
        iss = claims.get("iss")
        if iss and oidc_issuer and iss.rstrip("/") != oidc_issuer.rstrip("/"):
            logger.error(f"Invalid issuer: {iss}")
            abort(401, "Invalid issuer")

        # Validate the expiration time (exp) claim to ensure the token is still valid
        # Expiration and not-before with small clock skew allowance
        leeway = 60  # seconds
        now_utc = datetime.now(timezone.utc)
        exp = claims.get("exp")
        if exp:
            expiration_time = datetime.fromtimestamp(exp, tz=timezone.utc)
            if expiration_time + timedelta(seconds=leeway) < now_utc:
                logger.error("ID token has expired")
                abort(401, "Token has expired")
        nbf = claims.get("nbf")
        if nbf:
            not_before = datetime.fromtimestamp(nbf, tz=timezone.utc)
            if not_before - timedelta(seconds=leeway) > now_utc:
                logger.error("ID token not yet valid")
                abort(401, "Token not yet valid")

        # Reset the session to prevent session fixation attacks
        session.clear()

        # Extract user information from the claims
        user = claims.get("email") or claims.get("preferred_username") or claims.get("name") or "oidc-user"
        groups = claims.get("groups") or claims.get("roles") or []
        if isinstance(groups, str):
            groups = [g.strip() for g in groups.split(",") if g.strip()]

        # Validate groups if they are defined in the configuration
        if oidc_admin_group or oidc_user_group:
            if not groups:
                logger.error("No groups found in ID token")
                abort(403, "Access denied: No groups found")

            # Check if the user is in the admin group
            is_admin = oidc_admin_group in groups if oidc_admin_group else False

            # Check if the user is in the allowed user group
            is_user_allowed = oidc_user_group in groups if oidc_user_group else True

            if not is_user_allowed:
                logger.error(f"User {user} is not in the allowed group")
                abort(403, "Access denied: User not in allowed group")
        else:
            # If no groups are defined in the config, allow access based on OIDC provider
            is_admin = False
            is_user_allowed = True

        # Store OIDC session information
        session["oidc_authenticated"] = True
        session["oidc_user"] = user
        session["oidc_groups"] = groups
        session["oidc_exp"] = claims.get("exp")  # Store token expiration time

        # If the user is an admin, set the admin flags in the session.
        if is_admin:
            session["admin_authenticated"] = True
            session["admin_login_time"] = get_current_time().isoformat()
            session["admin_user"] = user
            session["admin_csrf_token"] = secrets.token_hex(32)
            session["admin_password_stamp"] = _admin_password_stamp()

        # All users are redirected to the home page after login.
        return redirect(url_for("index"))
    except werkzeug.exceptions.HTTPException:
        # abort(401/403) raised above is the intended response; without this the generic handler
        # below caught it and turned every group denial (403) into a 401.
        raise
    except Exception as e:
        logger.error(f"OIDC callback error: {e}")
        return abort(401)


_warned_secure_cookie_over_http = False


def _warn_if_secure_cookie_over_http():
    """Log, once per process, that a login arrived over plain HTTP while the session cookie is Secure.

    Browsers refuse to store a Secure cookie received over HTTP (outside localhost), so the login
    looks successful here but the dashboard keeps returning to the login page. Without this line
    nothing on the server hints at why.
    """
    global _warned_secure_cookie_over_http
    if _warned_secure_cookie_over_http or not app.config.get("SESSION_COOKIE_SECURE") or request.is_secure:
        return
    _warned_secure_cookie_over_http = True
    logger.warning(
        "Admin login over plain HTTP while SESSION_COOKIE_SECURE=true: browsers do not store Secure cookies "
        "over HTTP, so the admin dashboard will keep returning to the login page. Serve DoorOpener over HTTPS, "
        "make sure your reverse proxy sends X-Forwarded-Proto: https, or set SESSION_COOKIE_SECURE=false on a "
        "trusted network."
    )


@app.route("/admin/auth", methods=["POST"])
def admin_auth():
    """Authenticate admin password with progressive delays and temporary blocking.
    Works like open_door, but with its own counters (see _admin_key).
    """
    data = _json_object(silent=False)
    password = _string_field(data, "password", "").strip()
    remember_me = _bool_field(data, "remember_me", False)

    # Identify client/session for throttling
    primary_ip, session_id, identifier = get_client_identifier()
    session_key, ip_key = _admin_key(session_id), _admin_key(identifier)

    # Check if this session is currently blocked
    now = get_current_time()
    session_block = _active_block(session_blocked_until, session_key, now)
    if session_block:
        remaining = (session_block - now).total_seconds()
        log_attempt(
            "ADMIN_SESSION_BLOCKED",
            f"Admin auth blocked for {int(remaining)}s",
            user="ADMIN",  # role indicator, not a username
            primary_ip=primary_ip,
            session_id=session_id,
            now=now,
        )
        return (
            jsonify(
                {
                    "status": "error",
                    "message": "Too many failed attempts. Please try later.",
                }
            ),
            429,
        )

    # Check if this IP is currently blocked (catches multi-session brute force)
    ip_block = _active_block(ip_blocked_until, ip_key, now)
    if ip_block:
        remaining = (ip_block - now).total_seconds()
        log_attempt(
            "ADMIN_IP_BLOCKED",
            f"Admin auth IP-blocked for {int(remaining)}s",
            user="ADMIN",  # role indicator, not a username
            primary_ip=primary_ip,
            session_id=session_id,
            now=now,
        )
        return (
            jsonify(
                {
                    "status": "error",
                    "message": "Too many failed attempts. Please try later.",
                }
            ),
            429,
        )

    if verify_admin_password(password):
        # Success: clear counters for this session and IP
        _forget_client(ip_key)
        _forget_client(session_key)

        session["admin_authenticated"] = True
        session["admin_login_time"] = now.isoformat()
        session["admin_csrf_token"] = secrets.token_hex(32)
        session["admin_password_stamp"] = _admin_password_stamp()
        _warn_if_secure_cookie_over_http()

        # Set session to be permanent if remember_me is checked
        if remember_me:
            # Cookie lifetime comes from PERMANENT_SESSION_LIFETIME; the server-side cap is
            # ADMIN_REMEMBER_MAX_AGE (see _admin_session_valid).
            session.permanent = True
        else:
            session.permanent = False
            # Session expires when browser closes

        attempt_logger.info(
            json.dumps(
                {
                    "timestamp": now.isoformat(),
                    "ip": primary_ip,
                    "session": session_id[:8],
                    "user": "ADMIN",
                    "status": "ADMIN_SUCCESS",
                    "details": "Admin login",
                }
            )
        )
        return jsonify({"status": "success"})
    else:
        # Failure: increment session and IP counters
        record_client_failure(ip_key, session_key)
        record_global_failure(primary_ip, session_id, now)

        # The IP goes first: both limits are the same here, so a session block alone would leave the
        # IP's count at its limit, and one typo after the lockout would start the next one.
        if ip_failed_attempts[ip_key] >= SESSION_MAX_ATTEMPTS:
            duration = next_block_duration(ip_key)
            ip_blocked_until[ip_key] = now + duration
            ip_failed_attempts[ip_key] = 0
            session_failed_attempts[session_key] = 0
            details = f"Invalid admin password. IP blocked for {_minutes(duration)} minutes"
        elif session_failed_attempts[session_key] >= SESSION_MAX_ATTEMPTS:
            duration = next_block_duration(session_key)
            session_blocked_until[session_key] = now + duration
            session_failed_attempts[session_key] = 0
            details = f"Invalid admin password. Session blocked for {_minutes(duration)} minutes"
        else:
            details = "Invalid admin password"

        attempt_logger.info(
            json.dumps(
                {
                    "timestamp": now.isoformat(),
                    "ip": primary_ip,
                    "session": session_id[:8],
                    "user": "ADMIN",
                    "status": "ADMIN_FAILURE",
                    "details": details,
                }
            )
        )
        return jsonify({"status": "error", "message": "Invalid admin password"}), 403


@app.route("/admin/check-auth", methods=["GET"])
def admin_check_auth():
    """Check if admin is currently authenticated"""
    if _admin_session_valid():
        login_time = session.get("admin_login_time")
        csrf_token = session.get("admin_csrf_token")
        return jsonify({"authenticated": True, "login_time": login_time, "csrf_token": csrf_token})
    else:
        return jsonify({"authenticated": False})


@app.route("/admin/logout", methods=["POST"])
def admin_logout():
    """Logout admin user"""
    if not _check_admin_csrf():
        return jsonify({"error": "Invalid CSRF token"}), 403
    _revoke_admin_session()
    _clear_admin_session()
    session.permanent = False
    return jsonify({"status": "success", "message": "Logged out successfully"})


@app.route("/admin/notice", methods=["GET"])
def admin_notice_get():
    """Return the current public notice (no auth required — displayed on keypad page)."""
    notice = config.get("server", "notice", fallback="").strip()
    return jsonify({"notice": notice})


@app.route("/admin/notice", methods=["POST"])
def admin_notice_set():
    """Set or clear the public notice. Requires admin auth."""
    if not _require_admin_authenticated():
        return jsonify({"error": "Unauthorized"}), 401
    if not _check_admin_csrf():
        return jsonify({"error": "Invalid CSRF token"}), 403
    data = _json_object()
    notice = _string_field(data, "notice", "").strip()
    try:
        set_config_option_and_save("server", "notice", notice or None)
    except OSError as e:
        logger.error(f"Failed to save config: {e}")
        return jsonify({"error": "Could not save config"}), 500
    if notice:
        shown = notice if len(notice) <= 80 else notice[:77] + "..."
        log_admin_action(f"Public notice set: {shown}")
    else:
        log_admin_action("Public notice cleared")
    return jsonify({"status": "ok", "notice": notice})


@app.route("/admin/test-mode", methods=["GET"])
def admin_test_mode_get():
    """Return current test_mode state. Requires admin auth."""
    if not _require_admin_authenticated():
        return jsonify({"error": "Unauthorized"}), 401
    return jsonify({"test_mode": test_mode})


@app.route("/admin/test-mode", methods=["POST"])
def admin_test_mode_set():
    """Enable or disable test_mode. Requires admin auth."""
    global test_mode
    if not _require_admin_authenticated():
        return jsonify({"error": "Unauthorized"}), 401
    if not _check_admin_csrf():
        return jsonify({"error": "Invalid CSRF token"}), 403
    new_value = _bool_field(_json_object(), "enabled")
    if new_value is None:
        return jsonify({"error": "Missing 'enabled' field"}), 400
    try:
        set_config_option_and_save("server", "test_mode", "true" if new_value else "false")
    except OSError as e:
        logger.error(f"Failed to save config: {e}")
        return jsonify({"error": "Could not save config"}), 500
    test_mode = new_value
    if test_mode:
        logger.warning("TEST MODE ENABLED via admin panel — the door will NOT open.")
        log_admin_action("Test mode turned on: the door will not open")
    else:
        logger.info("Test mode disabled via admin panel.")
        log_admin_action("Test mode turned off: the door opens again")
    return jsonify({"status": "ok", "test_mode": test_mode})


@app.route("/admin/background", methods=["GET"])
def admin_background_get():
    """Return whether a custom background is currently set. Requires admin auth."""
    if not _require_admin_authenticated():
        return jsonify({"error": "Unauthorized"}), 401
    return jsonify({"custom": _custom_background() is not None})


@app.route("/admin/background", methods=["POST"])
def admin_background_upload():
    """Upload a new background image. Requires admin auth."""
    if not _require_admin_authenticated():
        return jsonify({"error": "Unauthorized"}), 401
    if not _check_admin_csrf():
        return jsonify({"error": "Invalid CSRF token"}), 403

    if "file" not in request.files:
        return jsonify({"error": "No file provided"}), 400
    f = request.files["file"]
    if not f.filename:
        return jsonify({"error": "No file selected"}), 400

    # Read the file data
    data = f.read(MAX_BACKGROUND_SIZE + 1)
    if len(data) > MAX_BACKGROUND_SIZE:
        return jsonify({"error": "File too large (max 10 MB)"}), 413

    # Validate it's actually an image using magic-byte detection
    kind = filetype.guess(data)
    if kind is None or kind.extension not in ALLOWED_IMAGE_TYPES:
        return jsonify({"error": "Invalid image type. Allowed: JPEG, PNG, GIF, WebP"}), 415
    img_type = kind.extension

    # Write atomically (temp file + rename in the same directory), then drop any older upload of
    # another type so the newest image is the only one.
    target = os.path.join(BACKGROUND_DIR, f"{CUSTOM_BACKGROUND_STEM}.{img_type}")
    try:
        os.makedirs(BACKGROUND_DIR, exist_ok=True)
        fd, tmp_path = tempfile.mkstemp(dir=BACKGROUND_DIR, suffix=".tmp")
        try:
            with os.fdopen(fd, "wb") as tmp:
                tmp.write(data)
            os.replace(tmp_path, target)
        except Exception:
            os.unlink(tmp_path)
            raise
        _remove_custom_backgrounds(keep=target)
    except OSError as e:
        logger.error(f"Failed to save background image in {BACKGROUND_DIR}: {e}")
        return jsonify({"error": "Could not save background"}), 500

    logger.info(f"Background image updated by admin ({len(data)} bytes, type={img_type})")
    log_admin_action(f"Background image replaced ({img_type}, {len(data) // 1024} KB)")
    return jsonify({"status": "ok"})


@app.route("/admin/background", methods=["DELETE"])
def admin_background_reset():
    """Reset the background image to the bundled default. Requires admin auth."""
    if not _require_admin_authenticated():
        return jsonify({"error": "Unauthorized"}), 401
    if not _check_admin_csrf():
        return jsonify({"error": "Invalid CSRF token"}), 403

    try:
        _remove_custom_backgrounds()
    except OSError as e:
        logger.error(f"Failed to remove custom background in {BACKGROUND_DIR}: {e}")
        return jsonify({"error": "Could not restore default"}), 500

    logger.info("Background image reset to default by admin")
    log_admin_action("Background image reset to the default")
    return jsonify({"status": "ok"})


@app.route("/report-problem", methods=["POST"])
def report_problem():
    """Send a problem report to the admin via Pushbullet."""
    if not pushbullet_token:
        return jsonify({"error": "Notifications not configured"}), 503

    message = _string_field(_json_object(), "message", "").strip()
    if not message:
        return jsonify({"error": "Message is required"}), 400
    if len(message) > 500:
        return jsonify({"error": "Message too long (max 500 characters)"}), 400

    ip = request.remote_addr or "unknown"
    client_key = rate_limit_key(ip)
    now = get_current_time()
    cutoff = now - REPORT_WINDOW
    _report_timestamps[client_key] = [t for t in _report_timestamps[client_key] if t > cutoff]
    if len(_report_timestamps[client_key]) >= REPORT_LIMIT:
        return jsonify({"error": "Too many reports — please wait before sending another"}), 429
    _report_timestamps[client_key].append(now)

    try:
        resp = requests.post(
            "https://api.pushbullet.com/v2/pushes",
            headers={"Access-Token": pushbullet_token, "Content-Type": "application/json"},
            json={"type": "note", "title": "DoorOpener: Problem Report", "body": message},
            timeout=8,
        )
        resp.raise_for_status()
    except requests.RequestException as e:
        logger.error(f"Pushbullet report failed: {e}")
        return jsonify({"error": "Failed to send notification"}), 502

    logger.info(f"Problem report sent from {ip}: {message[:80]}")
    return jsonify({"status": "ok"})


def _oidc_session_expired():
    """True if the SSO login in this session is past its expiry, or has none recorded."""
    oidc_exp = session.get("oidc_exp")
    return not oidc_exp or oidc_exp < time.time()


@app.route("/auth/status")
def auth_status():
    """Return current authentication status and OIDC capability flags for UI."""
    enabled = bool(oauth)
    # Same expiry rule as /open-door, so the page never offers an SSO open that would be refused
    authenticated = enabled and bool(session.get("oidc_authenticated")) and not _oidc_session_expired()
    return jsonify(
        {
            "oidc_enabled": enabled,
            "oidc_authenticated": authenticated,
            "user": session.get("oidc_user") if authenticated else None,
            "groups": session.get("oidc_groups", []) if authenticated else [],
            "require_pin_for_oidc": require_pin_for_oidc,
        }
    )


def _log_files():
    """The audit log and its rotated copies that exist, oldest first."""
    rotated = [f"{log_path}.{n}" for n in range(_attempt_handler.backupCount, 0, -1)]
    current = [log_path] if os.path.exists(log_path) else []
    return [path for path in rotated if os.path.isfile(path)] + current


def _load_log_entries():
    """Parsed and classified audit-log entries, oldest first, including the rotated files (see
    log_events.py). Empty if there is no log yet."""
    lines = []
    # Under the handler lock, so a rotation halfway through can't skip or repeat a file.
    _attempt_handler.acquire()
    try:
        for path in _log_files():
            try:
                with open(path, "r", encoding="utf-8") as f:
                    lines += f.readlines()
            except OSError as e:
                logger.error(f"Error reading log file: {e}")
    finally:
        _attempt_handler.release()
    return read_entries(lines)


# Most rows sent at once. Statistics use all entries.
MAX_LOG_ROWS = 5000

# Sort orders for a page of log entries: (sort key, newest first). "user" and "status" keep the newest
# entry of each user or event first.
_LOG_SORTS = {
    "time": (None, True),
    "time_asc": (None, False),
    "user": (lambda e: str(e.get("user") or "").lower(), True),
    "status": (lambda e: str(e.get("label") or e.get("status") or "").lower(), True),
}


def _log_page(entries, args):
    """The page of log entries that the dashboard asks for with ?limit=, plus what its filters need."""
    try:
        limit = int(args["limit"])
        offset = int(args.get("offset", 0))
    except ValueError:
        return None
    sort = args.get("sort", "time")
    if not 1 <= limit <= MAX_LOG_ROWS or offset < 0 or sort not in _LOG_SORTS:
        return None

    counts = {}
    for e in entries:
        counts[e.get("category")] = counts.get(e.get("category"), 0) + 1
    users = sorted({str(e["user"]) for e in entries if e.get("user")})

    category, user = args.get("category"), args.get("user")
    rows = [
        e
        for e in entries
        if (not category or e.get("category") == category) and (not user or str(e.get("user")) == user)
    ]
    key, newest_first = _LOG_SORTS[sort]
    rows.sort(key=lambda e: str(e.get("timestamp") or ""), reverse=newest_first)
    if key:
        rows.sort(key=key)
    if offset >= len(rows):  # the log got shorter: show the last page instead of nothing
        offset = max(0, (len(rows) - 1) // limit * limit)
    return {
        "logs": rows[offset : offset + limit],
        "offset": offset,
        "total": len(rows),
        "all": len(entries),
        "counts": counts,
        "users": users,
    }


@app.route("/admin/logs")
def admin_logs():
    """Audit-log entries for the admin dashboard, each with its category, label and severity.

    With ?limit= one filtered and sorted page (offset, category, user, sort); without it the newest
    entries, oldest first.
    """
    if not _require_admin_authenticated():
        return jsonify({"error": "Authentication required"}), 401
    try:
        entries = _load_log_entries()
        if "limit" not in request.args:
            return jsonify({"logs": entries[-MAX_LOG_ROWS:]})
        page = _log_page(entries, request.args)
        if page is None:
            return jsonify({"error": "Invalid page, limit or sort"}), 400
        return jsonify(page)
    except Exception as e:
        logger.error(f"Exception in admin_logs: {e}")
        return jsonify({"error": "Failed to load logs"}), 500


@app.route("/admin/stats")
def admin_stats():
    """Dashboard statistics computed from the audit log (door usage, security, admin, system)."""
    if not _require_admin_authenticated():
        return jsonify({"error": "Authentication required"}), 401
    try:
        return jsonify(compute_stats(_load_log_entries(), get_current_time()))
    except Exception as e:
        logger.error(f"Exception in admin_stats: {e}")
        return jsonify({"error": "Failed to compute statistics"}), 500


def _drop_test_entries(path):
    """Rewrite one log file without its TEST MODE entries. Returns (removed, kept). The caller holds
    the handler lock."""
    with open(path, "r", encoding="utf-8") as f:
        lines = f.readlines()
    filtered = []
    for line in lines:
        try:
            json_start = line.find("{")
            obj = json.loads(line[json_start:] if json_start != -1 else line)
            if "TEST MODE" in str(obj.get("details", "")):
                continue
        except Exception:  # nosec B110 - keep a line we can't parse
            pass
        filtered.append(line)
    removed = len(lines) - len(filtered)
    if removed:
        fd, tmp_path = tempfile.mkstemp(prefix="log.", suffix=".tmp", dir=os.path.dirname(path) or None)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as tmp:
                tmp.writelines(filtered)
            os.replace(tmp_path, path)
        except Exception:
            os.unlink(tmp_path)
            raise
    return removed, len(filtered)


@app.route("/admin/logs/clear", methods=["POST"])
def admin_logs_clear():
    """Clear logs: either all, or only remove test-mode entries.

    Body: {"mode": "all" | "test_only"}
    """
    if not _require_admin_authenticated():
        return jsonify({"error": "Authentication required"}), 401
    if not _check_admin_csrf():
        return jsonify({"error": "Invalid CSRF token"}), 403

    mode = (_string_field(_json_object(), "mode") or "all").lower()

    try:
        removed = 0
        kept = 0
        if mode == "all":
            # Truncate in place under the handler lock. The handler's stream is O_APPEND, so its
            # next write lands at the new end of file. Rotated copies are deleted.
            _attempt_handler.acquire()
            try:
                for path in _log_files():
                    if path != log_path:
                        os.remove(path)
                with open(log_path, "w", encoding="utf-8"):
                    pass
            except FileNotFoundError:
                # Nothing to clear
                pass
            finally:
                _attempt_handler.release()
        elif mode == "test_only":
            # Hold the handler lock for the whole read -> filter -> swap. Locking only the swap
            # would let an audit entry written after the read but before the swap be dropped.
            # After the swap, close the handler's stream: it still points at the old (now
            # unlinked) inode, so without that every later entry silently disappears. The next
            # emit() reopens log_path.
            _attempt_handler.acquire()
            try:
                for path in _log_files():
                    file_removed, file_kept = _drop_test_entries(path)
                    removed += file_removed
                    kept += file_kept
                if _attempt_handler.stream:
                    _attempt_handler.stream.close()
                    _attempt_handler.stream = None
            finally:
                _attempt_handler.release()
        else:
            return jsonify({"error": "Invalid mode"}), 400

        attempt_logger.info(
            json.dumps(
                {
                    "timestamp": get_current_time().isoformat(),
                    "ip": get_client_identifier()[0],
                    "user": "ADMIN",
                    "status": "ADMIN_LOGS_CLEAR",
                    "details": f"mode={mode}, removed={removed}, kept={kept}",
                }
            )
        )
        return jsonify({"status": "ok", "mode": mode, "removed": removed, "kept": kept})
    except Exception as e:
        logger.error(f"Exception in admin_logs_clear: {e}")
        return jsonify({"error": "Failed to clear logs"}), 500


# --- Admin: User Management Endpoints ---


# Admin sessions live in signed cookies, so clearing the browser's copy on logout does not stop another
# copy of the cookie. Logged-out sessions are therefore remembered (as a hash of their random CSRF
# token, which is unique per login) until they would have expired anyway. Kept in the log directory,
# the one place that is writable and survives container updates, so a restart doesn't revive them.
REVOKED_SESSIONS_PATH = os.path.join(log_dir, "revoked_admin_sessions.json")
_revoked_lock = threading.Lock()


def _load_revoked_sessions() -> dict:
    try:
        with open(REVOKED_SESSIONS_PATH, "r", encoding="utf-8") as f:
            return {str(k): float(v) for k, v in json.load(f).items()}
    except FileNotFoundError:
        return {}
    except Exception as e:
        logger.error(f"Could not read {REVOKED_SESSIONS_PATH}; earlier logouts are forgotten: {e}")
        return {}


_revoked_admin_sessions = _load_revoked_sessions()  # token hash -> epoch seconds after which to forget it


def _session_fingerprint():
    token = session.get("admin_csrf_token")
    return hashlib.sha256(token.encode("utf-8")).hexdigest() if token else None


def _revoke_admin_session():
    """Make every copy of the visitor's admin cookie invalid, not just the one in this browser."""
    fingerprint = _session_fingerprint()
    if not fingerprint or not session.get("admin_authenticated"):
        return
    now = time.time()
    with _revoked_lock:
        for key in [k for k, until in _revoked_admin_sessions.items() if until < now]:
            del _revoked_admin_sessions[key]
        max_age = max(ADMIN_SESSION_MAX_AGE, ADMIN_REMEMBER_MAX_AGE)
        _revoked_admin_sessions[fingerprint] = now + max_age.total_seconds() + 60
        try:
            atomic_write_text(REVOKED_SESSIONS_PATH, json.dumps(_revoked_admin_sessions), backup_dir=log_dir)
        except OSError as e:
            logger.error(f"Could not save the admin logout; it only holds until the next restart: {e}")


def _clear_admin_session():
    for key in ("admin_authenticated", "admin_login_time", "admin_csrf_token", "admin_user", "admin_password_stamp"):
        session.pop(key, None)


def _admin_session_valid() -> bool:
    """True if the visitor holds an admin session that has not outlived its maximum age.

    The age is measured from the server-recorded login time: ADMIN_SESSION_MAX_AGE normally,
    ADMIN_REMEMBER_MAX_AGE for a "remember me" login. A session with a missing, unparsable or
    future-dated login time is treated as expired, and an expired one is cleared. So is a session
    started under a different admin password, or one from before sessions recorded that.
    """
    if not session.get("admin_authenticated"):
        return False
    if not hmac.compare_digest(session.get("admin_password_stamp", ""), _admin_password_stamp()):
        _clear_admin_session()
        return False
    if _session_fingerprint() in _revoked_admin_sessions:
        _clear_admin_session()
        return False
    try:
        logged_in = datetime.fromisoformat(session.get("admin_login_time"))
        if logged_in.tzinfo is None:
            logged_in = logged_in.replace(tzinfo=timezone.utc)
    except (TypeError, ValueError):
        _clear_admin_session()
        return False
    age = get_current_time() - logged_in
    max_age = ADMIN_REMEMBER_MAX_AGE if session.permanent else ADMIN_SESSION_MAX_AGE
    if age > max_age or age < -timedelta(minutes=1):
        _clear_admin_session()
        return False
    return True


def _require_admin_authenticated():
    return _admin_session_valid()


def _check_admin_csrf():
    """Validate X-CSRF-Token header for mutating admin requests."""
    token = request.headers.get("X-CSRF-Token", "")
    stored = session.get("admin_csrf_token", "")
    if not stored or not token:
        return False
    return hmac.compare_digest(token, stored)


@app.route("/admin/users", methods=["GET"])
def admin_users_list():
    if not _require_admin_authenticated():
        return jsonify({"error": "Authentication required"}), 401
    try:
        # Build combined view: config pins (read-only) + store users (editable)
        store_users = users_store.list_users(include_pins=False).get("users", [])
        store_names = {u["username"] for u in store_users}
        config_only = []
        for name in sorted(user_pins.keys()):
            if name in store_names:
                continue
            config_only.append(
                {
                    "username": name,
                    "active": True,
                    "created_at": None,
                    "updated_at": None,
                    "last_used_at": None,
                    "source": "config",
                    "can_edit": False,
                }
            )
        # Mark store users as editable
        for u in store_users:
            u["source"] = "store"
            u["can_edit"] = True
        return jsonify({"users": store_users + config_only})
    except Exception as e:
        logger.error(f"Error listing users: {e}")
        return jsonify({"error": "Failed to list users"}), 500


@app.route("/admin/users", methods=["POST"])
def admin_users_create():
    if not _require_admin_authenticated():
        return jsonify({"error": "Authentication required"}), 401
    if not _check_admin_csrf():
        return jsonify({"error": "Invalid CSRF token"}), 403
    body = _json_object()
    username = _string_field(body, "username")
    pin = _string_field(body, "pin")
    active = _bool_field(body, "active", True)
    try:
        if not username or not pin:
            return jsonify({"error": "username and pin are required"}), 400
        if username in user_pins:
            return (
                jsonify({"error": "User exists in config and cannot be edited via UI"}),
                409,
            )
        # Duplicate PIN check across config pins and store users
        if any(cfg_pin == pin for cfg_pin in user_pins.values()):
            return jsonify({"error": "PIN already in use by another user"}), 409
        if users_store.pin_exists(pin):
            return jsonify({"error": "PIN already in use by another user"}), 409
        users_store.create_user(username, pin, active)
        attempt_logger.info(
            json.dumps(
                {
                    "timestamp": get_current_time().isoformat(),
                    "ip": get_client_identifier()[0],
                    "user": "ADMIN",
                    "status": "ADMIN_USER_CREATE",
                    "details": f"username={username}",
                }
            )
        )
        return jsonify({"status": "created"}), 201
    except KeyError:
        return jsonify({"error": "User already exists"}), 409
    except ValueError as ve:
        logger.warning(f"ValueError creating user '{username}': {ve}")
        return jsonify({"error": "Invalid input"}), 400
    except Exception as e:
        logger.error(f"Error creating user: {e}")
        return jsonify({"error": "Failed to create user"}), 500


PIN_MIN_LENGTH = 4
PIN_MAX_LENGTH = 8
DEFAULT_GENERATED_PIN_LENGTH = 6


def _is_trivial_pin(pin: str) -> bool:
    """True for PINs anyone tries first: all one digit (1111) or a straight run (1234, 8765)."""
    if len(set(pin)) == 1:
        return True
    steps = {int(b) - int(a) for a, b in zip(pin, pin[1:])}
    return steps == {1} or steps == {-1}


def _nth_free_number(taken_sorted, n: int) -> int:
    """The n-th (0-based) non-negative integer that is not in `taken_sorted` (ascending, unique).

    Walks the sorted taken values once: every taken value at or below the running candidate pushes
    the candidate up by one. Exact and uniform over the free numbers, and cost grows with the
    number of taken PINs, not with the size of the PIN space.
    """
    for t in taken_sorted:
        if t <= n:
            n += 1
        else:
            break
    return n


def _free_numbers(taken_sorted, upper: int):
    """Yield every integer in [0, upper) that is not in `taken_sorted`, in order."""
    previous = -1
    for t in (*taken_sorted, upper):
        yield from range(previous + 1, t)
        previous = t


def generate_unused_pin(length: int, taken) -> "str | None":
    """A random PIN of `length` digits that is not in `taken` and not trivially guessable.

    Uses `secrets` (a PIN is a credential) and is uniform over the PINs that are actually free, at
    any length. Returns None only when every free PIN is a trivial one, i.e. the space is full.
    """
    if not PIN_MIN_LENGTH <= length <= PIN_MAX_LENGTH:
        raise ValueError("invalid PIN length")
    space = 10**length
    taken_sorted = sorted({int(t) for t in taken if len(t) == length and t.isascii() and t.isdigit()})
    free = space - len(taken_sorted)
    if free <= 0:
        return None
    for _ in range(200):
        pin = f"{_nth_free_number(taken_sorted, secrets.randbelow(free)):0{length}d}"
        if not _is_trivial_pin(pin):
            return pin
    # 200 draws all landed on trivial PINs: only plausible when the few PINs left are trivial ones.
    # List what is left (cheap in that situation) and pick a non-trivial one if there is any.
    candidates = []
    for n in _free_numbers(taken_sorted, space):
        pin = f"{n:0{length}d}"
        if not _is_trivial_pin(pin):
            candidates.append(pin)
            if len(candidates) >= 1000:
                break
    return secrets.choice(candidates) if candidates else None


@app.route("/admin/generate-pin", methods=["GET"])
def admin_generate_pin():
    """Return a random PIN that no user has, for the admin's add-user form. Requires admin auth.

    "In use" means the same as the duplicate check on create: PINs in config.ini and PINs of every
    store user, including disabled ones. Nothing is reserved; create still re-checks for duplicates.
    """
    if not _require_admin_authenticated():
        return jsonify({"error": "Authentication required"}), 401
    try:
        length = int(request.args.get("length", DEFAULT_GENERATED_PIN_LENGTH))
    except ValueError:
        length = 0
    if not PIN_MIN_LENGTH <= length <= PIN_MAX_LENGTH:
        return jsonify({"error": f"length must be {PIN_MIN_LENGTH}-{PIN_MAX_LENGTH}"}), 400
    try:
        taken = set(user_pins.values()) | users_store.all_pins()
    except Exception as e:  # unreadable store: we can't promise the PIN is unused, so don't offer one
        logger.error(f"Error reading PINs for generation: {e}")
        return jsonify({"error": "Could not check existing PINs"}), 500
    pin = generate_unused_pin(length, taken)
    if pin is None:
        return jsonify({"error": "No unused PIN of that length is left"}), 409
    return jsonify({"pin": pin, "length": length})


@app.route("/admin/users/<username>", methods=["PUT"])
def admin_users_update(username: str):
    if not _require_admin_authenticated():
        return jsonify({"error": "Authentication required"}), 401
    if not _check_admin_csrf():
        return jsonify({"error": "Invalid CSRF token"}), 403
    body = _json_object()
    pin = _string_field(body, "pin")
    active = _bool_field(body, "active")
    try:
        # A migrated user whose [pins] entry could not be removed is in both; the store wins.
        if username in user_pins and not users_store.user_exists(username):
            return jsonify({"error": "Config-defined users cannot be edited via UI"}), 409
        if pin is not None:
            if any(cfg_pin == pin for cfg_user, cfg_pin in user_pins.items() if cfg_user != username):
                return jsonify({"error": "PIN already in use by another user"}), 409
            if users_store.pin_exists(pin, exclude_username=username):
                return jsonify({"error": "PIN already in use by another user"}), 409
        users_store.update_user(username, pin=pin, active=active)
        attempt_logger.info(
            json.dumps(
                {
                    "timestamp": get_current_time().isoformat(),
                    "ip": get_client_identifier()[0],
                    "user": "ADMIN",
                    "status": "ADMIN_USER_UPDATE",
                    "details": f"username={username}",
                }
            )
        )
        return jsonify({"status": "updated"}), 200
    except KeyError:
        return jsonify({"error": "User not found"}), 404
    except ValueError as ve:
        logger.warning(f"ValueError updating user '{username}': {ve}")
        return jsonify({"error": "Invalid input"}), 400
    except Exception as e:
        logger.error(f"Error updating user: {e}")
        return jsonify({"error": "Failed to update user"}), 500


@app.route("/admin/users/<username>", methods=["DELETE"])
def admin_users_delete(username: str):
    if not _require_admin_authenticated():
        return jsonify({"error": "Authentication required"}), 401
    if not _check_admin_csrf():
        return jsonify({"error": "Invalid CSRF token"}), 403
    try:
        if username in user_pins:
            if not users_store.user_exists(username):
                return jsonify({"error": "Config-defined users cannot be deleted via UI"}), 409
            # Migrated, but still listed in config.ini. Deleting only the store record would bring
            # the old config PIN back to life, so the config entry has to go first.
            if not _remove_config_pin(username):
                return (
                    jsonify(
                        {
                            "error": "This user is still in config.ini, which can't be written. "
                            "Deactivate the user instead, or make config.ini writable"
                        }
                    ),
                    409,
                )
        users_store.delete_user(username)
        attempt_logger.info(
            json.dumps(
                {
                    "timestamp": get_current_time().isoformat(),
                    "ip": get_client_identifier()[0],
                    "user": "ADMIN",
                    "status": "ADMIN_USER_DELETE",
                    "details": f"username={username}",
                }
            )
        )
        return jsonify({"status": "deleted"}), 200
    except KeyError:
        return jsonify({"error": "User not found"}), 404
    except Exception as e:
        logger.error(f"Error deleting user: {e}")
        return jsonify({"error": "Failed to delete user"}), 500


def _remove_config_pin(username: str) -> bool:
    """Remove a user from config.ini [pins]. False (and nothing changed) if it can't be saved."""
    with _config_lock:
        try:
            if config.has_option("pins", username):
                set_config_option_and_save("pins", username, None)
        except Exception as e:
            logger.warning(f"Failed to remove {username} from config.ini: {e}")
            return False
        user_pins.pop(username, None)
        return True


@app.route("/admin/users/<username>/migrate", methods=["POST"])
def admin_users_migrate(username: str):
    """Migrate a user from config.ini [pins] to the JSON user store.

    Optionally accepts {"pin": "new_pin"} to set a new PIN during migration.
    If no PIN provided, uses the existing PIN from config.ini.
    Config entry remains but is ignored when user exists in JSON store.
    """
    if not _require_admin_authenticated():
        return jsonify({"error": "Authentication required"}), 401
    if not _check_admin_csrf():
        return jsonify({"error": "Invalid CSRF token"}), 403

    # Get existing PIN from config
    existing_pin = user_pins.get(username)
    if not existing_pin:
        return jsonify({"error": "User not found in config"}), 404

    # Parse optional new PIN from request
    new_pin = _string_field(_json_object(), "pin")
    if new_pin is not None:
        if not is_valid_pin(new_pin):
            return jsonify({"error": "PIN must be 4-8 digits"}), 400
        # Same duplicate check as create and update: two users with one PIN can't be told apart.
        try:
            taken = any(p == new_pin for u, p in user_pins.items() if u != username) or users_store.pin_exists(
                new_pin, exclude_username=username
            )
        except Exception as e:
            logger.error(f"Error checking for a duplicate PIN: {e}")
            return jsonify({"error": "Could not check existing PINs"}), 500
        if taken:
            return jsonify({"error": "PIN already in use by another user"}), 409
        pin_to_use = new_pin
    else:
        pin_to_use = existing_pin

    # Validate PIN format
    if not is_valid_pin(pin_to_use):
        return jsonify({"error": "PIN must be 4-8 digits"}), 400

    # Create user in JSON store
    try:
        users_store.create_user(username, pin_to_use, True)

        # Remove from config.ini after successful migration (best effort: the store takes precedence)
        _remove_config_pin(username)

        attempt_logger.info(
            json.dumps(
                {
                    "timestamp": get_current_time().isoformat(),
                    "ip": request.remote_addr or "unknown",
                    "user": "ADMIN",
                    "status": "ADMIN_USER_MIGRATE",
                    "details": f"username={username}",
                }
            )
        )
        return jsonify({"status": "migrated"})
    except Exception as e:
        logger.error(f"Error creating user in store: {e}")
        return jsonify({"error": "Failed to migrate user"}), 500


@app.route("/admin/users/migrate-all", methods=["POST"])
def admin_users_migrate_all():
    """Migrate all config-only users into the JSON store.

    Each user is migrated individually with safe config update and rollback on failure.
    Returns summary of successes and failures.
    """
    if not _require_admin_authenticated():
        return jsonify({"error": "Authentication required"}), 401
    if not _check_admin_csrf():
        return jsonify({"error": "Invalid CSRF token"}), 403
    if not user_pins:
        return jsonify({"migrated": 0, "failed": []}), 200

    migrated = 0
    failed = []
    # Copy list of usernames to avoid mutation during loop
    candidates = list(user_pins.keys())

    for username in candidates:
        existing_pin = user_pins.get(username)
        if not isinstance(existing_pin, str):
            failed.append({"username": username, "error": "invalid_pin"})
            continue
        # Validate format
        if not is_valid_pin(existing_pin):
            failed.append({"username": username, "error": "invalid_format"})
            continue
        # Skip if user already exists in JSON store
        if users_store.user_exists(username):
            continue

        # Create in JSON store
        try:
            users_store.create_user(username, existing_pin, True)

            # Remove from config.ini after successful migration (best effort: the store takes precedence)
            _remove_config_pin(username)

            attempt_logger.info(
                json.dumps(
                    {
                        "timestamp": get_current_time().isoformat(),
                        "ip": request.remote_addr or "unknown",
                        "user": "ADMIN",
                        "status": "ADMIN_USER_MIGRATE",
                        "details": f"username={username}",
                    }
                )
            )
            migrated += 1
        except Exception as e:
            # Log full exception details server-side for later troubleshooting
            logger.error(f"Failed to migrate user {username}: {e}", exc_info=True)
            failed.append(
                {
                    "username": username,
                    "error": "store_write_failed",
                    "detail": "internal_error",
                }
            )

    status = 200 if not failed else 207  # multi-status semantics
    return jsonify({"migrated": migrated, "failed": failed}), status


@app.route("/oidc/logout")
def oidc_logout():
    """Log out locally, then at the OIDC provider when it can be reached."""
    _revoke_admin_session()
    session.clear()
    if not oauth:
        return redirect(url_for("index"))
    try:
        well_known_url = f"{oidc_issuer}/.well-known/openid-configuration"
        response = requests.get(well_known_url, timeout=5)
        if response.status_code == 200:
            logout_url = response.json().get("end_session_endpoint")
            if logout_url:
                return redirect(f"{logout_url}?redirect_uri={url_for('index', _external=True)}")
            logger.error("Logout URL not found in .well-known configuration")
        else:
            logger.error(f"Failed to fetch .well-known configuration: {response.status_code}")
    except Exception as e:
        logger.error(f"Error during OIDC logout: {e}")
    # The local session is gone either way; the keypad page explains that the provider's may not be.
    return redirect(url_for("index", sso_logout="local"))


@app.route("/health", methods=["GET"])
def health():
    """Health check endpoint."""
    return jsonify({"status": "ok"}), 200


if __name__ == "__main__":
    _debug = os.environ.get("FLASK_DEBUG", "false").lower() == "true"
    if _debug:
        logger.warning(
            "FLASK_DEBUG is enabled — the Werkzeug interactive debugger is active. "
            "This allows remote code execution via the browser. NEVER enable in production."
        )
    app.run(
        host="0.0.0.0",  # nosec B104 - intentional; server is designed to listen on all interfaces
        port=server_port,
        debug=_debug,
    )
