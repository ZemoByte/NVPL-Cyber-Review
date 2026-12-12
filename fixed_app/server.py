#!/usr/bin/env python3
"""
NVPL-01 — hardened login reference implementation.

Python standard library only. It demonstrates the fixes described in the report:

  * parameterised SQL queries (no string concatenation)
  * PBKDF2-HMAC-SHA256 password hashing with a random per-user salt
  * generic login / registration responses (no user enumeration)
  * a per-account + per-IP sliding-window soft rate limit (no hard lockout)
  * progressive delay after repeated failures
  * a minimal signed session token in an HttpOnly / SameSite=Strict cookie
  * security headers and a generic error page

Run:
    python3 server.py
Then open:
    http://127.0.0.1:3001

Demo account:
    demo@example.com / CorrectHorseBattery9!

This is a teaching reference, not a production server. In production, put it
behind TLS, set the cookie's Secure flag, use Argon2id (or bcrypt), and store
rate-limit counters in Redis so they are shared across instances.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import html
import json
import os
import secrets
import sqlite3
import threading
import time
from http import HTTPStatus
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

HOST = "127.0.0.1"
PORT = int(os.environ.get("PORT", "3001"))
DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "users.db")
SECRET = os.environ.get("NVPL_SESSION_SECRET", secrets.token_hex(32))
PBKDF2_ITERATIONS = 600_000
SALT_BYTES = 16
DERIVED_KEY_BYTES = 32
SESSION_TTL = 15 * 60  # 15 minutes

# Soft rate limit: 5 failures in 60 seconds per (IP, email), then a short cool-down.
RATE_WINDOW = 60
RATE_MAX = 5

_db_lock = threading.Lock()
_attempts: dict[str, list[float]] = {}
_attempts_lock = threading.Lock()


# --------------------------------------------------------------------------- #
# Storage
# --------------------------------------------------------------------------- #
def hash_password(password: str, salt: bytes | None = None) -> str:
    salt = salt or secrets.token_bytes(SALT_BYTES)
    digest = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt,
        PBKDF2_ITERATIONS,
        dklen=DERIVED_KEY_BYTES,
    )
    return f"pbkdf2_sha256${PBKDF2_ITERATIONS}${salt.hex()}${digest.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        scheme, iters, salt_hex, digest_hex = stored.split("$")
        if scheme != "pbkdf2_sha256":
            return False
        salt = bytes.fromhex(salt_hex)
        expected = bytes.fromhex(digest_hex)
        actual = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, int(iters))
        return hmac.compare_digest(actual, expected)
    except (ValueError, TypeError):
        return False


# Missing user and wrong password must follow the same PBKDF2 path, otherwise
# response time leaks whether an account exists.
DUMMY_HASH = hash_password("this-password-is-never-used")


def init_db() -> None:
    with _db_lock:
        db = sqlite3.connect(DB_PATH)
        try:
            db.execute(
                """
                CREATE TABLE IF NOT EXISTS users (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    email TEXT UNIQUE NOT NULL,
                    password_hash TEXT NOT NULL,
                    role TEXT NOT NULL DEFAULT 'user'
                )
                """
            )
            exists = db.execute(
                "SELECT 1 FROM users WHERE email = ?", ("demo@example.com",)
            ).fetchone()
            if not exists:
                db.execute(
                    "INSERT INTO users (email, password_hash, role) VALUES (?, ?, ?)",
                    ("demo@example.com", hash_password("CorrectHorseBattery9!"), "user"),
                )
            db.commit()
        finally:
            db.close()


def find_user(email: str):
    with _db_lock:
        db = sqlite3.connect(DB_PATH)
        try:
            return db.execute(
                "SELECT id, email, password_hash, role FROM users WHERE email = ?",
                (email,),
            ).fetchone()
        finally:
            db.close()


def create_user(email: str, password: str) -> None:
    with _db_lock:
        db = sqlite3.connect(DB_PATH)
        try:
            db.execute(
                "INSERT INTO users (email, password_hash, role) VALUES (?, ?, 'user')",
                (email, hash_password(password)),
            )
            db.commit()
        except sqlite3.IntegrityError:
            pass  # deliberately silent: the caller always gets a generic answer
        finally:
            db.close()


# --------------------------------------------------------------------------- #
# Rate limiting (soft, sliding window, no permanent lock)
# --------------------------------------------------------------------------- #
def rate_key(ip: str, email: str) -> str:
    return f"{ip}:{email.lower()}"


def rate_count(key: str) -> int:
    now = time.time()
    with _attempts_lock:
        times = [t for t in _attempts.get(key, []) if now - t < RATE_WINDOW]
        _attempts[key] = times
        return len(times)


def record_failure(key: str) -> None:
    with _attempts_lock:
        _attempts.setdefault(key, []).append(time.time())


def clear_failures(key: str) -> None:
    with _attempts_lock:
        _attempts.pop(key, None)


# --------------------------------------------------------------------------- #
# Session token: base64url(payload) + "." + HMAC-SHA256 signature
# --------------------------------------------------------------------------- #
def b64e(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64d(data: str) -> bytes:
    return base64.urlsafe_b64decode(data + "=" * (-len(data) % 4))


def issue_session(user_id: int, email: str, role: str) -> str:
    now = int(time.time())
    payload = {
        "sub": user_id,
        "email": email,
        "role": role,
        "iat": now,
        "exp": now + SESSION_TTL,
        "jti": secrets.token_hex(8),
    }
    body = b64e(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    sig = hmac.new(SECRET.encode("utf-8"), body.encode("ascii"), hashlib.sha256).hexdigest()
    return f"{body}.{sig}"


def read_session(token: str) -> dict | None:
    try:
        body, sig = token.split(".", 1)
        expected = hmac.new(SECRET.encode("utf-8"), body.encode("ascii"), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, expected):
            return None
        payload = json.loads(b64d(body))
        if int(payload.get("exp", 0)) < int(time.time()):
            return None
        return payload
    except (ValueError, TypeError, json.JSONDecodeError):
        return None


# --------------------------------------------------------------------------- #
# HTML
# --------------------------------------------------------------------------- #
STYLE = """
:root{--ink:#152232;--muted:#5d6b7c;--accent:#0f766e;--line:#d9e1ea;--bg:#f4f8f9;--danger:#a51d1d}
*{box-sizing:border-box}
body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;
     font-family:'Segoe UI',system-ui,-apple-system,Arial,sans-serif;background:
     radial-gradient(900px 500px at 10% 0%,#dff3ef 0%,transparent 60%),
     radial-gradient(900px 500px at 100% 100%,#dbeafe 0%,transparent 55%),#f7fafc;color:var(--ink)}
.card{width:min(430px,92vw);background:#fff;border:1px solid var(--line);border-radius:14px;
      box-shadow:0 18px 50px rgba(16,42,67,.12);padding:30px 30px 24px}
.brand{display:flex;align-items:center;gap:10px;margin-bottom:18px}
.mark{width:34px;height:34px;border-radius:9px;background:var(--accent);color:#fff;display:flex;
      align-items:center;justify-content:center;font-weight:700;font-size:16px}
.brand b{font-size:14px;letter-spacing:.2px}.brand span{display:block;font-size:11px;color:var(--muted)}
h1{font-size:22px;margin:0 0 4px}p.sub{color:var(--muted);font-size:12.5px;margin:0 0 20px}
label{display:block;font-size:12px;font-weight:600;margin:13px 0 6px}
input{width:100%;padding:11px 12px;border:1px solid var(--line);border-radius:8px;font-size:14px;outline:none}
input:focus{border-color:var(--accent);box-shadow:0 0 0 3px rgba(15,118,110,.12)}
button{width:100%;margin-top:18px;padding:12px;border:0;border-radius:8px;background:var(--accent);
       color:#fff;font-size:14px;font-weight:600;cursor:pointer}
button:hover{background:#0b5f59}
.msg{margin-top:14px;padding:10px 12px;border-radius:8px;font-size:12.5px;line-height:1.4}
.err{background:#fff1f0;border:1px solid #f3c2bd;color:var(--danger)}
.ok{background:#effcf6;border:1px solid #b7ead2;color:#166534}
.note{margin-top:18px;padding-top:14px;border-top:1px solid var(--line);font-size:11.5px;color:var(--muted);line-height:1.5}
a{color:var(--accent);text-decoration:none;font-weight:600}
.dash{width:min(560px,94vw)}
.dash .card{width:100%}
.kv{display:grid;grid-template-columns:110px 1fr;gap:7px 12px;font-size:13px;margin-top:12px}
.kv div:nth-child(odd){color:var(--muted)}
code{background:#eef3f7;padding:2px 5px;border-radius:4px;font-size:12px}
"""


def page(title: str, body: str) -> bytes:
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{html.escape(title)}</title><style>{STYLE}</style></head>
<body>{body}</body></html>""".encode("utf-8")


def login_page(error: str | None = None, notice: str | None = None) -> bytes:
    msg = ""
    if error:
        msg = f'<div class="msg err">{html.escape(error)}</div>'
    elif notice:
        msg = f'<div class="msg ok">{html.escape(notice)}</div>'
    body = f"""
    <main class="card">
      <div class="brand"><div class="mark">N</div><div><b>NVPL Secure Login</b><span>hardened reference · Juice Shop remediation</span></div></div>
      <h1>Sign in</h1>
      <p class="sub">Parameterised queries · PBKDF2 · soft rate limit · generic errors</p>
      <form method="post" action="/login">
        <label for="email">Email</label>
        <input id="email" name="email" type="email" autocomplete="username" required>
        <label for="password">Password</label>
        <input id="password" name="password" type="password" autocomplete="current-password" required>
        <button type="submit">Log in</button>
      </form>
      {msg}
      <div class="note">
        Demo account: <code>demo@example.com</code> / <code>CorrectHorseBattery9!</code><br>
        Wrong passwords are accepted up to 5 times per minute; the 6th returns HTTP 429 with a short cool-down.
        There is no permanent account lock.
      </div>
    </main>"""
    return page("NVPL Secure Login", body)


def dashboard_page(payload: dict) -> bytes:
    email = html.escape(str(payload.get("email", "")))
    role = html.escape(str(payload.get("role", "")))
    sub = html.escape(str(payload.get("sub", "")))
    body = f"""
    <main class="dash">
      <div class="card">
        <div class="brand"><div class="mark">N</div><div><b>NVPL Secure Login</b><span>authenticated session</span></div></div>
        <h1>Welcome</h1>
        <p class="sub">You are signed in with a minimal, signed, HttpOnly session cookie.</p>
        <div class="kv">
          <div>Email</div><div>{email}</div>
          <div>Role</div><div>{role}</div>
          <div>User ID</div><div>{sub}</div>
        </div>
        <div class="note">
          The session token contains only <code>sub</code>, <code>email</code>, <code>role</code>, <code>iat</code>,
          <code>exp</code> and <code>jti</code>. No password hash is present. The cookie is
          <code>HttpOnly</code>, <code>SameSite=Strict</code> and expires in 15 minutes.
        </div>
        <form method="post" action="/logout"><button type="submit">Log out</button></form>
      </div>
    </main>"""
    return page("Dashboard", body)


def register_page(message: str | None = None) -> bytes:
    msg = f'<div class="msg ok">{html.escape(message)}</div>' if message else ""
    body = f"""
    <main class="card">
      <div class="brand"><div class="mark">N</div><div><b>NVPL Secure Login</b><span>hardened reference</span></div></div>
      <h1>Create account</h1>
      <p class="sub">The response is deliberately generic — it never reveals whether an email exists.</p>
      <form method="post" action="/register">
        <label for="email">Email</label>
        <input id="email" name="email" type="email" autocomplete="username" required>
        <label for="password">Password</label>
        <input id="password" name="password" type="password" autocomplete="new-password" minlength="12" required>
        <button type="submit">Register</button>
      </form>
      {msg}
      <div class="note">Already have an account? <a href="/">Sign in</a></div>
    </main>"""
    return page("Create account", body)


# --------------------------------------------------------------------------- #
# HTTP handler
# --------------------------------------------------------------------------- #
class Handler(BaseHTTPRequestHandler):
    server_version = "NVPLReference/1.0"
    sys_version = ""

    def log_message(self, fmt: str, *args) -> None:  # keep the demo output quiet
        return

    # -- helpers -----------------------------------------------------------
    def security_headers(self) -> None:
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; style-src 'self' 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'",
        )

    def send_page(self, status: int, body: bytes, extra_headers: list[tuple[str, str]] | None = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.security_headers()
        for key, value in extra_headers or []:
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(body)

    def redirect(self, location: str, extra_headers: list[tuple[str, str]] | None = None) -> None:
        self.send_response(HTTPStatus.SEE_OTHER)
        self.send_header("Location", location)
        self.send_header("Content-Length", "0")
        self.security_headers()
        for key, value in extra_headers or []:
            self.send_header(key, value)
        self.end_headers()

    def read_form(self) -> dict[str, str]:
        length = int(self.headers.get("Content-Length", "0") or 0)
        raw = self.rfile.read(length) if length else b""
        data = parse_qs(raw.decode("utf-8", "replace"), keep_blank_values=True)
        return {k: v[0] for k, v in data.items()}

    def client_ip(self) -> str:
        # For a real deployment behind a trusted proxy, parse X-Forwarded-For carefully.
        return self.client_address[0]

    def session_from_cookie(self) -> dict | None:
        raw = self.headers.get("Cookie")
        if not raw:
            return None
        jar = SimpleCookie()
        try:
            jar.load(raw)
        except Exception:
            return None
        morsel = jar.get("session")
        return read_session(morsel.value) if morsel else None

    # -- routes ------------------------------------------------------------
    def do_GET(self) -> None:
        try:
            path = urlparse(self.path).path
            if path in ("/", "/login"):
                self.send_page(HTTPStatus.OK, login_page())
            elif path == "/register":
                self.send_page(HTTPStatus.OK, register_page())
            elif path == "/dashboard":
                payload = self.session_from_cookie()
                if not payload:
                    self.redirect("/")
                    return
                self.send_page(HTTPStatus.OK, dashboard_page(payload))
            elif path == "/logout":
                self.redirect("/", [("Set-Cookie", "session=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict")])
            else:
                self.send_page(HTTPStatus.NOT_FOUND, page("Not found", '<main class="card"><h1>Not found</h1><p class="sub">The requested page does not exist.</p><p><a href="/">Back to login</a></p></main>'))
        except Exception:
            self.send_page(HTTPStatus.INTERNAL_SERVER_ERROR, page("Error", '<main class="card"><h1>Something went wrong</h1><p class="sub">Please try again later.</p></main>'))

    def do_POST(self) -> None:
        try:
            path = urlparse(self.path).path
            if path == "/login":
                self.handle_login()
            elif path == "/register":
                self.handle_register()
            elif path == "/logout":
                self.redirect("/", [("Set-Cookie", "session=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict")])
            else:
                self.send_page(HTTPStatus.NOT_FOUND, page("Not found", '<main class="card"><h1>Not found</h1></main>'))
        except Exception:
            self.send_page(HTTPStatus.INTERNAL_SERVER_ERROR, page("Error", '<main class="card"><h1>Something went wrong</h1><p class="sub">Please try again later.</p></main>'))

    def handle_login(self) -> None:
        form = self.read_form()
        email = (form.get("email") or "").strip().lower()
        password = form.get("password") or ""
        key = rate_key(self.client_ip(), email)

        failures = rate_count(key)
        if failures >= RATE_MAX:
            retry = RATE_WINDOW
            self.send_page(
                HTTPStatus.TOO_MANY_REQUESTS,
                login_page(error="Too many attempts. Please wait a moment and try again."),
                [("Retry-After", str(retry))],
            )
            return

        user = find_user(email)

        # Always run a PBKDF2 verification, even for a missing user, to reduce timing differences.
        stored = user[2] if user else DUMMY_HASH
        password_ok = verify_password(password, stored)
        authenticated = bool(user) and password_ok

        if not authenticated:
            record_failure(key)
            new_count = rate_count(key)
            if new_count >= 3:
                time.sleep(min(2.0, 0.4 * new_count))  # progressive delay, not a hard lock
            self.send_page(
                HTTPStatus.UNAUTHORIZED,
                login_page(error="Invalid email or password."),
            )
            return

        clear_failures(key)
        token = issue_session(user[0], user[1], user[3])
        cookie = (
            f"session={token}; Path=/; Max-Age={SESSION_TTL}; HttpOnly; SameSite=Strict"
            # In production over HTTPS add: Secure
        )
        self.redirect("/dashboard", [("Set-Cookie", cookie)])

    def handle_register(self) -> None:
        form = self.read_form()
        email = (form.get("email") or "").strip().lower()
        password = form.get("password") or ""

        # Demo policy: min 12 characters. In production also check breached-password lists.
        if email and len(password) >= 12:
            create_user(email, password)

        # Always the same response, whether the email existed or not.
        self.send_page(
            HTTPStatus.ACCEPTED,
            register_page("If this email is available, you will receive a verification email."),
        )


def main() -> None:
    init_db()
    server = ThreadingHTTPServer((HOST, PORT), Handler)
    print(f"NVPL hardened reference running on http://{HOST}:{PORT}")
    print("Demo login: demo@example.com / CorrectHorseBattery9!")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
