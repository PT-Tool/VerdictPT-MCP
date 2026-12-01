"""Local auth fixture for the WS-AUTH tests (Phase 2, dry-run rung 2).

An HTTP and an HTTPS server on 127.0.0.1 with ephemeral ports (port 0). The
HTTPS certificate is self-signed and generated with openssl into the caller's
work directory. Nothing leaves the machine. Every credential below is a
test-only value.

Pages:
  GET/POST /login            form login with a CSRF token (STUDENT, CITIZEN, ADMIN)
  GET      /dashboard        needs the session cookie
  GET      /role/admin       needs the ADMIN role (403 otherwise)
  POST     /login (MFA_USER) TOTP second factor at /mfa/verify
  POST     /login (EMAIL_MFA / SMS_MFA / PUSH_MFA)  unsupported second factors
  GET/POST /captcha-login    CAPTCHA challenge page (never a success)
  POST     /idp-login        redirects to another origin (delegated sign-in)
  GET      /basic/secret     HTTP Basic protected (BASIC_USER / BASIC_PASS)
  GET      /leave            302 to a different origin (A4 redirect check)
"""
import base64
import hashlib
import hmac
import http.server
import itertools
import os
import secrets
import shlex
import socketserver
import ssl
import struct
import subprocess
import threading
import time
import urllib.parse
from collections import Counter
from pathlib import Path

# email, password, second factor. Test values only.
ACCOUNTS = {
    "STUDENT": ("student@fixture.test", "stud-pass-1", "form"),
    "CITIZEN": ("citizen@fixture.test", "citz-pass-2", "form"),
    "ADMIN": ("admin@fixture.test", "adm-pass-3", "form"),
    "MFA_USER": ("mfa@fixture.test", "mfa-pass-4", "totp"),
    "EMAIL_MFA": ("emailmfa@fixture.test", "email-pass-5", "email"),
    "SMS_MFA": ("smsmfa@fixture.test", "sms-pass-6", "sms"),
    "PUSH_MFA": ("pushmfa@fixture.test", "push-pass-7", "push"),
    "CAPTCHA_USER": ("captcha@fixture.test", "capt-pass-8", "captcha"),
    "IDP_USER": ("idp@fixture.test", "idp-pass-9", "idp"),
}
# 26 characters on purpose: an unpadded base32 secret (exercises the padding fix).
TOTP_SECRET = "JBSWY3DPEHPK3PXPJBSWY3DPEH"
BASIC_USER = "vbasic"
BASIC_PASS = "vbasic-secret-10"
MAILBOX_USER = "mbox-user"
MAILBOX_PASS = "mbox-pass-11"
MAILBOX_SENDER = "no-reply@fixture.test"


def totp_now(secret: str, at=None) -> str:
    """Independent RFC 6238 implementation (not imported from the module)."""
    key = base64.b32decode(secret + "=" * (-len(secret) % 8))
    counter = int((at if at is not None else time.time()) // 30)
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    off = digest[-1] & 0x0F
    code = (struct.unpack(">I", digest[off:off + 4])[0] & 0x7FFFFFFF) % 1000000
    return "%06d" % code


def make_self_signed(workdir: Path):
    """(cert, key) paths for a self-signed 127.0.0.1 certificate."""
    workdir = Path(workdir)
    cert, key = workdir / "fixture-cert.pem", workdir / "fixture-key.pem"
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
         "-keyout", str(key), "-out", str(cert), "-days", "2",
         "-subj", "/CN=127.0.0.1",
         "-addext", "subjectAltName=IP:127.0.0.1"],
        check=True, capture_output=True, timeout=120)
    os.chmod(key, 0o600)
    return cert, key


class FixtureState:
    """Shared, lock-protected server state (sessions, CSRF tokens, hit counts)."""

    def __init__(self):
        self.lock = threading.Lock()
        self.sessions = {}     # session token -> role
        self.pending = {}      # pending (pre-2FA) token -> role
        self.csrf = {}         # csrf_sid cookie -> token
        self.hits = Counter()  # "METHOD /path" -> count
        self.port_http = None  # filled in by the fixture for /leave
        self.imap = None       # FakeIMAP mailbox, set by AuthFixture
        self.email_codes = {}  # pending token -> expected email code
        self.last_code = None  # most recent email code issued (tests only)
        self.suppress_mail = False  # when True, no code mail is delivered
        self.mail_override = None   # when set, the mail shows this (wrong) code

    def count(self, key):
        with self.lock:
            self.hits[key] += 1


def _login_page(csrf_token: str, action: str, note: str = "") -> str:
    return ("<!doctype html><html><head><title>Sign in</title></head><body>"
            "<h1>Sign in</h1>%s"
            "<form method=\"post\" action=\"%s\">"
            "<input type=\"hidden\" name=\"csrf_token\" value=\"%s\">"
            "<input name=\"email\"><input type=\"password\" name=\"password\">"
            "<button type=\"submit\">Sign in</button></form></body></html>"
            % (note, action, csrf_token))


def _captcha_page(csrf_token: str) -> str:
    return ("<!doctype html><html><body><h1>Sign in</h1>"
            "<form method=\"post\" action=\"/captcha-login\">"
            "<input type=\"hidden\" name=\"csrf_token\" value=\"%s\">"
            "<input name=\"email\"><input type=\"password\" name=\"password\">"
            "<div class=\"g-recaptcha\" data-sitekey=\"fixture-site-key\"></div>"
            "<button type=\"submit\">Sign in</button></form></body></html>"
            % csrf_token)


_MFA_TEXT = {
    "email": "We sent a verification code to your email address.",
    "sms": "We sent a one-time code by text message to your phone.",
    "push": "Approve the sign-in on your device. Two-factor approval required.",
}


class _IMAPHandler(socketserver.StreamRequestHandler):
    """Minimal IMAP4rev1: CAPABILITY, NOOP, LOGIN, SELECT/EXAMINE, UID SEARCH ALL,
    UID FETCH (INTERNALDATE, BODY[]), LOGOUT. Plaintext, loopback only."""

    def _out(self, data):
        self.wfile.write(data)
        self.wfile.flush()

    def handle(self):
        srv = self.server
        authed = False
        self._out(b"* OK fixture imap ready\r\n")
        while True:
            line = self.rfile.readline()
            if not line:
                return
            text = line.decode("utf-8", "replace").rstrip("\r\n")
            parts = text.split(" ", 2)
            if len(parts) < 2:
                self._out(b"* BAD malformed\r\n")
                continue
            tag = parts[0].encode()
            cmd = parts[1].upper()
            rest = parts[2] if len(parts) > 2 else ""
            if cmd == "CAPABILITY":
                self._out(b"* CAPABILITY IMAP4rev1 LOGIN\r\n" + tag + b" OK CAPABILITY completed\r\n")
            elif cmd == "NOOP":
                self._out(tag + b" OK NOOP completed\r\n")
            elif cmd == "LOGIN":
                args = shlex.split(rest)
                if len(args) == 2 and args[0] == srv.user and args[1] == srv.password:
                    authed = True
                    self._out(tag + b" OK LOGIN completed\r\n")
                else:
                    self._out(tag + b" NO LOGIN failed\r\n")
            elif cmd in ("SELECT", "EXAMINE"):
                if not authed:
                    self._out(tag + b" NO not authenticated\r\n")
                else:
                    self._out(b"* 0 EXISTS\r\n" + tag + b" OK [READ-ONLY] SELECT completed\r\n")
            elif cmd == "UID":
                sub, _, arg = rest.partition(" ")
                sub = sub.upper()
                if not authed:
                    self._out(tag + b" NO not authenticated\r\n")
                elif sub == "SEARCH":
                    ids = " ".join(str(u) for u in srv.uids())
                    self._out(("* SEARCH" + (" " + ids if ids else "") + "\r\n").encode()
                              + tag + b" OK SEARCH completed\r\n")
                elif sub == "FETCH":
                    uid_s = arg.split(" ", 1)[0]
                    hit = srv.fetch(int(uid_s)) if uid_s.isdigit() else None
                    if hit is None:
                        self._out(tag + b" NO no such message\r\n")
                    else:
                        arrived, raw = hit
                        stamp = time.strftime("%d-%b-%Y %H:%M:%S +0000", time.gmtime(arrived))
                        head = ('* 1 FETCH (UID %s INTERNALDATE "%s" BODY[] {%d}\r\n'
                                % (uid_s, stamp, len(raw))).encode()
                        self._out(head + raw + b")\r\n" + tag + b" OK FETCH completed\r\n")
                else:
                    self._out(tag + b" BAD unsupported UID command\r\n")
            elif cmd == "LOGOUT":
                self._out(b"* BYE logging out\r\n" + tag + b" OK LOGOUT completed\r\n")
                return
            else:
                self._out(tag + b" BAD unsupported command\r\n")


class FakeIMAP(socketserver.ThreadingTCPServer):
    """The fixture's mailbox. The login flow appends code mail; the module reads
    it over real IMAP (imaplib). Loopback only; nothing leaves the machine."""
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, user, password):
        self.user = user
        self.password = password
        self._lock = threading.Lock()
        self._messages = []
        self._next_uid = 1
        super().__init__(("127.0.0.1", 0), _IMAPHandler)

    @property
    def port(self):
        return self.server_address[1]

    def append(self, from_addr, text, arrived=None):
        raw = ("From: %s\r\nTo: owner@fixture.test\r\nSubject: Your code\r\n"
               "Content-Type: text/plain; charset=utf-8\r\n\r\n%s\r\n"
               % (from_addr, text)).encode("utf-8")
        with self._lock:
            uid = self._next_uid
            self._next_uid += 1
            self._messages.append((uid, int(arrived if arrived is not None else time.time()), raw))
        return uid

    def uids(self):
        with self._lock:
            return [u for u, _when, _raw in self._messages]

    def fetch(self, uid):
        with self._lock:
            for u, when, raw in self._messages:
                if u == uid:
                    return when, raw
        return None

    def count(self):
        with self._lock:
            return len(self._messages)


def _make_handler(state: FixtureState):

    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt, *args):  # never print request details
            return

        # ---- helpers -------------------------------------------------
        def _cookies(self):
            out = {}
            for part in (self.headers.get("Cookie") or "").split(";"):
                if "=" in part:
                    k, v = part.strip().split("=", 1)
                    out[k] = v
            return out

        def _send(self, status, body="", headers=None):
            data = body.encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            for k, v in (headers or []):
                self.send_header(k, v)
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(data)

        def _redirect(self, location, cookies=None):
            hdrs = [("Location", location)]
            for c in cookies or []:
                hdrs.append(("Set-Cookie", c))
            self._send(302, "", hdrs)

        def _form(self):
            length = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(length).decode("utf-8", "replace") if length else ""
            if (self.headers.get("Content-Type") or "").startswith("application/json"):
                import json
                try:
                    return {k: str(v) for k, v in (json.loads(raw) or {}).items()}
                except ValueError:
                    return {}
            return {k: v[0] for k, v in urllib.parse.parse_qs(raw).items()}

        def _session_role(self):
            token = self._cookies().get("session")
            with state.lock:
                return state.sessions.get(token)

        def _csrf_token_for_page(self):
            """Issue (or reuse) the CSRF token bound to this client's csrf_sid."""
            sid = self._cookies().get("csrf_sid") or secrets.token_hex(8)
            with state.lock:
                token = state.csrf.setdefault(sid, secrets.token_hex(16))
            return sid, token

        def _csrf_ok(self, form):
            sid = self._cookies().get("csrf_sid")
            with state.lock:
                expected = state.csrf.get(sid or "")
            return bool(expected) and form.get("csrf_token") == expected

        # ---- routing -------------------------------------------------
        def do_GET(self):
            self._route("GET")

        def do_POST(self):
            self._route("POST")

        def _route(self, method):
            path = urllib.parse.urlsplit(self.path).path
            state.count("%s %s" % (method, path))

            if path == "/login" and method == "GET":
                sid, token = self._csrf_token_for_page()
                return self._send(200, _login_page(token, "/login"),
                                  [("Set-Cookie", "csrf_sid=%s; Path=/; HttpOnly" % sid)])

            if path == "/login" and method == "POST":
                return self._login_post(path)

            if path == "/captcha-login":
                sid, token = self._csrf_token_for_page()
                return self._send(200, _captcha_page(token),
                                  [("Set-Cookie", "csrf_sid=%s; Path=/; HttpOnly" % sid)])

            if path == "/idp-login" and method == "GET":
                sid, token = self._csrf_token_for_page()
                return self._send(200, _login_page(token, "/idp-login"),
                                  [("Set-Cookie", "csrf_sid=%s; Path=/; HttpOnly" % sid)])

            if path == "/idp-login" and method == "POST":
                form = self._form()
                if not self._csrf_ok(form):
                    return self._send(403, "csrf failed")
                return self._redirect("http://idp.fixture.invalid/authorize?client=verdict")

            if path == "/dashboard":
                role = self._session_role()
                if not role:
                    return self._redirect("/login")
                return self._send(200, "<h1>Welcome %s</h1><a href=\"/logout\">Logout</a>"
                                  % role.lower())

            if path == "/role/admin":
                role = self._session_role()
                if role == "ADMIN":
                    return self._send(200, "<h1>Admin console</h1>")
                return self._send(403, "<h1>Forbidden</h1>")

            if path == "/mfa/verify" and method == "GET":
                return self._send(200, "<h1>Two-factor</h1>"
                                  "<p>Enter the one-time code from your authenticator app.</p>"
                                  "<form method=\"post\" action=\"/mfa/verify\">"
                                  "<input name=\"otp\"><button>Verify</button></form>")

            if path == "/mfa/verify" and method == "POST":
                form = self._form()
                token = self._cookies().get("pending")
                with state.lock:
                    role = state.pending.get(token or "")
                if not role:
                    return self._redirect("/login")
                submitted = (form.get("otp") or "").strip()
                now = time.time()
                if submitted in (totp_now(TOTP_SECRET, now), totp_now(TOTP_SECRET, now - 30),
                                 totp_now(TOTP_SECRET, now + 30)):
                    return self._issue_session(role)
                return self._send(200, "<p>Invalid code. Two-factor verification failed.</p>")

            if path == "/mfa/email" and method == "POST":
                form = self._form()
                token = self._cookies().get("pending") or ""
                with state.lock:
                    role = state.pending.get(token)
                    expected = state.email_codes.get(token)
                if not role:
                    return self._redirect("/login")
                if expected and (form.get("code") or "").strip() == expected:
                    with state.lock:
                        state.pending.pop(token, None)
                        state.email_codes.pop(token, None)
                    return self._issue_session(role)
                return self._send(200, "<p>Invalid code. Two-factor verification failed.</p>")

            if path == "/basic/secret":
                auth = self.headers.get("Authorization") or ""
                expected = "Basic " + base64.b64encode(
                    ("%s:%s" % (BASIC_USER, BASIC_PASS)).encode()).decode()
                if auth == expected:
                    return self._send(200, "basic-ok")
                return self._send(401, "authorization required",
                                  [("WWW-Authenticate", 'Basic realm="fixture"')])

            if path == "/leave":
                return self._redirect("http://localhost:%s/elsewhere" % state.port_http)

            if path == "/logout":
                return self._redirect("/login")

            return self._send(404, "not found")

        def _login_post(self, path):
            form = self._form()
            if not self._csrf_ok(form):
                return self._send(403, "csrf failed")
            email = (form.get("email") or "").strip().lower()
            password = form.get("password") or ""
            match = None
            for role, (acct_email, acct_pass, kind) in ACCOUNTS.items():
                if email == acct_email and password == acct_pass:
                    match = (role, kind)
                    break
            if match is None:
                return self._send(200, _login_page(form.get("csrf_token", ""), "/login",
                                                   "<p>Invalid email or password.</p>"))
            role, kind = match
            if kind == "captcha":
                # Captcha user's prompt points at /captcha-login; a POST here is
                # answered with the challenge page and never a session.
                return self._send(200, _captcha_page(form.get("csrf_token", "")))
            if kind == "idp":
                return self._redirect("http://idp.fixture.invalid/authorize?client=verdict")
            if kind == "totp":
                token = secrets.token_hex(16)
                with state.lock:
                    state.pending[token] = role
                return self._redirect("/mfa/verify", ["pending=%s; Path=/; HttpOnly" % token])
            if kind == "email":
                token = secrets.token_hex(16)
                code = "%06d" % secrets.randbelow(1000000)
                with state.lock:
                    state.pending[token] = role
                    state.email_codes[token] = code
                    state.last_code = code
                if state.imap is not None and not state.suppress_mail:
                    shown = state.mail_override or code
                    state.imap.append(MAILBOX_SENDER,
                                      "Your verification code is %s. It expires soon." % shown)
                page = ("<p>We sent a verification code to your email address.</p>"
                        "<p>Two-factor required.</p>"
                        "<form method=\"post\" action=\"/mfa/email\">"
                        "<input name=\"code\"><button>Verify</button></form>")
                return self._send(200, page,
                                  [("Set-Cookie", "pending=%s; Path=/; HttpOnly" % token)])
            if kind in _MFA_TEXT:
                token = secrets.token_hex(16)
                with state.lock:
                    state.pending[token] = role
                return self._send(200, "<p>%s</p><p>Two-factor required.</p>" % _MFA_TEXT[kind],
                                  [("Set-Cookie", "pending=%s; Path=/; HttpOnly" % token)])
            return self._issue_session(role)

        def _issue_session(self, role):
            token = secrets.token_hex(24)
            with state.lock:
                state.sessions[token] = role
            return self._redirect("/dashboard",
                                  ["session=%s; Path=/; HttpOnly" % token])

    return Handler


class _TLSServer(http.server.ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def _start(state, workdir, tls):
    server = _TLSServer(("127.0.0.1", 0), _make_handler(state))
    if tls:
        cert, key = make_self_signed(workdir)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(str(cert), str(key))
        server.socket = ctx.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server


class AuthFixture:
    """HTTP and HTTPS fixture servers sharing one state.

        fx = AuthFixture(workdir)
        fx.http_base   -> "http://127.0.0.1:PORT"
        fx.https_base  -> "https://127.0.0.1:PORT"   (self-signed)
        fx.state.hits  -> Counter of "METHOD /path"
        fx.close()
    """

    def __init__(self, workdir):
        self.workdir = Path(workdir)
        self.workdir.mkdir(parents=True, exist_ok=True)
        self.state = FixtureState()
        self._http = _start(self.state, self.workdir, tls=False)
        self._https = _start(self.state, self.workdir, tls=True)
        self.state.port_http = self._http.server_address[1]
        self.imap = FakeIMAP(MAILBOX_USER, MAILBOX_PASS)
        self.state.imap = self.imap
        threading.Thread(target=self.imap.serve_forever, daemon=True).start()

    @property
    def http_base(self):
        return "http://127.0.0.1:%d" % self._http.server_address[1]

    @property
    def https_base(self):
        return "https://127.0.0.1:%d" % self._https.server_address[1]

    def close(self):
        for srv in (self._http, self._https, self.imap):
            srv.shutdown()
            srv.server_close()
