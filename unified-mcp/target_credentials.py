#!/usr/bin/env python3
"""Target credential store for the pipeline MCP server (2026-11-28).

Generic, per-target credential handling. The console stores the current
target's credentials in 0600 files in ~/tools/pipeline/:
  .target-basic-auth.env    -- BASIC_AUTH_USER / BASIC_AUTH_PASS (HTTP Basic auth)
  .target-app-accounts.env  -- APP_<ROLE> = <email>:<password> (app login accounts)
A per-target file (.target-basic-auth-<host-with-dots-as-underscores>.env)
takes precedence over the shared current-target file; the shared file is
the fallback. When scope changes, the console refreshes these files for
the new target.

HARD RULES (never weaken):
  * Credential VALUES are never logged, printed, or embedded in any
    command string, proposal, approval log, tool result, or error
    message. Only booleans, counts, and role names leave this module.
  * Credentials reach a tool only through a 0600 config file the tool
    itself reads (a Deep Eye config overlay, a nuclei config file) or
    through an in-memory header built inside this process -- never on
    a command line, never in a URL, never in an environment variable
    a child process could log.
  * Temp config files are 0600 and the caller MUST delete them when
    the run finishes (delete_quietly is provided for that).
  * If a tool cannot take auth without leaking it into a log, it is
    NOT wired -- see AUTH_AUDIT below and AGENTS.md.
  * STALENESS RULE (F-11, 2026-11-28): a shared credential file is
    only served when it can be proven to belong to the CURRENT
    target -- i.e. its mtime is NOT older than scope.txt's mtime.
    A shared file that predates the current scope is STALE (it was
    stored for a previous target) and is REFUSED: callers run
    unauthenticated and must say so. On every approved scope replace,
    add_scope_target calls invalidate_shared_creds() to move the
    shared files to the old target's per-target name, so they can
    never be served to the new target.

AUTH_AUDIT (2026-11-28, verified on the box):
  * Deep Eye: WIRED. config.yaml has `custom_headers: {}` (scanner
    section); deep_eye.py:289 passes it to ScannerEngine, and
    HTTPClient.session.headers.update(custom_headers) sends it on
    every request. The overlay is a per-run copy of config.yaml with
    `Authorization: Basic <b64>` injected; Deep Eye reports do NOT
    echo the config (verified: the report 'config' key holds only
    browser_enabled/depth/recon_enabled/scan_mode/screenshot_enabled/
    subdomain_scanning/threads), so the header cannot leak into a
    report. The overlay is deleted after the run.
  * nuclei (via HexStrike): WIRED. nuclei's config file supports
    `header: ["Name: value"]` (see ~/.config/nuclei/config.yaml).
    The MCP builds a temp 0600 copy of that config with the
    Authorization header and passes `-config <file>`. The header
    value never appears on a command line or in hexstrike-server.log
    (which logs every command it executes).
  * RedAmon recon: ALREADY credential-aware -- it logs in with the
    stored admin creds from .redamon-admin.env (0600) via
    _redamon_login() in server.py. No change needed.
  * ffuf / gobuster / httpx / nikto / sqlmap / dalfox (via HexStrike):
    NOT wired. They take auth only via a -H command-line flag, and
    the HexStrike server logs every command it executes, so the
    header would land in hexstrike-server.log. Use the console's
    direct probing with the credential files for these (the
    established pattern), or add a config-file channel per tool.
  * Strix / Shannon / PentAGI: unavailable_no_model (no per-tool
    model by decision 2026-11-27) -- no auth wiring is possible or
    needed until a model exists.
  * App accounts (APP_<ROLE> = email:password): loaded here for
    console probing (login flow -> session cookie). No MCP tool logs
    in with them yet -- the Deep Eye `auth_session` role store and a
    session-cookie handoff are the next step, not this fix.

PHASE 2 UPDATE (2026-11-29): the six tools ARE now wired -- see the
Phase 2 section at the end of this file (central auth provider
auth_headers_for / auth_material_for, per-tool config builders, and
the auth_config_for_tool dispatcher). Empirical channel results:
  * dalfox --config JSON header, httpx -config YAML header: WORK.
  * nikto -config: WORKS when built from the FULL default
    /etc/nikto/config.txt + CLIOPTS=-id (Basic, challenge-response)
    and/or STATIC-COOKIE (replay cookie). A minimal config breaks
    nikto (no EXECDIR -> 0 requests). STATIC-COOKIE pairs MUST be
    "name"="value" (see _nikto_static_cookie_value) -- a bare
    name=value AND a "name=value" pair are both silently dropped
    by the /usr/bin/nikto parser (fix 2026-11-29).
  * ffuf -config: BROKEN in the installed v2.1.0-dev (the file is
    parsed but its values are ignored). sqlmap -c: BROKEN on Python
    3.12 (readfp removed); sqlmap -r: never runs (waits for a
    targets list on STDIN). gobuster: no config file exists. These
    three use a per-run wrapper script (see the WRAPPER EXCEPTION
    note in the Phase 2 section) -- the header value never appears
    in any persistent log, only transiently in the tool's argv
    (same-user ps only).
"""

import base64
import ipaddress
import os
import re
import time
from html.parser import HTMLParser
import shutil
import subprocess
from pathlib import Path

# PIPELINE_DIR comes from the environment when set (the test suites
# point it at a temp dir), else from this file's location -- the
# same rule server.py uses. All credential files below are derived
# from it, so the tests and the server always agree on where the
# credentials live.
PIPELINE_DIR = Path(os.environ.get(
    "PIPELINE_DIR", str(Path(__file__).resolve().parent.parent)))
BASIC_AUTH_ENV = PIPELINE_DIR / ".target-basic-auth.env"
APP_ACCOUNTS_ENV = PIPELINE_DIR / ".target-app-accounts.env"
NUCLEI_BASE_CONFIG = Path.home() / ".config" / "nuclei" / "config.yaml"
OAST_CALLBACK_ENV = "VERDICT_OAST_CALLBACK"
OAST_CALLBACK_FILE = PIPELINE_DIR / ".oast-callback.env"


def is_public_callback_url(url):
    """True only for an http(s) URL whose host a REMOTE target could reach.
    Rejects empty, non-http(s), localhost/0.0.0.0/*.local, and any
    loopback/private/link-local/unspecified/reserved/CGNAT IP literal.
    DNS names pass (not resolved here). Pure: no DNS, no network."""
    if not url:
        return False
    if "://" not in url:
        return False
    try:
        import urllib.parse as _up
        parts = _up.urlsplit(url)
    except Exception:
        return False
    if parts.scheme not in ("http", "https"):
        return False
    host = (parts.hostname or "").lower()
    if not host:
        return False
    if host in ("localhost", "0.0.0.0") or host.endswith(".local"):
        return False
    try:
        addr = ipaddress.ip_address(host)
        if (addr.is_loopback or addr.is_private or addr.is_link_local
                or addr.is_unspecified or addr.is_reserved
                or addr in ipaddress.ip_network("100.64.0.0/10")):
            return False
        return True
    except ValueError:
        return True


def oast_callback_url(base_config=None):
    """The publicly reachable OAST callback URL to hand Deep Eye, else None.
    Precedence: env VERDICT_OAST_CALLBACK, then .oast-callback.env, then the
    scanner.oast_callback_url line in base_config. A loopback/private/empty
    value returns None (never pretend a URL a remote target cannot reach)."""
    cand = os.environ.get(OAST_CALLBACK_ENV, "").strip()
    from_env = bool(cand)
    if not cand and OAST_CALLBACK_FILE.exists():
        try:
            data = _read_env_file(OAST_CALLBACK_FILE)
            cand = data.get(OAST_CALLBACK_ENV, "").strip()
        except Exception:
            pass
    if not cand and base_config is not None:
        try:
            text = Path(base_config).read_text(encoding="utf-8")
            m = re.search(r'^\s*oast_callback_url:\s*["\']?([^"\'\n#]*)',
                          text, re.MULTILINE)
            if m:
                cand = m.group(1).strip()
        except Exception:
            pass
    if not is_public_callback_url(cand):
        return None
    # An explicitly set ENV value is the operator's deliberate choice -- trust
    # it (they may point at their own OAST infra the resolver here cannot see).
    # A value that came from the file is written by the ephemeral interactsh
    # session and CAN go stale when that client dies; verify it still resolves
    # so the pipeline never claims OAST coverage it does not have.
    if not from_env and not _oast_host_live(cand):
        _degraded.note("target_credentials",
                       "OAST callback URL set but its host does not resolve "
                       "(stale interactsh session?) -- treating as no OAST")
        return None
    return cand


_OAST_LIVE_CACHE = {}   # host -> (epoch, bool)
_OAST_LIVE_TTL_S = 120


def _oast_host_live(url: str) -> bool:
    """True if the URL's host resolves. Cached for _OAST_LIVE_TTL_S.
    Fail-safe: a resolver ERROR is treated as 'live' (do not falsely disable a
    working OAST on a transient DNS blip); only a definitive NXDOMAIN returns
    False."""
    try:
        from urllib.parse import urlsplit as _us
        host = (_us(url).hostname or "").strip()
    except Exception:
        return True
    if not host:
        return True
    now = time.time()
    hit = _OAST_LIVE_CACHE.get(host)
    if hit and (now - hit[0]) < _OAST_LIVE_TTL_S:
        return hit[1]
    live = True
    try:
        import socket as _socket
        _socket.getaddrinfo(host, None)
        live = True
    except _socket.gaierror as _ge:
        # EAI_NONAME / -2 = definitive "no such host"; other codes are transient.
        if getattr(_ge, "errno", None) in (-2, -5) or "Name or service not known" in str(_ge):
            live = False
        else:
            live = True
    except Exception:
        live = True
    _OAST_LIVE_CACHE[host] = (now, live)
    return live


import degraded as _degraded  # P5: records recovered failures


def host_of(target: str) -> str:
    """Hostname of a URL or bare host: lowercase, no port, IPv6 brackets
    removed. Empty string when none can be parsed."""
    raw = (target or "").strip()
    if not raw:
        return ""
    if "://" not in raw:
        raw = "//" + raw
    try:
        return (urllib.parse.urlsplit(raw).hostname or "").lower()
    except ValueError:
        return ""


def url_has_userinfo(target: str) -> bool:
    """True when the authority carries userinfo ("user:pass@" or any "@"). Such a
    URL can name one host in its text and connect to another (BUG-C1), so it is
    never used to select, serve or check credentials."""
    raw = (target or "").strip()
    if not raw:
        return False
    if "://" not in raw:
        raw = "//" + raw
    try:
        return "@" in urllib.parse.urlsplit(raw).netloc
    except ValueError:
        return True


def _creds_scope_ok(target: str) -> bool:
    """The one gate for serving credentials: no userinfo, and the target's host
    key is an exact in-scope host. The connect host and the key host come from
    the same parser (urlsplit().hostname), so they cannot disagree."""
    if url_has_userinfo(target):
        return False
    return sanitize_target(target) in _scope_hosts()


def sanitize_target(target: str) -> str:
    """Host key for filenames and the scope check. Dots become underscores
    (13.206.190.44 -> 13_206_190_44). IPv6 literals keep their whole address
    under an ipv6_ prefix: they used to collapse to "target" or "2001", so one
    IPv6 host's credentials could be served to another (A4/scope bypass)."""
    host = host_of(target)
    if ":" in host:
        return "ipv6_" + (re.sub(r"[^a-z0-9]+", "_", host).strip("_") or "x")
    return re.sub(r"[^a-z0-9-]+", "_", host).strip("_") or "target"


# H2 (2026-11-29 dry-run fix): env-file read failures were
# silently swallowed (except: pass) -- a corrupt credential file read
# as "no credentials" with no trace. Failures on an EXISTING file are
# recorded here (paths + error only, never values) and surfaced via
# env_read_errors() / auth_status(). A missing file is still a plain
# empty result (no credentials stored yet -- not an error).
_ENV_READ_ERRORS = {}


def env_read_errors() -> dict:
    """Env-file read failures recorded by _read_env_file (paths +
    errors only, never values). Empty when nothing failed."""
    return dict(_ENV_READ_ERRORS)


_MODE_WARNED = set()


def _check_mode(path) -> None:
    """A3 (restricted vault): credential files must be 0600. A group- or
    world-readable file is still read (refusing would strand a working setup),
    but the condition is recorded once in runs/degraded.json, never silent."""
    try:
        mode = Path(path).stat().st_mode & 0o777
    except OSError:
        return
    if mode & 0o077 and str(path) not in _MODE_WARNED:
        _MODE_WARNED.add(str(path))
        _degraded.note('target_credentials', None,
                       detail="credential file %s has mode %o (chmod 600)"
                       % (Path(path).name, mode))


def _read_env_file(path: Path) -> dict:
    """Read a KEY=VALUE env file. Values are never logged or printed."""
    out = {}
    _check_mode(path)
    try:
        for line in path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line and "=" in line and not line.startswith("#"):
                k, v = line.split("=", 1)
                out[k.strip()] = v.strip().strip('"').strip("'")
    except Exception as exc:
        if Path(path).exists():
            _ENV_READ_ERRORS[str(path)] = (
                "could not read credential file %s: %s -- treated as "
                "no credentials; fix or remove the file" % (path, exc))
            # Also persisted to runs/degraded.json so the server's
            # degraded status sees it (P5). Path + error type only.
            _degraded.note('target_credentials', exc,
                           detail="credential file %s" % Path(path).name)
    return out


def _scope_hosts() -> set:
    """Hosts in scope.txt (the authorization record). Credentials are
    only ever served for a target in scope -- the shared files hold
    the CURRENT target's credentials, so serving them for any other
    host would leak them to the wrong system."""
    scope_file = PIPELINE_DIR / "scope.txt"
    hosts = set()
    try:
        for line in scope_file.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line and not line.startswith("#"):
                hosts.add(sanitize_target(line))
    except Exception as _exc:
        _degraded.note('target_credentials', _exc)
        pass
    return hosts


def _scope_mtime():
    """mtime of scope.txt (the authorization record), or None."""
    try:
        return (PIPELINE_DIR / "scope.txt").stat().st_mtime
    except Exception as _exc:
        _degraded.note('target_credentials', _exc)
        return None


def _shared_is_stale(path: Path) -> bool:
    """True when a shared cred file predates the current scope -- i.e.
    it was stored for a previous target and must NOT be served to the
    current one (F-11). A missing scope file means 'cannot prove it
    belongs to the current target', so the file is stale too."""
    scope_mtime = _scope_mtime()
    if scope_mtime is None:
        return True
    try:
        return path.stat().st_mtime < scope_mtime
    except Exception as _exc:
        _degraded.note('target_credentials', _exc)
        return True


def _cred_source_for(base: Path, target: str):
    """(path, source) for a credential file. Source is one of:
    'per-target' (named for this host -- belongs to it by name),
    'shared-fresh' (shared file, mtime >= scope mtime -- belongs to
    the current target), 'shared-stale' (shared file predates the
    current scope -- REFUSE), 'none' (no file at all)."""
    per_target = base.with_name(
        base.name.replace(".env", "-%s.env" % sanitize_target(target)))
    if per_target.exists():
        return per_target, "per-target"
    if base.exists():
        if _shared_is_stale(base):
            return base, "shared-stale"
        return base, "shared-fresh"
    return base, "none"


def _cred_file_for(base: Path, target: str) -> Path:
    """Per-target file wins; the shared current-target file is fallback.
    NOTE: callers that SERVE credentials must use _cred_source_for and
    refuse 'shared-stale'; this helper alone does not check staleness."""
    per_target = base.with_name(
        base.name.replace(".env", "-%s.env" % sanitize_target(target)))
    return per_target if per_target.exists() else base


def invalidate_shared_creds(old_hosts):
    """Quarantine the shared cred files on an approved scope replace.

    Moves each shared file to the OLD target's per-target name (so the
    old target's creds stay usable for it later, and can never be
    served to the new target). When no old host is known, the files
    are moved to a timestamped .stale- name -- never deleted (the
    values are the trainer's), never served (no loader looks at that
    name). Returns {kind: filename} of what moved (names only, never
    values). Called by server.add_scope_target on approved replace.
    """
    moved = {}
    hosts = [sanitize_target(h) for h in (old_hosts or []) if h]
    stamp = None
    for base, kind in ((BASIC_AUTH_ENV, "basic_auth"),
                       (APP_ACCOUNTS_ENV, "app_accounts")):
        if not base.exists():
            continue
        if hosts:
            dest = base.with_name(base.name.replace(
                ".env", "-%s.env" % hosts[0]))
        else:
            if stamp is None:
                from datetime import datetime, timezone
                stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
            dest = base.with_name(base.name.replace(
                ".env", ".stale-%s.env" % stamp))
        try:
            os.replace(base, dest)
            moved[kind] = dest.name
        except Exception as _exc:
            _degraded.note('target_credentials', _exc)
            pass
    return moved


def load_target_credentials(target: str) -> dict:
    """Load the current target's credentials (values in memory only).

    Returns {"basic_auth": (user, password) | None,
             "app_accounts": {ROLE: (email, password)}}.
    A missing file or a missing key means "no credentials stored" --
    callers must treat that as unauthenticated, never as an error.
    A shared file that predates the current scope is STALE (F-11) and
    is refused exactly like a missing file -- the caller runs
    unauthenticated and must say so.
    """
    if not _creds_scope_ok(target):
        return {"basic_auth": None, "app_accounts": {}}
    basic = None
    basic_file, basic_source = _cred_source_for(BASIC_AUTH_ENV, target)
    if basic_source in ("per-target", "shared-fresh") and basic_file.exists():
        vals = _read_env_file(basic_file)
        user = vals.get("BASIC_AUTH_USER", "")
        password = vals.get("BASIC_AUTH_PASS", "")
        if user and password:
            basic = (user, password)
    accounts = {}
    acct_file, acct_source = _cred_source_for(APP_ACCOUNTS_ENV, target)
    if acct_source in ("per-target", "shared-fresh") and acct_file.exists():
        for key, val in _read_env_file(acct_file).items():
            if not key.startswith("APP_") or ":" not in val:
                continue
            email, password = val.split(":", 1)
            if email and password:
                accounts[key[4:]] = (email, password)
    return {"basic_auth": basic, "app_accounts": accounts}


def basic_auth_header(target: str):
    """'Basic <base64(user:pass)>' for the target, or None.

    The header value is built in memory and returned to the caller;
    the caller must put it in a 0600 config file or an in-memory
    request header -- never on a command line or in a log.
    """
    creds = load_target_credentials(target)
    basic = creds["basic_auth"]
    if not basic:
        return None
    raw = ("%s:%s" % (basic[0], basic[1])).encode("utf-8")
    return "Basic " + base64.b64encode(raw).decode("ascii")


def auth_status(target: str) -> dict:
    """Safe-to-log summary: booleans, counts, role names -- NO values.
    Also reports the credential source (per-target / shared-fresh /
    shared-stale / none) and file/scope mtimes, so a proposal can
    state which target the creds belong to."""
    creds = load_target_credentials(target)
    basic_file, basic_source = _cred_source_for(BASIC_AUTH_ENV, target)
    acct_file, acct_source = _cred_source_for(APP_ACCOUNTS_ENV, target)

    def _mtime(p):
        try:
            return p.stat().st_mtime
        except Exception as _exc:
            _degraded.note('target_credentials', _exc)
            return None

    return {
        "basic_auth": creds["basic_auth"] is not None,
        "app_accounts": sorted(creds["app_accounts"].keys()),
        "basic_auth_file": basic_file.name,
        "app_accounts_file": acct_file.name,
        "basic_auth_source": basic_source,
        "app_accounts_source": acct_source,
        "shared_stale": "shared-stale" in (basic_source, acct_source),
        "creds_for_host": sanitize_target(target),
        "scope_mtime": _scope_mtime(),
        "basic_auth_mtime": _mtime(basic_file),
        "app_accounts_mtime": _mtime(acct_file),
        # H2: a credential file that exists but cannot be read is
        # surfaced here (paths + errors only, never values) -- it
        # must not read as "no credentials" with no trace.
        "env_read_errors": env_read_errors(),
    }


def deepeye_config_overlay(target: str, base_config, out_path, actor=None, oast_url=None):
    """Per-run Deep Eye config with the auth headers injected.

    Copies base_config to out_path (0600) and replaces the
    `custom_headers:` line with one carrying the auth headers from
    the central auth provider (Phase 2): `Authorization: Basic
    <b64>` and/or `Cookie: <replay session>`. Returns (path,
    attached). If no auth material exists for the target, the copy
    is still written but unchanged and attached is False -- the
    caller runs unauthenticated and says so. Raises ValueError if
    the config has no `custom_headers:` line (fail loudly -- never
    run a scan that silently pretends to be authenticated).
    If oast_url is given and the config has an oast_callback_url line,
    it is replaced with the given URL in both auth and no-auth branches.
    """
    out_path = Path(out_path)
    text = Path(base_config).read_text(encoding="utf-8")
    if oast_url:
        oast_pat = re.compile(r'^(\s*oast_callback_url:\s*).*$', re.MULTILINE)
        text = oast_pat.sub(lambda m: m.group(1) + '"' + oast_url + '"', text, count=1)
    headers, _meta = auth_headers_for(target, actor=actor)
    if not headers:
        out_path.write_text(text, encoding="utf-8")
        os.chmod(out_path, 0o600)
        return out_path, False
    pattern = re.compile(r"^(\s*custom_headers:\s*)(.*)$", re.MULTILINE)
    match = pattern.search(text)
    if not match:
        raise ValueError(
            "Deep Eye config has no 'custom_headers:' line -- cannot "
            "attach auth without changing the config format")
    value = re.sub(r"\s+#.*$", "", match.group(2)).strip()
    entries = []
    if headers.get("Authorization"):
        entries.append('Authorization: "%s"' % headers["Authorization"])
    if headers.get("Cookie"):
        entries.append('Cookie: "%s"' % headers["Cookie"])
    if value in ("{}", ""):
        new_value = "{%s}" % ", ".join(entries)
    elif value.startswith("{") and value.endswith("}"):
        inner = value[1:-1].strip()
        new_value = ("{%s, %s}" % (inner, ", ".join(entries))
                     if inner else "{%s}" % ", ".join(entries))
    else:
        raise ValueError(
            "Deep Eye config 'custom_headers' is not a flow map -- "
            "cannot inject auth safely")
    text = pattern.sub(
        lambda m: "%s%s" % (m.group(1), new_value), text, count=1)
    out_path.write_text(text, encoding="utf-8")
    os.chmod(out_path, 0o600)
    return out_path, True


def nuclei_config_with_auth(target: str, out_path):
    """Temp nuclei config carrying the basic-auth header, or None.

    Copies ~/.config/nuclei/config.yaml to out_path (0600) and adds
    `header: ["Authorization: Basic <b64>"]` (nuclei's config-file
    header option). Returns the path, or None when no basic-auth
    credentials exist for the target. The caller MUST delete the file
    when the run finishes. Raises ValueError if the base config is
    missing or already has an unparseable active `header:` line.
    """
    # Phase 2: the central auth provider's headers (Basic and/or a
    # replay-session Cookie) -- not just Basic. The header VALUE never
    # appears on a command line or in a log.
    header_entries = _auth_header_list(target)
    if not header_entries:
        return None
    if not NUCLEI_BASE_CONFIG.exists():
        raise ValueError(
            "nuclei base config %s missing -- cannot build an "
            "authenticated nuclei config" % NUCLEI_BASE_CONFIG)
    text = NUCLEI_BASE_CONFIG.read_text(encoding="utf-8")
    auth_entry = ", ".join('"%s"' % e for e in header_entries)
    active = re.compile(r"^header:\s*(.*)$", re.MULTILINE)
    match = active.search(text)
    if match:
        value = match.group(1).strip()
        if value in ("[]", ""):
            new_value = "[%s]" % auth_entry
        elif value.startswith("[") and value.endswith("]"):
            inner = value[1:-1].strip()
            # Drop any stale Authorization/Cookie the base config
            # already carries, so the merged list has exactly one of
            # each (the fresh one).
            kept = []
            if inner:
                for item in re.findall(r'"([^"]*)"', inner):
                    low = item.lower()
                    if low.startswith("authorization:") or low.startswith("cookie:"):
                        continue
                    kept.append('"%s"' % item)
            parts = kept + ['"%s"' % e for e in header_entries]
            new_value = "[%s]" % ", ".join(parts)
        else:
            raise ValueError(
                "nuclei config has an active 'header:' line that is "
                "not a list -- cannot merge basic-auth safely")
        text = active.sub(lambda m: "header: %s" % new_value, text, count=1)
    else:
        text = text.rstrip("\n") + "\nheader: [%s]\n" % auth_entry
    out_path = Path(out_path)
    out_path.write_text(text, encoding="utf-8")
    os.chmod(out_path, 0o600)
    return out_path


def delete_quietly(path):
    """Remove a temp credential-bearing file. Never raises."""
    try:
        Path(path).unlink()
    except Exception as _exc:
        _degraded.note('target_credentials', _exc)
        pass

# ======================================================================
# PHASE 2 (Auth) -- 2026-11-29. Model: AWS Continuum / AWS Security
# Agent (fully documented). Microsoft Perception documents NO auth
# mechanics for its Web App Pen Test Agent -- nothing is copied from
# Perception for auth. Captcha is PARKED -- no captcha mechanism of
# any kind is built here (C1/C2-as-captcha/C3/C5 not built; C4 is a
# documented decision: deliberately not adopted).
#
# Empirical channel results (2026-11-29, local 127.0.0.1 test server
# requiring Basic Auth, verified on the box -- see
# ~/workspace/phase2/auth_channel_test.py and auth_channel_debug*.py):
#   dalfox --config JSON header   -> WORKS
#   httpx -config YAML header     -> WORKS
#   nikto -config (FULL default /etc/nikto/config.txt + CLIOPTS=-id
#     for Basic, STATIC-COOKIE for a replay cookie) -> WORKS.
#     STATIC-COOKIE pairs MUST be "name"="value"; "name2"="value2"
#     -- /usr/bin/nikto (Debian 2.1.5, the `nikto` on PATH) splits
#     the value on ';', replaces quote-equals-quote with '","' and
#     CSV-parses each piece. A bare name=value is silently dropped
#     (verified live 2026-11-29: 6,273 requests, 0 carried the
#     cookie), and so is "name=value" (quotes around the whole pair:
#     0/6,273). Fixed the same day, see _nikto_static_cookie_value.
#     NOTE: the second nikto copy on the box (~/tools/nikto/program/
#     nikto.pl, upstream git build) uses a different, regex-based
#     parser -- do not "fix" the format to match that copy.
#     NOTE: nikto -config REPLACES the default config, so a minimal
#     file breaks it (no EXECDIR -> 0 requests). The builder MUST
#     copy the default config and append the auth lines. NOTE 2:
#     nikto -id is challenge-response (sends the header only after
#     a 401), not preemptive -- that is correct for a protected target.
#   ffuf -config                  -> BROKEN in the installed
#     v2.1.0-dev: the file is parsed (a missing file errors, a syntax
#     error is reported) but its values are IGNORED (threads stays
#     40, url/wordlist from the config are not loaded). No safe
#     config channel; ffuf uses the per-run wrapper (-H).
#   sqlmap -c INI                 -> BROKEN on Python 3.12
#     (sqlmap 1.8.4 calls UnicodeRawConfigParser.readfp, removed in
#     Python 3.12; even sqlmap's own --save output fails). sqlmap -r
#     request-file -> does NOT run: it parses the request, then waits
#     for a targets list on STDIN and exits without sending a
#     request (verified with absolute-URI and path-only request
#     lines, live server, stdin=/dev/null). No safe file channel;
#     sqlmap uses the per-run wrapper (--headers).
#   gobuster                      -> NO config file exists in 3.6
#     (only -H). Uses the per-run wrapper (-H).
#
# WRAPPER EXCEPTION (disclosed, deliberate): ffuf, sqlmap, gobuster
# have no working config-file channel in the installed versions, so
# the ONLY way to authenticate them is a per-run wrapper script that
# reads the Authorization header from a 0600 file and passes it via
# the tool's -H / --headers flag. The header VALUE never appears in
# the command string sent to the HexStrike server, so it never lands
# in hexstrike-server.log, approvals.log, the run manifest, or
# findings.json runs[]. It IS visible in the tool's argv while the
# tool runs (same-user ps only -- this box has one user, myank2082,
# who already owns the credential files, so there is no additional
# exposure on this box). If the box ever gains a second user, the
# wrapper channel must be re-assessed. The alternative -- leaving
# these three tools unwired -- means they run unauthenticated and
# find nothing on a protected target.
# ======================================================================

import hashlib
import hmac
import html.parser
import http.client
import json
import ssl
import struct
import time
import urllib.parse
from datetime import datetime, timezone

# ======================================================================
# PHASE 2 detection helpers (C1 captcha, C3 delegated sign-in, C5 WAF,
# B4 second-factor method, A4 origin). Pure functions; no request made.
# ======================================================================
REASON_CAPTCHA = "captcha-challenge-present"
REASON_WAF = "waf-challenge-present"
REASON_IDP = "idp-delegated-sign-in"
REASON_MFA_SMS = "mfa-sms-unsupported"
REASON_MFA_PUSH = "mfa-push-unsupported"

# (lowercase marker, human label). A marker is a plain substring match on the
# lowercased body; the label is what the evidence string reports.
CAPTCHA_MARKERS = (
    ("g-recaptcha", "reCAPTCHA widget"),
    ("grecaptcha", "reCAPTCHA script"),
    ("h-captcha", "hCaptcha widget"),
    ("hcaptcha.com", "hCaptcha script"),
    ("cf-turnstile", "Cloudflare Turnstile widget"),
    ("challenges.cloudflare.com/turnstile", "Cloudflare Turnstile script"),
    ("data-sitekey", "CAPTCHA sitekey attribute"),
)

WAF_MARKERS = (
    ("cf_chl_opt", "Cloudflare challenge script"),
    ("challenge-platform", "Cloudflare challenge platform"),
    ("attention required! | cloudflare", "Cloudflare block page"),
    ("incapsula incident id", "Imperva Incapsula block page"),
    ("_incap_ses", "Imperva Incapsula session cookie marker"),
    ("awswaf", "AWS WAF challenge script"),
    ("sucuri website firewall", "Sucuri firewall block page"),
)

# Second-factor method markers. Unsupported methods are checked first so an
# email/SMS/push page that also says "one-time code" is not mistaken for TOTP.
MFA_EMAIL_RE = re.compile(
    r"sent (?:a |an |the )?(?:code|verification code|one-time code|otp)? ?to your e-?mail"
    r"|check your e-?mail|e-?mail verification code|code (?:via|by) e-?mail"
    r"|emailed you", re.I)
MFA_SMS_RE = re.compile(
    r"\bsms\b|text message|sent to your phone|via text", re.I)
MFA_PUSH_RE = re.compile(
    r"push notification|approve (?:the|this) sign-?in|approve on your device"
    r"|approve the request", re.I)
MFA_TOTP_RE = re.compile(
    r"authenticator app|authenticator code|time-based|\btotp\b", re.I)

# Only these, of the second-factor methods, are supported.
SUPPORTED_MFA = ("totp",)


def _as_text(value) -> str:
    """Header value (str or list of str) -> one lowercase string."""
    if value is None:
        return ""
    if isinstance(value, (list, tuple)):
        return " ".join(str(v) for v in value).lower()
    return str(value).lower()


def _headers_lower(headers) -> dict:
    """Normalize a headers mapping (dict or list of pairs) to lowercase keys."""
    out = {}
    if isinstance(headers, dict):
        items = headers.items()
    else:
        items = headers or []
    for key, value in items:
        out.setdefault(str(key).lower(), []).append(value)
    return out


def origin_of(url: str):
    """(scheme, host, port) of a URL with defaults filled in, or None."""
    if url_has_userinfo(url or ""):
        return None
    try:
        parts = urllib.parse.urlsplit(url or "")
    except ValueError:
        return None
    scheme = (parts.scheme or "").lower()
    host = (parts.hostname or "").lower()
    if scheme not in ("http", "https") or not host:
        return None
    try:
        port = parts.port
    except ValueError:
        return None
    if port is None:
        port = 443 if scheme == "https" else 80
    return (scheme, host, port)


def same_origin(url_a: str, url_b: str) -> bool:
    """True when both URLs share scheme, host and effective port (A4).
    Anything unparseable is NOT the same origin."""
    a, b = origin_of(url_a), origin_of(url_b)
    return a is not None and a == b


def detect_challenge(status, headers, body):
    """C1 / C5: CAPTCHA or WAF challenge on a response.

    Returns {"reason": ..., "evidence": ...} or None. The evidence names the
    marker and the HTTP status only; it never carries the body.
    """
    text = (body or "").lower()
    hdrs = _headers_lower(headers)
    code = status if status is not None else "n/a"
    for marker, label in CAPTCHA_MARKERS:
        if marker in text:
            return {"reason": REASON_CAPTCHA,
                    "evidence": "%s present (HTTP %s)" % (label, code)}
    for marker, label in WAF_MARKERS:
        if marker in text:
            return {"reason": REASON_WAF,
                    "evidence": "%s present (HTTP %s)" % (label, code)}
    if "challenge" in _as_text(hdrs.get("cf-mitigated")):
        return {"reason": REASON_WAF,
                "evidence": "Cloudflare cf-mitigated challenge header "
                            "(HTTP %s)" % code}
    waf_action = _as_text(hdrs.get("x-amzn-waf-action"))
    if "captcha" in waf_action:
        return {"reason": REASON_CAPTCHA,
                "evidence": "AWS WAF captcha action header (HTTP %s)" % code}
    if "challenge" in waf_action:
        return {"reason": REASON_WAF,
                "evidence": "AWS WAF challenge action header (HTTP %s)" % code}
    return None


def mfa_method(body, location=None) -> str:
    """B4: classify a second-factor page. One of
    "email" | "sms" | "push" | "totp" | "unknown".
    Unsupported methods win over the generic TOTP wording."""
    text = (body or "") + " " + (location or "")
    if MFA_PUSH_RE.search(text):
        return "push"
    if MFA_EMAIL_RE.search(text):
        return "email"
    if MFA_SMS_RE.search(text):
        return "sms"
    if MFA_TOTP_RE.search(text):
        return "totp"
    return "unknown"


UNSUPPORTED_MFA_REASON = {
    "sms": REASON_MFA_SMS,
    "push": REASON_MFA_PUSH,
}


def unsupported_mfa_reason(method: str):
    """The named reason for an unsupported second factor, or None."""
    return UNSUPPORTED_MFA_REASON.get(method)


def external_redirect(login_url: str, location):
    """C3: the host a login redirect points at, when that host is a
    DIFFERENT origin from the login URL (the sign-in is delegated). Returns
    the host name only (never the full URL, which can carry tokens), or None
    when there is no redirect or it stays on the same origin."""
    if not location:
        return None
    try:
        absolute = urllib.parse.urljoin(login_url or "", location)
    except ValueError:
        return None
    if origin_of(absolute) is None:
        return None
    if same_origin(login_url, absolute):
        return None
    return urllib.parse.urlsplit(absolute).hostname or "unknown-host"


# A4 / redirects: which HexStrike tools follow redirects by default and the
# flag that turns it off. Evidence is the installed --help text, recorded so a
# future upgrade can re-check it. "verified" False means the default could not
# be established from the help text, so the residual risk is stated, not
# assumed away.
TOOL_REDIRECT_POLICY = {
    "nuclei": {"follows_by_default": False, "no_follow_flag": None,
               "verified": True,
               "evidence": "-fr/-follow-redirects is opt-in"},
    "httpx": {"follows_by_default": False, "no_follow_flag": None,
              "verified": True,
              "evidence": "-fr/-follow-redirects is opt-in"},
    "ffuf": {"follows_by_default": False, "no_follow_flag": None,
             "verified": True,
             "evidence": "-r 'Follow redirects (default: false)'"},
    "gobuster": {"follows_by_default": False, "no_follow_flag": None,
                 "verified": True,
                 "evidence": "-r 'Follow redirects (default: false)'"},
    "nikto": {"follows_by_default": False, "no_follow_flag": None,
              "verified": True,
              "evidence": "-followredirects is opt-in"},
    "katana": {"follows_by_default": True, "no_follow_flag": "-dr",
               "verified": True,
               "evidence": "-dr 'disable following redirects (default false)'"},
    "arjun": {"follows_by_default": True, "no_follow_flag": "--disable-redirects",
              "verified": True,
              "evidence": "--disable-redirects 'disable redirects'"},
    "dalfox": {"follows_by_default": None, "no_follow_flag": None,
               "verified": False,
               "evidence": "no redirect flag in help; Go client strips "
                           "Authorization/Cookie only across different domains"},
    "sqlmap": {"follows_by_default": None, "no_follow_flag": None,
               "verified": False,
               "evidence": "no redirect flag in -hh; believed to follow "
                           "redirects -- residual risk"},
}


# --- Phase 2 credential files (0600, per-target/shared staleness) ---
LOGIN_PROMPTS_JSON = PIPELINE_DIR / ".target-login-prompts.json"
LOGIN_SKILLS_JSON = PIPELINE_DIR / ".target-login-skills.json"
REPLAY_SESSION_JSON = PIPELINE_DIR / ".target-replay-session.json"

# AWS credential-test timeout (15 min) and in-run sign-in allowance
# (1 hour). A sign-in that was only slow often succeeds with the
# extra time (AWS docs).
AUTH_VERIFY_TIMEOUT_SECONDS = 15 * 60
AUTH_SIGNIN_ALLOWANCE_SECONDS = 60 * 60
# B6: a stored replay session with no expires_at is valid for this long only
# (default 1 hour). Older sessions must be re-minted by auth_verify.
REPLAY_SESSION_MAX_AGE_SECONDS = int(os.environ.get(
    "VERDICT_REPLAY_MAX_AGE_SECONDS", "21600"))  # 6h -- a real run exceeds 1h
# B7/probe: a redirect whose PATH is a login page (not e.g. /authors).
LOGIN_PATH_RE = re.compile(
    r"(^|[/?#])(login|signin|sign-in|auth|authenticate|sso)"
    r"(\.(php|html?|aspx?|jsp))?([/?#]|$)", re.I)
# C4: the only route past a challenge is a human-minted replay session (C2).
CAPTCHA_ROUTE_HINT = ("Verdict does not solve challenges (C4). Route: a human "
    "signs in once in a browser and stores the session as a replay session; "
    "the tools then use that session (C2).")
# A1: HexStrike tools that take a header channel and are verified against the
# installed binary help text. deepeye uses its own overlay (deepeye_config_overlay).
AUTH_WIRED_TOOLS = ("nuclei", "dalfox", "httpx", "nikto", "ffuf",
                    "gobuster", "sqlmap", "katana", "arjun")
# Tools that make target HTTP requests but have no verified header flag in the
# installed build. They refuse an authenticated run (named reason) instead of
# running unauthenticated and reporting coverage.
UNVERIFIED_AUTH_TOOLS = ("wpscan",)

# NEVER -as policy (Phase 2 clarification). The full template set is
# never reduced (no -as, no tag reduction, no -severity by default).
# Tech-aware ROUTING is explicitly allowed: choosing the right tool
# or payload for a detected stack (e.g. wpscan only where WordPress
# is detected, sqlmap only on candidate parameters) while STILL
# running the full template set. Routing is not skipping.
NEVER_AS_POLICY = (
    "never-skip: the full template set runs on every live URL/host "
    "(no -as, no tag reduction, no -severity by default). "
    "routing-allowed: the console may choose the right tool/payload "
    "for a detected stack (tech-aware routing) while still running "
    "the full set. Routing never drops a template class."
)

# NIKTO default config -- a nikto -config file REPLACES the default,
# so the builder must start from this file and append auth lines.
NIKTO_DEFAULT_CONFIG = Path("/etc/nikto/config.txt")
# Debian's default config pins these to /var/lib/nikto (the 2.1.5
# layout). Upstream Nikto 2.2+ (the `nikto` on PATH on this box,
# 2.6.1) cannot load its LW2.pm from there and exits before sending
# a request, so for upstream the keys are dropped and nikto.pl
# derives them from its own install dir (same as a no-config run).
NIKTO_DEBIAN_PATH_KEYS = ("EXECDIR", "PLUGINDIR", "TEMPLATEDIR",
                          "DOCDIR", "DBDIR")


def _nikto_is_upstream() -> bool:
    """True when the `nikto` on PATH is upstream Nikto >= 2.2 (2.6.x).

    Upstream reads STATIC-COOKIE with a regex that wants "name=value"
    pairs; Debian 2.1.5 wants "name"="value". The binary is the one
    the MCP and HexStrike run (bare `nikto` on PATH), so the format
    is chosen from what that binary actually is. `nikto -Version`
    is local only (no network). Unknown or unreadable -> False (the
    legacy 2.1.5 format, the previous behaviour).
    """
    exe = shutil.which("nikto")
    if not exe:
        return False
    try:
        out = subprocess.run([exe, "-Version"], capture_output=True,
                             text=True, timeout=30).stdout
    except (OSError, subprocess.SubprocessError) as exc:
        # The probe failed, so the legacy 2.1.5 format is used. That choice
        # changes what nikto reads, so it is recorded, never silent (H2).
        _degraded.note('target_credentials', exc,
                       detail="nikto -Version probe; legacy config format used")
        return False
    m = re.search(r"Nikto\s+(?:main\s+)?(\d+)\.(\d+)", out or "")
    return bool(m) and (int(m.group(1)), int(m.group(2))) >= (2, 2)


def _nikto_disable_updates(text: str) -> str:
    """Return the config with UPDATES forced to "no" (T5). UPDATES=yes makes
    nikto ask to SEND scan updates to cirt.net (nikto_core.plugin
    send_updates); a scoped pentest must not do that. Applied to EVERY
    per-run config, whichever nikto binary is installed. An absent UPDATES
    key is added explicitly so no nikto default can re-enable it."""
    out, found = [], False
    for line in text.splitlines():
        if line.split("=", 1)[0].strip() == "UPDATES":
            line, found = "UPDATES=no", True
        out.append(line)
    if not found:
        out.append("UPDATES=no")
    return "\n".join(out) + "\n"


def _nikto_upstream_config_text(text: str) -> str:
    """Upstream-compatible copy of the Debian default config: drop the
    Debian install-path keys and turn UPDATES off (see
    _nikto_disable_updates)."""
    kept = [line for line in text.splitlines()
            if line.split("=", 1)[0].strip() not in NIKTO_DEBIAN_PATH_KEYS]
    return _nikto_disable_updates("\n".join(kept) + "\n")

# --- Central auth provider (Phase 2, A1) ----------------------------


def _json_source_for(base: Path, target: str):
    """(path, source) for a JSON credential file. Same staleness rules
    as _cred_source_for, but for .json files (per-target name is
    <stem>-<host>.json)."""
    per_target = base.with_name(
        base.stem + "-%s.json" % sanitize_target(target))
    if per_target.exists():
        return per_target, "per-target"
    if base.exists():
        if _shared_is_stale(base):
            return base, "shared-stale"
        return base, "shared-fresh"
    return base, "none"


def _read_json_file(path: Path):
    """Read a JSON file. Returns {} on any error (never raises)."""
    _check_mode(path)
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except Exception as _exc:
        _degraded.note('target_credentials', _exc)
        return {}


def _write_json_0600(path: Path, data: dict):
    """Write a JSON file with 0600 permissions (credential-bearing)."""
    path = Path(path)
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    os.chmod(path, 0o600)
    return path


def load_replay_session(target: str):
    """The stored replay session for the target, or None.

    Format (.target-replay-session.json, 0600):
      {"cookie": "sessionid=...; other=...", "bearer": "<token>",
       "expires_at": "2026-11-29T12:00:00+00:00",
       "minted_at": "...", "minted_by": "human", "actor": "STUDENT"}
    A shared file that predates the current scope is STALE and is
    refused exactly like a missing file. Values are in memory only.
    """
    if not _creds_scope_ok(target):
        return None
    path, source = _json_source_for(REPLAY_SESSION_JSON, target)
    if source not in ("per-target", "shared-fresh") or not path.exists():
        return None
    data = _read_json_file(path)
    if not isinstance(data, dict):
        return None
    if not data.get("cookie") and not data.get("bearer"):
        return None
    return {"cookie": data.get("cookie") or None,
            "bearer": data.get("bearer") or None,
            "expires_at": data.get("expires_at"),
            "minted_at": data.get("minted_at"),
            "minted_by": data.get("minted_by"),
            "actor": data.get("actor"),
            "server_rejected_at": data.get("server_rejected_at"),
            "server_rejected_evidence": data.get("server_rejected_evidence"),
            "source": source, "file": path.name}


def mark_replay_rejected(target: str, evidence: str) -> bool:
    """Record that the SERVER rejected the stored replay session for a
    target (2026-11-30, generic). The local expiry check cannot see a
    server-side expiry, so a request bounced to a login page is the only
    proof. Writes the time and the evidence only, never the cookie value.
    The next replay_session_valid() refuses the session until a fresh
    login (save_replay_session rewrites the file and clears the marker)."""
    if not _creds_scope_ok(target):
        return False
    path, source = _json_source_for(REPLAY_SESSION_JSON, target)
    if source not in ("per-target", "shared-fresh") or not path.exists():
        return False
    data = _read_json_file(path)
    if not isinstance(data, dict):
        return False
    data["server_rejected_at"] = datetime.now(timezone.utc).isoformat()
    data["server_rejected_evidence"] = str(evidence)[:300]
    _write_json_0600(path, data)
    return True


def replay_session_valid(target: str):
    """(valid, reason) for the stored replay session. A session with
    no expiry is treated as valid until the expiry probe says
    otherwise; a session past its expires_at is expired. A session the
    server rejected (mark_replay_rejected) is never valid again until a
    fresh login replaces it."""
    sess = load_replay_session(target)
    if sess is None:
        return False, "no-replay-session"
    if sess.get("server_rejected_at"):
        return False, "replay-server-rejected"
    exp = sess.get("expires_at")
    if exp:
        try:
            exp_dt = datetime.fromisoformat(exp)
            if exp_dt.tzinfo is None:
                exp_dt = exp_dt.replace(tzinfo=timezone.utc)
            if datetime.now(timezone.utc) > exp_dt:
                return False, "replay-session-expired"
        except Exception as _exc:
            _degraded.note('target_credentials', _exc)
            pass
    if not exp:
        # B6: a stored session is never a long-lived credential. Without an
        # expiry it is valid only for REPLAY_SESSION_MAX_AGE_SECONDS after it
        # was minted; older ones must be re-minted (auth_verify).
        try:
            minted = datetime.fromisoformat(str(sess.get("minted_at") or ""))
        except ValueError:
            return False, "replay-session-untimed"
        if minted.tzinfo is None:
            minted = minted.replace(tzinfo=timezone.utc)
        age = (datetime.now(timezone.utc) - minted).total_seconds()
        if age > REPLAY_SESSION_MAX_AGE_SECONDS:
            return False, "replay-session-max-age-exceeded"
    return True, "ok"


def load_totp_secret(target: str, role: str):
    """TOTP secret for an app-account role, or None.

    Stored as TOTP_<ROLE> in the app-accounts env file (same 0600
    file, same staleness rules). The value may be a raw base32 secret
    or an otpauth://totp/ URI (from a QR code the human extracted).
    A QR image itself is not decoded here -- the console extracts the
    otpauth:// URI from the uploaded QR and stores it as TOTP_<ROLE>.
    """
    if not _creds_scope_ok(target):
        return None
    acct_file, acct_source = _cred_source_for(APP_ACCOUNTS_ENV, target)
    if acct_source not in ("per-target", "shared-fresh"):
        return None
    if not acct_file.exists():
        return None
    vals = _read_env_file(acct_file)
    secret = vals.get("TOTP_" + role.upper())
    if not secret:
        return None
    return totp_secret_from_value(secret)


def totp_secret_from_value(value: str):
    """Normalize a TOTP secret from any accepted form to raw base32.

    Accepts a raw base32 secret, or an otpauth://totp/ URI
    (otpauth://totp/Issuer:account?secret=BASE32&...). Returns the
    base32 secret string, or None when the value is not usable.
    """
    value = (value or "").strip()
    if not value:
        return None
    if value.lower().startswith("otpauth://"):
        try:
            parsed = urllib.parse.urlparse(value)
            qs = urllib.parse.parse_qs(parsed.query)
            secret = qs.get("secret", [None])[0]
            if secret:
                return secret.strip().upper()
        except Exception as _exc:
            _degraded.note('target_credentials', _exc)
            return None
        return None
    # Raw base32 secret (allow spaces, mixed case).
    cleaned = re.sub(r"\s+", "", value).upper()
    if re.fullmatch(r"[A-Z2-7]+=*", cleaned or ""):
        return cleaned
    return None


def totp_code(secret: str, for_time=None):
    """Current TOTP code (RFC 6238, SHA-1, 30 s step, 6 digits) from
    a base32 secret. Pure stdlib (hmac/hashlib) -- no new dependency.
    Returns the 6-digit code string, or None when the secret is bad.
    """
    secret = totp_secret_from_value(secret or "")
    if not secret:
        return None
    try:
        key = base64.b32decode(secret + "=" * (-len(secret) % 8))
    except Exception as _exc:
        _degraded.note('target_credentials', _exc)
        return None
    counter = int((for_time or time.time()) // 30)
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code = (struct.unpack(">I", digest[offset:offset + 4])[0]
            & 0x7FFFFFFF) % 1000000
    return "%06d" % code


def auth_material_for(target: str, actor=None):
    """Central auth provider (Phase 2, A1). ONE place that computes
    ALL auth material for a target, once per run.

    Returns a dict (values in memory only):
      {"basic": "Basic <b64>" | None,
       "bearer": "Bearer <token>" | None,
       "cookie": "name=value; ..." | None,
       "actor": <role> | None,
       "basic_source": ..., "app_source": ..., "replay_source": ...,
       "replay_valid": bool, "replay_reason": str,
       "bearer_dropped_conflict": bool,
       "mechanisms": ["basic", "replay-cookie", ...]}
    Callers put the values in a 0600 config file or an in-memory
    request header -- never on a command line or in a log. Only the
    metadata (mechanisms, sources, booleans) is safe to log.
    """
    creds = load_target_credentials(target)
    basic = None
    if creds["basic_auth"]:
        raw = ("%s:%s" % (creds["basic_auth"][0],
                          creds["basic_auth"][1])).encode("utf-8")
        basic = "Basic " + base64.b64encode(raw).decode("ascii")
    sess = load_replay_session(target)
    sess_valid, sess_reason = replay_session_valid(target)
    if (sess and actor and sess.get("actor") and sess["actor"] != actor
            and actor in creds["app_accounts"]):
        # B5: one stored replay session per target. A session minted for
        # another actor must never be served as this actor's identity.
        sess_valid, sess_reason = False, "replay-session-other-actor"
    cookie = sess["cookie"] if (sess and sess_valid) else None
    bearer = sess["bearer"] if (sess and sess_valid) else None
    basic_file, basic_source = _cred_source_for(BASIC_AUTH_ENV, target)
    acct_file, acct_source = _cred_source_for(APP_ACCOUNTS_ENV, target)
    replay_source = sess["source"] if sess else (
        _json_source_for(REPLAY_SESSION_JSON, target)[1])
    mechanisms = []
    if basic:
        mechanisms.append("basic")
    if cookie:
        mechanisms.append("replay-cookie")
    if bearer:
        mechanisms.append("replay-bearer")
    if actor and actor in creds["app_accounts"]:
        mechanisms.append("actor-%s" % actor)
    # Basic + Bearer conflict on the Authorization header. Basic wins
    # (it is the front door); the bearer is dropped and the conflict
    # is recorded in the metadata (never silently).
    bearer_dropped = bool(basic and bearer)
    if bearer_dropped:
        bearer = None
        mechanisms = [m for m in mechanisms if m != "replay-bearer"]
        mechanisms.append("bearer-dropped-conflict")
    return {"basic": basic, "bearer": bearer, "cookie": cookie,
            "actor": actor if (actor and actor in creds["app_accounts"])
            else None,
            "basic_source": basic_source, "app_source": acct_source,
            "replay_source": replay_source,
            "replay_valid": sess_valid, "replay_reason": sess_reason,
            "bearer_dropped_conflict": bearer_dropped,
            "mechanisms": mechanisms}


def auth_headers_for(target: str, actor=None):
    """Merge auth_material_for into request headers.

    Basic + Cookie coexist (different headers). Bearer conflicts
    with Basic on Authorization -- Basic wins (see
    auth_material_for). Returns (headers_dict, meta_dict); only
    meta_dict is safe to log.
    """
    mat = auth_material_for(target, actor=actor)
    headers = {}
    if mat["basic"]:
        headers["Authorization"] = mat["basic"]
    if mat["bearer"]:
        headers["Authorization"] = mat["bearer"]
    if mat["cookie"]:
        headers["Cookie"] = mat["cookie"]
    meta = {"mechanisms": mat["mechanisms"],
            "actor": mat["actor"],
            "basic_source": mat["basic_source"],
            "app_source": mat["app_source"],
            "replay_source": mat["replay_source"],
            "replay_valid": mat["replay_valid"],
            "replay_reason": mat["replay_reason"],
            "bearer_dropped_conflict": mat["bearer_dropped_conflict"],
            "header_names": sorted(headers.keys())}
    return headers, meta


# --- Per-tool config builders (Phase 2, A1) -------------------------


def _auth_header_list(target: str, actor=None):
    """["Authorization: ...", "Cookie: ..."] for a tool config file,
    or [] when no auth material exists for the target."""
    headers, _meta = auth_headers_for(target, actor=actor)
    out = []
    if headers.get("Authorization"):
        out.append("Authorization: %s" % headers["Authorization"])
    if headers.get("Cookie"):
        out.append("Cookie: %s" % headers["Cookie"])
    return out


def auth_headers_for_url(target: str, url: str, actor=None):
    """A4: auth headers for a request to `url`, or {} when `url` is not the
    target's exact origin (scheme + host + port). A redirect to another host,
    port or scheme never receives the target's credentials."""
    if not same_origin(target, url):
        return {}
    headers, _meta = auth_headers_for(target, actor=actor)
    return headers


def dalfox_config_with_auth(target: str, out_path, actor=None):
    """Temp dalfox --config JSON carrying the auth headers, or None.

    dalfox 3.x's --config is a JSON or TOML file. Its header option
    lives under the `scan` table as `headers`, a list of "Name: value"
    strings. A top-level `header` or `headers` key is ignored with a
    warning, so the config would silently send no auth. Verified
    2026-11-30 against a local server that reflects only when the
    Cookie header is present. Returns the path, or None when no
    auth material exists. The caller MUST delete the file when the
    run finishes.
    """
    entries = _auth_header_list(target, actor=actor)
    if not entries:
        return None
    out_path = Path(out_path)
    out_path.write_text(
        json.dumps({"scan": {"headers": entries}}, indent=2) + "\n",
        encoding="utf-8")
    os.chmod(out_path, 0o600)
    return out_path


def httpx_config_with_auth(target: str, out_path, actor=None):
    """Temp PD-httpx -config YAML carrying the auth headers, or None.

    projectdiscovery httpx's -config is a YAML file; its `header` key
    takes a list of "Name: value" strings (see
    ~/.config/httpx/config.yaml). Verified on the box (2026-11-29):
    the server saw the Basic header. NOTE: the venv httpx is the
    PYTHON httpx library CLI, not projectdiscovery -- the caller must
    invoke the projectdiscovery binary (~/go/bin/httpx or
    ~/.local/bin/httpx). Returns the path, or None when no auth
    material exists. The caller MUST delete the file when the run
    finishes.
    """
    entries = _auth_header_list(target, actor=actor)
    if not entries:
        return None
    out_path = Path(out_path)
    lines = ["header:"]
    for entry in entries:
        lines.append('  - "%s"' % entry.replace('"', '\\"'))
    out_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    os.chmod(out_path, 0o600)
    return out_path


def _nikto_static_cookie_value(cookie_header: str, upstream: bool = False):
    """Format a Cookie-header value for nikto's STATIC-COOKIE.

    upstream=True (Nikto 2.2+, e.g. 2.6.1): each pair is "name=value"
    -- upstream splits on ';' and matches /"([^=]+)=(.+)"/ per piece
    (verified live 2026-11-29: "name=value" pairs sent the exact
    cookie on 8,802/8,805 requests; the "name"="value" form sends
    garbage names there). Otherwise the Debian 2.1.5 form below.

    The nikto the MCP invokes is /usr/bin/nikto (Debian 2.1.5, the
    `nikto` on PATH). Its parser splits STATIC-COOKIE on ';', then
    for each piece replaces quote-equals-quote with '","' and CSV-
    parses it -- so each pair MUST be "name"="value":
    "sessionid=..."; "other=...". The default config documents the
    same form: "cookie1"="cookie value";"cookie2"="cookie val".
    A bare name=value is silently dropped (verified live 2026-11-29:
    6,273 requests, 0 carried the cookie), and so is "name=value"
    (quotes around the WHOLE pair: the CSV parse yields a single
    field, so the cookie is set with a garbage name and no value --
    also verified live: 0/6,273). WARNING: a second nikto copy on
    the box (~/tools/nikto/program/nikto.pl, upstream git build)
    uses an OLD regex parser (/"([^=]+)=(.+)"/) that wants
    "name=value" -- do NOT "fix" this function to that form; the
    MCP runs /usr/bin/nikto, not that copy. Returns (value,
    skipped_names): value is the quoted string ("" when nothing is
    usable); pairs that cannot be expressed (no '=' in the pair, or
    a '"' or '#' in it -- nikto's format cannot express a quote,
    and its config parser strips '#' comments) are skipped and
    NAMED, never silently dropped.
    """
    if not cookie_header:
        return "", []
    parts, skipped = [], []
    for piece in cookie_header.split(";"):
        pair = piece.strip()
        if not pair:
            continue
        if "=" not in pair or '"' in pair or "#" in pair:
            skipped.append(pair.split("=", 1)[0].strip() or pair)
            continue
        name, value = pair.split("=", 1)
        if upstream:
            parts.append('"%s=%s"' % (name.strip(), value.strip()))
        else:
            parts.append('"%s"="%s"' % (name.strip(), value.strip()))
    return "; ".join(parts), skipped


def nikto_config_with_auth(target: str, out_path, actor=None):
    """Temp nikto -config carrying Basic Auth and/or a replay cookie.

    Copies the DEFAULT /etc/nikto/config.txt (a -config file REPLACES
    the default -- a minimal file breaks nikto: no EXECDIR, 0
    requests) and appends:
      CLIOPTS=-id user:pass        (Basic Auth, challenge-response)
      STATIC-COOKIE="name"="value"; "name2"="value2"
                                   (replay-session cookie; EACH pair
                                   MUST be "name"="value" -- a bare
                                   name=value AND a "name=value" pair
                                   are both silently dropped by the
                                   /usr/bin/nikto parser, see
                                   _nikto_static_cookie_value)
    Verified live on the box (2026-11-29, fix): with the
    "name"="value" format the replay cookie (exact value) is seen on
    every request; the bare name=value format sent 0 cookies in
    6,273 requests and the "name=value" form also sent 0/6,273
    (verifier finding + fix verification). Basic header seen after
    a 401 challenge. Returns (path, mechanisms) or (None, []) when
    no auth material exists. The caller MUST delete the file when
    the run finishes. When the Basic password contains ':', -id
    cannot express it (nikto splits on ':') -- Basic is then
    skipped for nikto and the mechanism is reported as
    'basic-skipped-colon-in-password'. A cookie pair that cannot be
    expressed in nikto's format is reported as
    'replay-cookie-skipped-<name>' (never silently dropped).
    """
    creds = load_target_credentials(target)
    mat = auth_material_for(target, actor=actor)
    lines = []
    mechanisms = []
    if creds["basic_auth"]:
        user, password = creds["basic_auth"]
        if ":" in user or ":" in password:
            mechanisms.append("basic-skipped-colon-in-password")
        else:
            lines.append("CLIOPTS=-id %s:%s" % (user, password))
            mechanisms.append("basic")
    upstream = _nikto_is_upstream()
    if mat["cookie"]:
        cookie_value, cookie_skipped = _nikto_static_cookie_value(
            mat["cookie"], upstream=upstream)
        if cookie_value:
            lines.append("STATIC-COOKIE=%s" % cookie_value)
            mechanisms.append("replay-cookie")
        if cookie_skipped:
            mechanisms.append(
                "replay-cookie-skipped-%s" % ",".join(cookie_skipped))
    if not lines:
        return None, mechanisms
    text = _build_nikto_config_text(lines, upstream)
    return _write_nikto_config(out_path, text), mechanisms


def _build_nikto_config_text(extra_lines, upstream: bool) -> str:
    """The Debian default config with UPDATES=no (T5) and optional extra
    lines appended. Raises ValueError when the default config is missing:
    nikto -config REPLACES the default, so a stock-config fallback would
    silently run with UPDATES=yes."""
    if not NIKTO_DEFAULT_CONFIG.exists():
        raise ValueError(
            "nikto default config %s missing -- cannot build a nikto "
            "config with updates disabled" % NIKTO_DEFAULT_CONFIG)
    text = NIKTO_DEFAULT_CONFIG.read_text(encoding="utf-8")
    text = (_nikto_upstream_config_text(text) if upstream
            else _nikto_disable_updates(text))
    if extra_lines:
        text = text.rstrip("\n") + "\n" + "\n".join(extra_lines) + "\n"
    return text


def _write_nikto_config(out_path, text: str) -> Path:
    out_path = Path(out_path)
    out_path.write_text(text, encoding="utf-8")
    os.chmod(out_path, 0o600)
    return out_path


def nikto_config_for_run(target: str, out_path, actor=None):
    """Per-run nikto -config for EVERY nikto invocation (T5, 2026-11-29).

    A plain nikto run (no auth material) used the stock /etc/nikto/config.txt
    with UPDATES=yes, which raises the cirt.net update prompt. This always
    writes a 0600 per-run overlay with UPDATES=no, and adds the same Basic /
    replay-cookie lines as nikto_config_with_auth when auth material exists.
    The system default file is never edited. Returns (path, mechanisms).
    The caller passes `-config <path>` to nikto and deletes the file after
    the run. Raises ValueError when the default config is missing: the
    caller must refuse the run rather than fall back to the stock config."""
    path, mechanisms = nikto_config_with_auth(target, out_path, actor=actor)
    if path is not None:
        return path, mechanisms
    text = _build_nikto_config_text([], _nikto_is_upstream())
    return _write_nikto_config(out_path, text), mechanisms


AUTH_WRAPPER_TEMPLATE = """#!/bin/bash
# Per-run auth wrapper (Verdict Phase 2).
# Usage: bash <wrapper> <header-file> <auth-flag> <tool> [tool args...]
# Reads the auth header lines (Authorization and/or Cookie) from the
# 0600 header file and execs the tool with "<auth-flag> <lines>" appended.
# The header VALUE never appears in the command string sent to the
# HexStrike server, so it never lands in hexstrike-server.log,
# approvals.log, the run manifest, or findings.json runs[]. It IS
# visible in the tool's argv while the tool runs (same-user ps only).
# These tools have no working config-file channel in the installed
# versions (ffuf: config ignored in v2.1.0-dev; sqlmap: -c broken on
# Python 3.12, -r never runs; gobuster: no config file), so this is
# the only way to authenticate them. See target_credentials.py.
set -e
HEADER_FILE="$1"; shift
AUTH_FLAG="$1"; shift
AUTH_VALUE=$(cat "$HEADER_FILE")
exec "$@" "$AUTH_FLAG" "$AUTH_VALUE"
"""


def auth_wrapper_with_auth(target: str, wrapper_path, header_path,
                           actor=None):
    """Per-run wrapper + header file for a tool with NO config-file
    channel (ffuf, sqlmap, gobuster). Returns (wrapper_path,
    header_path, auth_flag_hint) or (None, None, None) when no auth
    material exists for the target. Both files are 0600; the caller
    MUST delete both when the run finishes. The header file holds the
    full "Authorization: Basic ..." (or "Bearer ...") line. The
    wrapper reads it and passes it to the tool via its -H / --headers
    flag -- the value is visible in the tool's argv while it runs
    (same-user ps only) but never in any persistent log. See the
    WRAPPER EXCEPTION note at the top of this Phase 2 section.
    """
    headers, _meta = auth_headers_for(target, actor=actor)
    lines = []
    if headers.get("Authorization"):
        lines.append("Authorization: %s" % headers["Authorization"])
    if headers.get("Cookie"):
        lines.append("Cookie: %s" % headers["Cookie"])
    if not lines:
        return None, None, None
    header_path = Path(header_path)
    header_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    os.chmod(header_path, 0o600)
    wrapper_path = Path(wrapper_path)
    wrapper_path.write_text(AUTH_WRAPPER_TEMPLATE, encoding="utf-8")
    os.chmod(wrapper_path, 0o600)
    return wrapper_path, header_path, None


# Flag each wrapper tool takes for its header (verified against --help text).
_WRAPPER_FLAG = {"sqlmap": "--headers", "arjun": "--headers"}


def _unwired_reason(tool: str) -> str:
    """Named reason when a tool has no auth channel: an unverified channel
    (wpscan) is distinct from a tool that was never wired."""
    if (tool or "").lower() in UNVERIFIED_AUTH_TOOLS:
        return "tool-auth-channel-unverified"
    return "tool-not-wired-for-auth"


def auth_channel_paths(tool: str, run_dir):
    """Deterministic temp file paths for a tool's auth channel.

    The same paths are used by auth_channel_for_tool (proposal, no
    files built) and auth_config_for_tool (build, after approval),
    so the proposal's command and the executed command agree.
    """
    run_dir = Path(run_dir)
    tool = (tool or "").lower()
    if tool == "nuclei":
        return {"config_path": run_dir / "nuclei-auth-config.yaml"}
    if tool == "dalfox":
        return {"config_path": run_dir / "dalfox-auth-config.json"}
    if tool == "httpx":
        return {"config_path": run_dir / "httpx-auth-config.yaml"}
    if tool == "nikto":
        return {"config_path": run_dir / "nikto-auth.conf"}
    if tool in ("ffuf", "gobuster", "sqlmap", "katana", "arjun"):
        return {"wrapper_path": run_dir / ("%s-auth-wrapper.sh" % tool),
                "header_path": run_dir / ("%s-auth-header.txt" % tool)}
    return {}


def auth_channel_for_tool(target: str, tool: str, run_dir, actor=None):
    """Describe the auth channel for a HexStrike tool WITHOUT building
    any file (proposal-time). Returns a dict:
      {"kind": "config", "config_path": ..., "flag": "-config",
       "mechanisms": [...]}        -- dalfox, httpx, nikto
      {"kind": "wrapper", "wrapper_path": ..., "header_path": ...,
       "flag": "-H"|"--headers", "mechanisms": [...]}
                                            -- ffuf, gobuster, sqlmap
      {"kind": "none", "mechanisms": [], "reason": ...}
                                            -- no auth material, or
                                              the tool is not wired
    The returned command fragments contain only FILE PATHS -- no
    credential value. The `flag` for a config tool is the flag the
    tool takes for its config file; for a wrapper tool it is the
    flag the WRAPPER passes to the tool (-H for ffuf/gobuster,
    --headers for sqlmap). Use auth_config_for_tool to actually
    build the files after the human approves.
    """
    tool = (tool or "").lower()
    paths = auth_channel_paths(tool, run_dir)
    if not paths:
        return {"kind": "none", "mechanisms": [],
                "reason": _unwired_reason(tool)}
    headers, _meta = auth_headers_for(target, actor=actor)
    if not headers:
        return {"kind": "none", "mechanisms": [],
                "reason": "no-auth-material"}
    if "config_path" in paths:
        return {"kind": "config", "config_path": str(paths["config_path"]),
                "flag": ("--config" if tool == "dalfox" else "-config"),
                "mechanisms": ["header-config"]}
    flag = _WRAPPER_FLAG.get(tool, "-H")
    return {"kind": "wrapper",
            "wrapper_path": str(paths["wrapper_path"]),
            "header_path": str(paths["header_path"]),
            "flag": flag, "mechanisms": ["wrapper-%s" % flag]}


def auth_config_for_tool(target: str, tool: str, run_dir, actor=None):
    """Build the auth channel files for a HexStrike tool (after the
    human approves). Returns the same dict shape as
    auth_channel_for_tool, but the files now exist. `run_dir` is the
    directory the temp files are written to (the caller deletes them
    when the run finishes). The returned command fragments contain
    only FILE PATHS -- no credential value.
    """
    tool = (tool or "").lower()
    paths = auth_channel_paths(tool, run_dir)
    if not paths:
        return {"kind": "none", "mechanisms": [],
                "reason": _unwired_reason(tool)}
    if "config_path" in paths:
        if tool == "nuclei":
            path = nuclei_config_with_auth(target, paths["config_path"])
            if path is None:
                return {"kind": "none", "mechanisms": [],
                        "reason": "no-auth-material"}
            return {"kind": "config", "config_path": str(path),
                    "flag": "-config", "mechanisms": ["header-config"]}
        if tool == "dalfox":
            path = dalfox_config_with_auth(
                target, paths["config_path"], actor=actor)
            if path is None:
                return {"kind": "none", "mechanisms": [],
                        "reason": "no-auth-material"}
            return {"kind": "config", "config_path": str(path),
                    "flag": "--config", "mechanisms": ["header-config"]}
        if tool == "httpx":
            path = httpx_config_with_auth(
                target, paths["config_path"], actor=actor)
            if path is None:
                return {"kind": "none", "mechanisms": [],
                        "reason": "no-auth-material"}
            return {"kind": "config", "config_path": str(path),
                    "flag": "-config", "mechanisms": ["header-config"]}
        if tool == "nikto":
            path, mechanisms = nikto_config_with_auth(
                target, paths["config_path"], actor=actor)
            if path is None:
                return {"kind": "none", "mechanisms": mechanisms,
                        "reason": "no-auth-material"}
            return {"kind": "config", "config_path": str(path),
                    "flag": "-config", "mechanisms": mechanisms}
    wrapper, header, _hint = auth_wrapper_with_auth(
        target, paths["wrapper_path"], paths["header_path"], actor=actor)
    if wrapper is None:
        return {"kind": "none", "mechanisms": [],
                "reason": "no-auth-material"}
    flag = _WRAPPER_FLAG.get(tool, "-H")
    return {"kind": "wrapper", "wrapper_path": str(wrapper),
            "header_path": str(header), "flag": flag,
            "mechanisms": ["wrapper-%s" % flag]}


# --- Login prompts (Phase 2, B1) ------------------------------------

LOGIN_PROMPT_TEMPLATES = {
    "form": {
        "kind": "form",
        "login_url": "https://target.example.com/login",
        "method": "POST",
        "fields": {"username": "email", "password": "password",
                   "totp": "otp"},
        "csrf_field": "csrf_token",
        "success_signal": {"status": 200,
                           "url_contains": "/dashboard",
                           "body_contains": "Welcome"},
        "notes": ("Website login (form). The human edits login_url, "
                  "the field names, the CSRF field name, and the "
                  "success signal for the real target. The MCP fetches "
                  "the login page, parses the CSRF token + cookies, "
                  "submits the credentials + token together, and "
                  "checks the success signal."),
    },
    "api": {
        "kind": "api",
        "login_url": "https://target.example.com/api/auth/login",
        "method": "POST",
        "fields": {"username": "email", "password": "password",
                   "totp": "otp"},
        "success_signal": {"status": 200,
                           "body_contains": "token"},
        "notes": ("API login (JSON). The human edits login_url, the "
                  "JSON field names, and the success signal. The MCP "
                  "POSTs JSON credentials and checks the response for "
                  "a session token/cookie."),
    },
    "sso": {
        "kind": "sso",
        "login_url": "https://target.example.com/login",
        "method": "GET",
        "fields": {},
        "success_signal": {"status": 200,
                           "url_contains": "/dashboard"},
        "notes": ("SSO / Cognito-style / IAM Identity Center-style "
                  "login. The MCP does NOT automate an IdP redirect "
                  "flow (it needs a human in a browser). INSTEAD: the "
                  "human signs in once in their own browser, captures "
                  "the session cookie / bearer token, and stores it "
                  "as a replay session (see replay-session). The MCP "
                  "then uses the replay session for every request."),
    },
    "bearer": {
        "kind": "bearer",
        "login_url": "",
        "method": "",
        "fields": {},
        "success_signal": {"status": 200},
        "notes": ("Bearer-token auth. There is no login step -- the "
                  "token IS the credential. The human stores the "
                  "token as a replay session (bearer) and the MCP "
                  "sends 'Authorization: Bearer <token>' on every "
                  "request."),
    },
}


def login_prompt_template(kind: str):
    """A worked login-prompt template (form / api / sso / bearer)
    for the human to copy and edit. Returns a deep copy (never the
    live template)."""
    import copy
    template = LOGIN_PROMPT_TEMPLATES.get((kind or "").lower())
    if template is None:
        return None
    return copy.deepcopy(template)


def _prompts_for_target(target: str):
    """(data, source) for the login-prompt file of a target."""
    path, source = _json_source_for(LOGIN_PROMPTS_JSON, target)
    if source not in ("per-target", "shared-fresh") or not path.exists():
        return {}, source
    data = _read_json_file(path)
    if not isinstance(data, dict):
        return {}, source
    return data, source


def login_prompt_for(target: str, role: str):
    """The human-written login prompt for (target, role), or None.

    Stored in .target-login-prompts.json (0600) as
    {"<ROLE>": {prompt...}}. A shared file that predates the current
    scope is STALE and is refused. The prompt is REQUIRED for an app
    login -- without it the MCP cannot log in (it never guesses a
    login flow).
    """
    if not _creds_scope_ok(target):
        return None
    data, _source = _prompts_for_target(target)
    prompt = data.get((role or "").upper())
    if not isinstance(prompt, dict):
        return None
    return prompt


def save_login_prompt(target: str, role: str, prompt: dict):
    """Store a human-written login prompt for (target, role).

    Writes to the per-target prompt file (0600). The caller is the
    console acting on the human's instruction -- the MCP never
    invents a login prompt. Returns the file path.
    """
    path = LOGIN_PROMPTS_JSON.with_name(
        LOGIN_PROMPTS_JSON.stem + "-%s.json" % sanitize_target(target))
    data = _read_json_file(path) if path.exists() else {}
    if not isinstance(data, dict):
        data = {}
    data[(role or "").upper()] = prompt
    return _write_json_0600(path, data)


# --- Learned login skill files (Phase 2, B2) ------------------------


def _skills_for_target(target: str):
    """(data, source) for the login-skill file of a target."""
    path, source = _json_source_for(LOGIN_SKILLS_JSON, target)
    if source not in ("per-target", "shared-fresh") or not path.exists():
        return {}, source
    data = _read_json_file(path)
    if not isinstance(data, dict):
        return {}, source
    return data, source


def login_skill_for(target: str, role: str):
    """The learned login skill for (target, role), or None.

    A skill records the step sequence that WORKED on a previous run,
    so a later run applies it directly and skips discovery. Format:
    {"<ROLE>": {"steps": [{"method": "GET", "url": "...",
    "note": "..."}, ...], "success_signal": {...},
    "learned_at": "...", "last_used": "...", "use_count": 0}}.
    """
    if not _creds_scope_ok(target):
        return None
    data, _source = _skills_for_target(target)
    skill = data.get((role or "").upper())
    if not isinstance(skill, dict) or not skill.get("steps"):
        return None
    return skill


def record_login_skill(target: str, role: str, steps, success_signal):
    """Record (or overwrite) the learned login skill for a role.

    Called after a login SUCCEEDS -- the recorded steps are the ones
    that actually worked. Writes to the per-target skill file (0600).
    Returns the file path, or None when the target is not in scope.
    """
    if not _creds_scope_ok(target):
        return None
    path = LOGIN_SKILLS_JSON.with_name(
        LOGIN_SKILLS_JSON.stem + "-%s.json" % sanitize_target(target))
    data = _read_json_file(path) if path.exists() else {}
    if not isinstance(data, dict):
        data = {}
    now = datetime.now(timezone.utc).isoformat()
    role = (role or "").upper()
    previous = data.get(role) if isinstance(data.get(role), dict) else {}
    data[role] = {
        "steps": steps,
        "success_signal": success_signal or {},
        "learned_at": previous.get("learned_at") or now,
        "last_used": now,
        "use_count": (previous.get("use_count") or 0) + 1,
    }
    return _write_json_0600(path, data)


# --- CSRF handling (Phase 2, E3 -- Verdict-built; neither vendor
# documents it. Standard practice: fetch the login page, parse the
# token + cookies, submit them together.) ----------------------------


class _CSRFInputParser(html.parser.HTMLParser):
    """Collect hidden <input> fields (CSRF tokens live here)."""

    def __init__(self):
        super().__init__()
        self.hidden = {}

    def handle_starttag(self, tag, attrs):
        if tag.lower() != "input":
            return
        d = dict(attrs)
        if (d.get("type") or "").lower() == "hidden" and d.get("name"):
            self.hidden[d["name"]] = d.get("value", "")


CSRF_FIELD_NAMES = ("csrf_token", "csrf-token", "_csrf", "_token",
                    "authenticity_token", "__RequestVerificationToken",
                    "csrfmiddlewaretoken", "xsrf_token")


def _cookie_header_from_set_cookie(set_cookie_values):
    """Collapse Set-Cookie headers into one request Cookie header.

    A response may set the SAME cookie name twice (DVWA's login page emits
    two different PHPSESSID values on a plain GET: the page's own session
    plus a security-level session). Joining both into "PHPSESSID=a;
    PHPSESSID=b" is ambiguous -- the server binds the CSRF token to one
    session while the client offers both, and the login POST is then
    rejected with a redirect back to login.php. Per RFC 6265 a later
    Set-Cookie for the same name REPLACES the earlier one, so drop the
    earlier value (last wins). Names/values keep the same split at ";" that
    the rest of this module uses (attributes are discarded)."""
    jar = {}
    for raw in set_cookie_values or []:
        if not raw or not str(raw).strip():
            continue
        pair = str(raw).split(";", 1)[0].strip()
        name, sep, value = pair.partition("=")
        if not sep or not name:
            continue
        jar[name] = value
    return "; ".join("%s=%s" % (k, v) for k, v in jar.items())


def _merge_cookie_strings(*cookie_strings):
    """Merge request Cookie strings, later values replacing earlier ones."""
    jar = {}
    for raw in cookie_strings:
        for pair in str(raw or "").split(";"):
            name, sep, value = pair.strip().partition("=")
            if sep and name:
                jar[name] = value
    return "; ".join("%s=%s" % (k, v) for k, v in jar.items())


def _tls_context(verify: bool):
    """TLS context for a login request. Verification is ON by default. It is
    turned off only when the human-written login prompt sets
    "tls_verify": false (a lab/demo site with a self-signed or mismatched
    certificate). The caller passes verify=False only for an in-scope host."""
    if verify:
        return ssl.create_default_context()
    return ssl._create_unverified_context()


def csrf_fetch(login_url: str, timeout=30, headers=None, tls_verify=True):
    """Fetch a login page and parse its CSRF token + cookies.

    `headers` (optional) are extra request headers -- the caller
    passes the Basic Auth header when the target sits behind Basic
    Auth (otherwise the fetch gets a 401 and no token is found).
    Returns {"token": str|None, "token_field": str|None,
             "cookies": "name=value; ..." | None, "status": int|None,
             "error": str|None}. Pure stdlib (http.client). The token
    is returned in memory -- the caller submits it with the login
    and never logs it.
    """
    parsed = urllib.parse.urlparse(login_url or "")
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return {"token": None, "token_field": None, "cookies": None,
                "status": None, "error": "bad-login-url"}
    path = parsed.path or "/"
    if parsed.query:
        path += "?" + parsed.query
    try:
        if parsed.scheme == "https":
            ctx = _tls_context(tls_verify)
            conn = http.client.HTTPSConnection(
                parsed.hostname, parsed.port or 443, timeout=timeout,
                context=ctx)
        else:
            conn = http.client.HTTPConnection(
                parsed.hostname, parsed.port or 80, timeout=timeout)
        req_headers = {"User-Agent": "Verdict/1.0"}
        for key, value in (headers or {}).items():
            if key.lower() in ("authorization", "cookie"):
                req_headers[key] = value
        conn.request("GET", path, headers=req_headers)
        resp = conn.getresponse()
        body = resp.read().decode("utf-8", "replace")
        resp_headers = {k.lower(): v for k, v in resp.getheaders()}
        cookies = [value for header, value in resp.getheaders()
                   if header.lower() == "set-cookie"]
        conn.close()
    except Exception as exc:
        return {"token": None, "token_field": None, "cookies": None,
                "status": None, "error": "fetch-failed: %s" % type(exc).__name__}
    parser = _CSRFInputParser()
    try:
        parser.feed(body)
    except Exception as _exc:
        _degraded.note('target_credentials', _exc)
        pass
    token = None
    token_field = None
    for name in CSRF_FIELD_NAMES:
        for key, value in parser.hidden.items():
            if key == name or key.lower() == name.lower():
                token, token_field = value, key
                break
        if token is not None:
            break
    if token is None and parser.hidden:
        # Fall back to the first hidden field (many apps name the
        # token something custom). The login prompt can pin the field.
        token_field, token = next(iter(parser.hidden.items()))
    return {"token": token, "token_field": token_field,
            "cookies": _cookie_header_from_set_cookie(cookies) or None,
            "status": resp.status, "error": None,
            "body": body, "resp_headers": resp_headers}


# --- Session-expiry probe (Phase 2, E1 -- Verdict-built; AWS does
# not document session-expiry detection.) ----------------------------


TARGET_SETTINGS_JSON = PIPELINE_DIR / ".target-settings.json"


def target_tls_verify(target: str) -> bool:
    """Per-target TLS verification for basic-auth detection and probing.
    Read from .target-settings.json as {"<host>": {"tls_verify": false}}.
    Verification stays ON unless that file explicitly turns it off for this
    host (a lab site with an untrusted certificate)."""
    try:
        data = json.loads(TARGET_SETTINGS_JSON.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        # Verification stays ON on any read problem (the safe default);
        # a corrupt settings file is recorded, never silently ignored (H2).
        _degraded.note('target_credentials', exc,
                       detail="target settings file")
        return True
    entry = (data or {}).get(sanitize_target(target)) or {}
    return entry.get("tls_verify") is not False


def _basic_challenge_realm(value: str):
    """'Basic realm="x"' -> 'x'. None when the challenge is not Basic."""
    v = (value or "").strip()
    if not v.lower().startswith("basic"):
        return None
    m = re.search(r'realm\s*=\s*"?([^",]*)"?', v, flags=re.I)
    return m.group(1).strip() if m else ""


def _send_get(target: str, headers, timeout, tls_verify):
    """One GET to the target's scope path. Returns (status, www_authenticate
    values, error). Only the Authorization header is ever sent from `headers`.
    """
    target = (target or "").strip()
    if target and "://" not in target:
        target = "http://" + target
    parsed = urllib.parse.urlparse(target)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return None, [], "bad-target-url"
    path = parsed.path or "/"
    if parsed.query:
        path += "?" + parsed.query
    try:
        if parsed.scheme == "https":
            conn = http.client.HTTPSConnection(
                parsed.hostname, parsed.port or 443, timeout=timeout,
                context=_tls_context(tls_verify))
        else:
            conn = http.client.HTTPConnection(
                parsed.hostname, parsed.port or 80, timeout=timeout)
        req = {"User-Agent": "Verdict/1.0"}
        for key, value in (headers or {}).items():
            if key.lower() == "authorization":
                req[key] = value
        conn.request("GET", path, headers=req)
        resp = conn.getresponse()
        resp.read(65536)
        status = resp.status
        www = [v for k, v in resp.getheaders() if k.lower() == "www-authenticate"]
        conn.close()
        return status, www, None
    except ssl.SSLError:
        return None, [], "tls-certificate-not-trusted"
    except Exception as exc:
        return None, [], type(exc).__name__


def probe_basic_auth(target: str, headers, timeout=30, tls_verify=None):
    """Acceptance check for a Basic Auth header. Returns {"accepted", "status",
    "evidence"}. Rejected when the server answers 401 OR answers with a Basic
    challenge again -- anything else means the credentials were accepted. The
    body is never inspected, so a login form does not count against Basic."""
    tv = target_tls_verify(target) if tls_verify is None else tls_verify
    status, www, err = _send_get(target, headers, timeout, tv)
    if err:
        return {"accepted": False, "status": None,
                "evidence": "probe-failed: %s" % err}
    challenged_again = any(_basic_challenge_realm(w) is not None for w in www)
    if status == 401 or challenged_again:
        return {"accepted": False, "status": status,
                "evidence": "http-%s basic-challenge-again" % status}
    return {"accepted": True, "status": status, "evidence": "http-%d" % status}


def detect_basic_auth(target: str, timeout=30) -> dict:
    """Ask the TARGET whether it requires Basic Auth: one unauthenticated GET
    to the scope path. A 401 with a Basic WWW-Authenticate challenge means
    required. Never sends a credential."""
    tv = target_tls_verify(target)
    status, www, err = _send_get(target, {}, timeout, tv)
    if err:
        return {"challenged": None, "status": None, "realm": None,
                "evidence": "detect-failed: %s" % err}
    realms = [r for r in (_basic_challenge_realm(w) for w in www) if r is not None]
    if status == 401 and realms:
        return {"challenged": True, "status": 401, "realm": realms[0],
                "evidence": "HTTP 401 Basic challenge (realm=%s)" % realms[0]}
    if status == 401:
        schemes = sorted({w.split(None, 1)[0] for w in www if w.strip()})
        return {"challenged": False, "status": 401, "realm": None,
                "evidence": ("HTTP 401 with no Basic challenge (schemes: %s)"
                             % (", ".join(schemes) or "none"))}
    return {"challenged": False, "status": status, "realm": None,
            "evidence": "HTTP %s, no Basic challenge" % status}


def basic_auth_state(target: str) -> dict:
    """What the target requires for Basic Auth, decided by the target itself.
    state: 'Not required' | 'Success' | 'Failed' | 'Unverified'.
    reason is set for Failed/Unverified. Stored credentials are used only
    when the target challenges; they are never sent otherwise."""
    det = detect_basic_auth(target)
    if det["challenged"] is None:
        return {"state": "Unverified", "reason": "basic-detect-failed",
                "evidence": det["evidence"], "detect": det}
    if not det["challenged"]:
        return {"state": "Not required", "reason": None,
                "evidence": ("target does not challenge with Basic (%s); any "
                             "stored basic credentials are not sent"
                             % det["evidence"]), "detect": det}
    creds = load_target_credentials(target)
    if not creds["basic_auth"]:
        return {"state": "Failed", "reason": "basic-auth-required-no-credentials",
                "evidence": ("target requires Basic auth (realm=%s) but no "
                             "credentials are stored for it" % det["realm"]),
                "detect": det}
    headers, _meta = auth_headers_for(target)
    probe = probe_basic_auth(target, headers)
    if probe["accepted"]:
        return {"state": "Success", "reason": None,
                "evidence": ("Basic auth accepted (realm=%s, %s)"
                             % (det["realm"], probe["evidence"])),
                "detect": det}
    return {"state": "Failed", "reason": "basic-auth-rejected",
            "evidence": ("Basic credentials rejected (realm=%s, %s)"
                         % (det["realm"], probe["evidence"])),
            "detect": det}


def session_tls_verify(target: str, role) -> bool:
    """TLS verification for the replay probe: follows the role's login prompt
    (tls_verify:false is an explicit opt-in). Default True."""
    prompt = login_prompt_for(target, role) if role else None
    return (prompt or {}).get("tls_verify") is not False


def probe_session_alive(target: str, headers, timeout=30,
                        probe_url=None, tls_verify=True):
    """Probe whether a session is still alive.

    Makes one GET to `probe_url` (or the target's base URL when no
    probe URL is given) with the given headers. The probe URL should
    be a page that REQUIRES the session (e.g. the post-login landing
    page from the login prompt's success signal) -- probing the
    login page itself cannot detect a dead session, because the
    login page returns 200 with valid Basic Auth regardless of the
    session cookie. Returns {"alive": bool, "status": int|None,
    "evidence": str}. A session is EXPIRED when the response is a
    401, redirects to a login page, or the body carries a
    session-expired / sign-in marker. A 200 that does not look like
    a login page is ALIVE.
    """
    parsed = urllib.parse.urlparse(probe_url or target or "")
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return {"alive": False, "status": None,
                "evidence": "bad-target-url"}
    path = parsed.path or "/"
    try:
        if parsed.scheme == "https":
            ctx = _tls_context(tls_verify)
            conn = http.client.HTTPSConnection(
                parsed.hostname, parsed.port or 443, timeout=timeout,
                context=ctx)
        else:
            conn = http.client.HTTPConnection(
                parsed.hostname, parsed.port or 80, timeout=timeout)
        safe_headers = {"User-Agent": "Verdict/1.0"}
        for key, value in (headers or {}).items():
            if key.lower() in ("authorization", "cookie"):
                safe_headers[key] = value
        conn.request("GET", path, headers=safe_headers)
        resp = conn.getresponse()
        body = resp.read().decode("utf-8", "replace")
        location = resp.getheader("Location") or ""
        status = resp.status
        conn.close()
    except Exception as exc:
        return {"alive": False, "status": None,
                "evidence": "probe-failed: %s" % type(exc).__name__}
    if status == 401:
        return {"alive": False, "status": status,
                "evidence": "http-401"}
    if status in (301, 302, 303, 307, 308):
        loc = location.lower()
        if LOGIN_PATH_RE.search(loc):
            return {"alive": False, "status": status,
                    "evidence": "redirect-to-login: %s" % location}
        return {"alive": True, "status": status,
                "evidence": "redirect-not-login"}
    lowered = body.lower()
    for marker in ("session expired", "session has expired",
                   "please log in", "please sign in",
                   "your session has timed out"):
        if marker in lowered:
            return {"alive": False, "status": status,
                    "evidence": "body-marker: %s" % marker}
    # A login page is itself evidence the session did not
    # authenticate us: a live session would have been redirected
    # away from the login page (or the page would not render a
    # login form). This matters when the probe URL IS the login
    # page (no landing page known for the actor) -- the login form
    # is returned with a 200 even though the session is dead.
    if ('type="password"' in lowered or "type='password'" in lowered
            or 'name="password"' in lowered
            or 'name="email"' in lowered and "<form" in lowered):
        return {"alive": False, "status": status,
                "evidence": "login-page-rendered"}
    return {"alive": True, "status": status, "evidence": "http-200-ok"}


def _session_probe_url(target: str, role: str):
    """The URL to probe for session liveness (Phase 2, E1). The
    post-login landing page from the role's login prompt
    (success_signal url_contains) when one is known -- that page
    requires the session -- else the target itself."""
    prompt = login_prompt_for(target, role) if role else None
    landing = (prompt or {}).get("success_signal", {}).get("url_contains")
    if landing:
        # The session was minted by the login URL, so probe the SAME origin
        # the login ran on (a scope target on another port/scheme cannot
        # carry this session).
        base = urllib.parse.urlparse(
            (prompt or {}).get("login_url") or target or "")
        if base.scheme and base.hostname:
            root = "%s://%s" % (base.scheme, base.hostname)
            if base.port:
                root += ":%d" % base.port
            return root + (landing if landing.startswith("/")
                           else "/" + landing)
    return target


def ensure_session(target: str, role: str):
    """Ensure a valid session for (target, role).

    Probes the stored replay session (at the post-login landing page
    when the login prompt names one); when it is expired, attempts
    ONE re-login (the login flow for the role); when that fails too,
    returns the named failure 'session-expired-relogin-failed'.
    Returns (headers_dict, status, evidence) where status is one of
    "ok" | "relogged-in" | "no-session" | "session-expired-relogin-failed".
    """
    headers, meta = auth_headers_for(target, actor=role)
    if not headers.get("Cookie") and not headers.get("Authorization"):
        return {}, "no-session", "no auth material for target"
    if (not headers.get("Cookie")
            and role in load_target_credentials(target)["app_accounts"]):
        # B5: this actor has an account but no session for it: one login.
        login = attempt_login(target, role,
                              timeout=AUTH_SIGNIN_ALLOWANCE_SECONDS)
        if login.get("ok") and login.get("session_cookie"):
            headers = dict(headers)
            headers["Cookie"] = login["session_cookie"]
            save_replay_session(target, cookie=login["session_cookie"],
                                actor=role, minted_by="ensure_session-login")
            return headers, "relogged-in", login.get("evidence") or "login ok"
        return headers, "session-expired-relogin-failed", (
            "no session for role %s; login failed: %s"
            % (role, login.get("reason") or "unknown"))
    probe_url = _session_probe_url(target, role)
    probe = probe_session_alive(target, headers, probe_url=probe_url)
    if probe["alive"]:
        return headers, "ok", probe["evidence"]
    if probe.get("status") is None:
        # A transport failure is not an expired session: it does not spend the
        # one re-login (B7). The caller may probe again.
        return headers, "probe-error", probe["evidence"]
    # Session expired -- one re-login attempt. The in-run sign-in
    # allowance is 1 hour (AUTH_SIGNIN_ALLOWANCE_SECONDS): a sign-in
    # that was only slow often succeeds with the extra time (AWS).
    login = attempt_login(target, role,
                          timeout=AUTH_SIGNIN_ALLOWANCE_SECONDS)
    if login.get("ok") and login.get("session_cookie"):
        headers = dict(headers)
        headers["Cookie"] = login["session_cookie"]
        # S7 (2026-11-29 bug hunt): the fresh session MUST be
        # persisted, or every later probe re-logs in again (the
        # stored replay session kept holding the dead cookie).
        # save_replay_session never logs the cookie value.
        save_replay_session(target, cookie=login["session_cookie"],
                            actor=role,
                            minted_by="ensure_session-relogin")
        return headers, "relogged-in", login.get("evidence") or "re-login ok"
    return headers, "session-expired-relogin-failed", (
        "session expired (%s); one re-login attempted and failed: %s"
        % (probe["evidence"], login.get("reason") or "unknown"))


# --- Deterministic login flow (Phase 2, B1/B2) -----------------------


def _http_request(method, url, body=None, headers=None, timeout=60,
                  tls_verify=True):
    """One HTTP request (stdlib). Returns (status, resp_headers dict,
    location, body_text) or (None, {}, None, error-string)."""
    parsed = urllib.parse.urlparse(url or "")
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return None, {}, None, "bad-url"
    path = parsed.path or "/"
    if parsed.query:
        path += "?" + parsed.query
    try:
        if parsed.scheme == "https":
            ctx = _tls_context(tls_verify)
            conn = http.client.HTTPSConnection(
                parsed.hostname, parsed.port or 443, timeout=timeout,
                context=ctx)
        else:
            conn = http.client.HTTPConnection(
                parsed.hostname, parsed.port or 80, timeout=timeout)
        conn.request(method, path, body=body, headers=headers or {})
        resp = conn.getresponse()
        data = resp.read().decode("utf-8", "replace")
        hdrs = {}
        for key, value in resp.getheaders():
            hdrs.setdefault(key.lower(), []).append(value)
        location = resp.getheader("Location")
        status = resp.status
        conn.close()
        return status, hdrs, location, data
    except Exception as exc:
        return None, {}, None, "%s" % type(exc).__name__


def _success_matches(signal, status, location, body):
    """Does a response match a login prompt's success_signal?"""
    signal = signal or {}
    if not any(signal.get(k) for k in ("status", "url_contains", "body_contains")):
        # B1: a login with no success signal cannot be verified. An empty signal
        # used to match every response, so a rejected login counted as a success.
        return False
    if signal.get("status") is not None and status != signal["status"]:
        return False
    if signal.get("url_contains"):
        if signal["url_contains"] not in (location or ""):
            # Also accept it in the body (some apps render the
            # dashboard inline instead of redirecting).
            if signal["url_contains"] not in body:
                return False
    if signal.get("body_contains"):
        if signal["body_contains"] not in body:
            return False
    return True


def _is_2fa_response(status, location, body):
    """Heuristic: does this response ask for a second factor?"""
    loc = (location or "").lower()
    if any(p in loc for p in ("/2fa", "/verify", "/otp", "/mfa",
                              "/totp", "/two-factor")):
        return True
    lowered = (body or "").lower()
    markers = ("one-time code", "verification code", "enter the code",
               "two-factor", "two factor", "authenticator code",
               "enter otp")
    if any(m in lowered for m in markers):
        return True
    # Word-boundary match only: a bare "2fa" substring occurs inside random
    # base64/JWT text and must not be read as a second-factor prompt.
    return re.search(r"(?<![a-z0-9])2fa(?![a-z0-9])", lowered) is not None


def mfa_action_url(login_url: str, location, body):
    """B4: where the second-factor code is POSTed. The login response usually
    redirects to the second-factor page (its Location), or the page carries a
    form whose action is that page. Falls back to the login URL."""
    if location:
        return urllib.parse.urljoin(login_url, location)
    match = re.search(r"<form[^>]*action=[\"']([^\"']+)[\"']", body or "", re.I)
    if match:
        return urllib.parse.urljoin(login_url, match.group(1))
    return login_url


# ======================================================================
# PHASE 2 email MFA (B4 full form). Two modes, both in this module.
#   MODE 1: a stored mailbox credential lets the tool read the one-time code
#           itself after the login POST. Only messages from the target's sender
#           that arrived after that POST are read.
#   MODE 2: no mailbox, or Mode 1 failed: the login stops with status
#           "waiting-for-input". A human submits the code through
#           submit_mfa_code(..., approved=True). The wait has a timeout.
# Named reasons (REASON_* below). The mailbox password, the code and the
# message body are never logged or returned. Evidence carries the code length
# and a timestamp only. Extra reasons beyond the four named in the design:
# mfa-mailbox-insecure-transport (plaintext IMAP to a non-loopback host),
# mfa-mailbox-unreachable, mfa-no-pending-challenge.
# ======================================================================
import imaplib
import ipaddress
from datetime import timedelta
from email import message_from_bytes as _msg_from_bytes
from email.utils import parseaddr as _parseaddr

REASON_MFA_CODE_REQUIRED = "mfa-code-required"
REASON_MFA_CODE_EXPIRED = "mfa-code-expired"
REASON_MFA_CODE_REJECTED = "mfa-code-rejected"
REASON_MFA_NO_PENDING = "mfa-no-pending-challenge"
REASON_MAILBOX_AUTH_FAILED = "mfa-mailbox-auth-failed"
REASON_MAILBOX_NO_CODE = "mfa-mailbox-no-code-within-timeout"
REASON_MAILBOX_NOT_CONFIGURED = "mfa-mailbox-not-configured"
REASON_MAILBOX_PROVIDER_TERMS = "mfa-provider-terms-restricted"
REASON_MAILBOX_INSECURE = "mfa-mailbox-insecure-transport"
REASON_MAILBOX_UNREACHABLE = "mfa-mailbox-unreachable"

MAILBOX_ENV = PIPELINE_DIR / ".target-mailbox.env"
MFA_PENDING_JSON = PIPELINE_DIR / ".target-mfa-pending.json"
PROVIDER_BACKENDS = ("yopmail", "tempmail", "tempmail-io", "tempmail-org")
# A code is a 4-8 digit number that follows a "code"/"otp"/"passcode" label.
# A bare number (a year, an order id) is never taken as a code.
CODE_PATTERN = re.compile(r"(?i)\b(?:code|otp|passcode)\b[^0-9]{0,40}(\d{4,8})(?!\d)")


class MailboxError(Exception):
    """A Mode 1 failure carrying its named reason."""

    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


def _mfa_wait_seconds() -> int:
    """Manual-code wait (expiry of a pending challenge). Default 300 s."""
    try:
        return max(1, int(os.environ.get("VERDICT_MFA_WAIT_SECONDS", "300")))
    except ValueError:
        return 300


def _mailbox_timeout() -> float:
    """How long Mode 1 polls for the code. Default 120 s."""
    try:
        return max(0.0, float(os.environ.get("VERDICT_MFA_MAILBOX_TIMEOUT", "120")))
    except ValueError:
        return 120.0


def _mailbox_poll() -> float:
    try:
        return max(0.05, float(os.environ.get("VERDICT_MFA_POLL_SECONDS", "2")))
    except ValueError:
        return 2.0


def _is_loopback(host: str) -> bool:
    if (host or "").lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _mailbox_config(target: str):
    """The mailbox stored for this target (0600, per-target like the other
    credentials), or None. The mailbox is NOT a scope target: its host is never
    added to scope, and it is used only for this target's own login."""
    if not _creds_scope_ok(target):
        return None
    path, source = _cred_source_for(MAILBOX_ENV, target)
    if source not in ("per-target", "shared-fresh") or not path.exists():
        return None
    vals = _read_env_file(path)
    host = (vals.get("MAILBOX_HOST") or "").strip()
    user = vals.get("MAILBOX_USER") or ""
    password = vals.get("MAILBOX_PASS") or ""
    sender = (vals.get("MAILBOX_SENDER") or "").strip().lower()
    if not (host and user and password and sender):
        return None
    return {
        "backend": (vals.get("MAILBOX_BACKEND") or "imap").strip().lower(),
        "host": host,
        "port": (vals.get("MAILBOX_PORT") or "").strip(),
        "user": user,
        "password": password,
        "sender": sender,
        "tls": (vals.get("MAILBOX_TLS") or "true").strip().lower() != "false",
        "tls_verify": (vals.get("MAILBOX_TLS_VERIFY") or "true").strip().lower() != "false",
    }


class MailboxBackend:
    """One interface, several backends. baseline() runs BEFORE the login POST and
    returns the highest message UID; read_code_after() returns (code, arrived_iso)
    only for messages newer than that baseline and not older than the POST."""
    name = "base"

    def baseline(self, cfg):
        raise MailboxError(REASON_MAILBOX_NOT_CONFIGURED)

    def read_code_after(self, cfg, baseline, post_sent_at, timeout):
        raise MailboxError(REASON_MAILBOX_NOT_CONFIGURED)


class ProviderStubBackend(MailboxBackend):
    """Temp-mail / YOPmail providers. Not built, on purpose: temp-mail.io's terms
    restrict data access to its own website, extension and Telegram bot (its API
    needs a premium key); YOPmail's terms are unclear; temp-mail.org returned 403.
    No scraper exists and no request is made. Every call returns the named reason.
    Note: a public inbox can be read by anyone who knows its address, so a code sent
    there is not private. Mode 1 is IMAP on a mailbox the user owns."""
    name = "provider"

    def baseline(self, cfg):
        raise MailboxError(REASON_MAILBOX_PROVIDER_TERMS)

    def read_code_after(self, cfg, baseline, post_sent_at, timeout):
        raise MailboxError(REASON_MAILBOX_PROVIDER_TERMS)


class IMAPBackend(MailboxBackend):
    """IMAP for a mailbox the user controls. Plaintext only to a loopback host;
    otherwise TLS (MAILBOX_TLS=false refused for remote hosts)."""
    name = "imap"

    def baseline(self, cfg):
        conn = _imap_connect(cfg)
        try:
            return _imap_max_uid(conn)
        finally:
            _imap_logout(conn)

    def read_code_after(self, cfg, baseline, post_sent_at, timeout):
        deadline = time.time() + timeout
        while True:
            conn = _imap_connect(cfg)
            try:
                hit = _imap_scan(conn, baseline, post_sent_at, cfg["sender"])
            finally:
                _imap_logout(conn)
            if hit is not None:
                return hit
            remaining = deadline - time.time()
            if remaining <= 0:
                raise MailboxError(REASON_MAILBOX_NO_CODE)
            time.sleep(min(_mailbox_poll(), remaining))


def _backend_for(cfg):
    if cfg is None:
        return None
    if cfg["backend"] == "imap":
        return IMAPBackend()
    if cfg["backend"] in PROVIDER_BACKENDS:
        return ProviderStubBackend()
    return None


def _imap_connect(cfg):
    if not cfg["tls"] and not _is_loopback(cfg["host"]):
        raise MailboxError(REASON_MAILBOX_INSECURE)
    try:
        if cfg["tls"]:
            conn = imaplib.IMAP4_SSL(cfg["host"], int(cfg["port"] or 993),
                                     ssl_context=_tls_context(cfg["tls_verify"]),
                                     timeout=20)
        else:
            conn = imaplib.IMAP4(cfg["host"], int(cfg["port"] or 143), timeout=20)
    except (OSError, ValueError):
        raise MailboxError(REASON_MAILBOX_UNREACHABLE) from None
    try:
        conn.login(cfg["user"], cfg["password"])
        conn.select("INBOX", readonly=True)
    except imaplib.IMAP4.error:
        _imap_logout(conn)
        raise MailboxError(REASON_MAILBOX_AUTH_FAILED) from None
    except OSError:
        _imap_logout(conn)
        raise MailboxError(REASON_MAILBOX_UNREACHABLE) from None
    return conn


def _imap_logout(conn):
    try:
        conn.logout()
    except Exception as exc:
        _degraded.note('target_credentials', exc, detail="imap logout")


def _imap_uids(conn):
    _typ, data = conn.uid("SEARCH", None, "ALL")
    raw = (data[0] or b"") if data else b""
    return sorted(int(x) for x in raw.split() if x.isdigit())


def _imap_max_uid(conn) -> int:
    uids = _imap_uids(conn)
    return max(uids) if uids else 0


def _internaldate_epoch(line):
    match = re.search(rb'INTERNALDATE "([^"]+)"', line or b"")
    if not match:
        return None
    try:
        when = datetime.strptime(match.group(1).decode("ascii"), "%d-%b-%Y %H:%M:%S %z")
    except ValueError:
        return None
    return int(when.timestamp())


def _code_from_message(raw, sender):
    """The code in a message from `sender`, or None. The body stays local."""
    try:
        msg = _msg_from_bytes(raw)
    except Exception as exc:
        _degraded.note('target_credentials', exc, detail="mailbox message parse")
        return None
    _name, addr = _parseaddr(msg.get("From", "") or "")
    if addr.lower() != sender:
        return None
    parts = msg.walk() if msg.is_multipart() else [msg]
    texts = []
    for part in parts:
        if part.get_content_type() == "text/plain":
            payload = part.get_payload(decode=True) or b""
            texts.append(payload.decode("utf-8", "replace"))
    match = CODE_PATTERN.search("\n".join(texts))
    return match.group(1) if match else None


def _scan_candidates(candidates, baseline, post_sent_at, sender):
    """(code, arrived_iso) from the first NEW matching message, or None.
    candidates: iterable of (uid, internal_epoch, raw_bytes). A message is new
    when its UID is above the baseline taken before the login POST AND it did not
    arrive before that POST. Anything older is never read."""
    floor_post = int(post_sent_at)
    for uid, internal, raw in sorted(candidates, key=lambda c: c[0]):
        if uid <= baseline or internal is None or internal < floor_post:
            continue
        code = _code_from_message(raw, sender)
        if code:
            arrived = datetime.fromtimestamp(internal, timezone.utc).isoformat()
            return code, arrived
    return None


def _imap_scan(conn, baseline, post_sent_at, sender):
    candidates = []
    for uid in _imap_uids(conn):
        if uid <= baseline:
            continue
        _typ, msg = conn.uid("FETCH", str(uid), "(INTERNALDATE BODY.PEEK[])")
        if not msg or not isinstance(msg[0], tuple):
            continue
        candidates.append((uid, _internaldate_epoch(msg[0][0]), msg[0][1]))
    return _scan_candidates(candidates, baseline, post_sent_at, sender)


def _mailbox_prepare(target: str, role: str):
    """Before the login POST: the mailbox baseline. 'reason' is set when Mode 1
    cannot run, with the named reason."""
    cfg = _mailbox_config(target)
    backend = _backend_for(cfg)
    if cfg is None:
        return {"cfg": None, "backend": None, "baseline": None,
                "reason": REASON_MAILBOX_NOT_CONFIGURED}
    if backend is None:
        return {"cfg": cfg, "backend": None, "baseline": None,
                "reason": REASON_MAILBOX_NOT_CONFIGURED}
    try:
        baseline = backend.baseline(cfg)
    except MailboxError as exc:
        return {"cfg": cfg, "backend": backend, "baseline": None, "reason": exc.reason}
    return {"cfg": cfg, "backend": backend, "baseline": baseline, "reason": None}


def _mfa_pending_file(target: str):
    return MFA_PENDING_JSON.with_name(
        MFA_PENDING_JSON.stem + "-%s.json" % sanitize_target(target))


def _mfa_load_pending(target: str) -> dict:
    if not _creds_scope_ok(target):
        return {}
    path = _mfa_pending_file(target)
    data = _read_json_file(path) if path.exists() else {}
    return data if isinstance(data, dict) else {}


def _mfa_store_pending(target: str, role: str, record: dict):
    path = _mfa_pending_file(target)
    data = _read_json_file(path) if path.exists() else {}
    if not isinstance(data, dict):
        data = {}
    data[role.upper()] = record
    return _write_json_0600(path, data)


def _mfa_drop_pending(target: str, role: str):
    path = _mfa_pending_file(target)
    data = _read_json_file(path) if path.exists() else {}
    if isinstance(data, dict) and role.upper() in data:
        data.pop(role.upper())
        _write_json_0600(path, data)


def _pending_view(role: str, created_epoch: float, expires_epoch: float, now=None) -> dict:
    now = time.time() if now is None else now
    return {"owner": "human (manual one-time code)", "role": role,
            "waiting_since": datetime.fromtimestamp(created_epoch, timezone.utc).isoformat(),
            "age_seconds": int(max(0, now - created_epoch)),
            "expires_at": datetime.fromtimestamp(expires_epoch, timezone.utc).isoformat(),
            "remaining_seconds": int(max(0, expires_epoch - now))}


def mfa_pending(target: str, role=None) -> dict:
    """Read-only: the open manual-code waits for a target (owner, age, expiry).
    Never includes a code, a password or a cookie."""
    out = {}
    for name, rec in _mfa_load_pending(target).items():
        if role and name != (role or "").upper():
            continue
        if isinstance(rec, dict):
            out[name] = _pending_view(name, float(rec.get("created_epoch") or 0),
                                      float(rec.get("expires_epoch") or 0))
    return out


def mailbox_read_summary(target: str, role: str = "") -> str:
    """Text for the approval proposal: what the mailbox read will do."""
    cfg = _mailbox_config(target)
    if cfg is None:
        return ("no mailbox configured for %s: a second-factor email code will be a "
                "manual step (waiting-for-input)" % sanitize_target(target))
    return ("reads the target's mailbox (%s at %s) for one-time codes from the "
            "configured sender, only for messages that arrive after this login's POST, "
            "for target %s; no other use of this mailbox"
            % (cfg["backend"], cfg["host"], sanitize_target(target)))


def _email_second_factor(target, role, login_url, location, resp_body, session_cookie,
                         cookies, token, token_field, prompt, signal, steps, used_skill,
                         mailbox, post_sent_at, tls_verify):
    mfa_url = mfa_action_url(login_url, location, resp_body)
    if not (same_origin(login_url, mfa_url) and same_origin(target, mfa_url)):
        return {"ok": False, "status": "failed", "session_cookie": None, "steps": steps,
                "reason": REASON_IDP, "used_skill": used_skill,
                "evidence": ("the email code step is on another origin (%s); the code is "
                             "not sent there" % urllib.parse.urlsplit(mfa_url).hostname)}
    code_field = ((prompt or {}).get("fields") or {}).get("code") or "code"
    cookie_hdr = _merge_cookie_strings(session_cookie, cookies)
    mailbox_reason = mailbox.get("reason")
    code = arrived = None
    if mailbox_reason is None:
        try:
            code, arrived = mailbox["backend"].read_code_after(
                mailbox["cfg"], mailbox["baseline"], post_sent_at,
                timeout=_mailbox_timeout())
        except MailboxError as exc:
            mailbox_reason = exc.reason
    if mailbox_reason is None and code:
        # MODE 1: submit the mailbox code to the login's own second-factor URL.
        form = {code_field: code}
        if token and token_field:
            form[token_field] = token
        steps.append({"method": "POST", "url": mfa_url,
                      "note": "submit mailbox one-time code"})
        headers = {"Content-Type": "application/x-www-form-urlencoded",
                   "User-Agent": "Verdict/1.0"}
        if cookie_hdr:
            headers["Cookie"] = cookie_hdr
        status, rh, loc, rb = _http_request(
            "POST", mfa_url, body=urllib.parse.urlencode(form), headers=headers,
            timeout=60, tls_verify=tls_verify)
        base = "code length %d, read at %s" % (len(code), arrived)
        if status is None:
            return {"ok": False, "status": "failed", "session_cookie": None,
                    "steps": steps, "reason": "login-submit-failed",
                    "used_skill": used_skill,
                    "evidence": "the mailbox code could not be submitted (%s)" % base}
        new_cookie = _cookie_header_from_set_cookie(rh.get("set-cookie") or [])
        if _success_matches(signal, status, loc, rb):
            record_login_skill(target, role, steps, signal)
            return {"ok": True, "status": "ok",
                    "session_cookie": new_cookie or session_cookie or None,
                    "steps": steps, "reason": None, "used_skill": used_skill,
                    "evidence": "login ok via mailbox one-time code (%s)" % base}
        return {"ok": False, "status": "failed", "session_cookie": None,
                "steps": steps, "reason": REASON_MFA_CODE_REJECTED,
                "used_skill": used_skill,
                "evidence": "the mailbox code was not accepted (%s)" % base}
    # MODE 2: the login stops and waits for a human-submitted code. The pending
    # session is stored 0600 with an expiry; no code is stored.
    now = datetime.now(timezone.utc)
    expires = now + timedelta(seconds=_mfa_wait_seconds())
    _mfa_store_pending(target, role, {
        "login_url": login_url, "mfa_url": mfa_url, "cookies": cookie_hdr,
        "token": token, "token_field": token_field, "code_field": code_field,
        "signal": signal or {}, "tls_verify": tls_verify,
        "created_epoch": now.timestamp(), "expires_epoch": expires.timestamp(),
    })
    steps.append({"method": "WAIT", "url": mfa_url,
                  "note": "waiting for a human-submitted one-time code"})
    return {"ok": False, "status": "waiting-for-input",
            "reason": REASON_MFA_CODE_REQUIRED, "mailbox_reason": mailbox_reason,
            "session_cookie": None, "steps": steps, "used_skill": used_skill,
            "evidence": ("no mailbox code was used (%s); submit the code with "
                         "mfa_submit_code, approved=true, before %s"
                         % (mailbox_reason or "no mailbox read", expires.isoformat())),
            "pending": _pending_view(role.upper(), now.timestamp(), expires.timestamp())}


def submit_mfa_code(target: str, role: str, code: str = "", approved: bool = False) -> dict:
    """MODE 2: the human submits the one-time code. An executing action: without
    approved=true it returns a proposal and sends nothing. The code is never
    echoed, stored or logged. Approval covers this call only (per run, never
    reused for another target)."""
    role = (role or "").upper()
    if not _creds_scope_ok(target):
        return {"status": "refused", "tool": "mfa_submit_code",
                "reason": "target-not-in-scope"}
    if not approved:
        return {"status": "proposal", "tool": "mfa_submit_code",
                "target": sanitize_target(target), "role": role,
                "pending": bool(mfa_pending(target, role).get(role)),
                "action": ("POST the one-time code the human supplies to the login's "
                           "second-factor URL (same origin only), using the pending "
                           "login session, and save the session on success"),
                "note": "nothing is sent until approved=true; the code is never echoed or stored"}
    rec = _mfa_load_pending(target).get(role)
    if not isinstance(rec, dict):
        return {"status": "failed", "tool": "mfa_submit_code", "role": role,
                "reason": REASON_MFA_NO_PENDING}
    if time.time() > float(rec.get("expires_epoch") or 0):
        _mfa_drop_pending(target, role)
        return {"status": "failed", "tool": "mfa_submit_code", "role": role,
                "reason": REASON_MFA_CODE_EXPIRED,
                "evidence": "the wait expired; start a new login"}
    code = str(code or "").strip()
    if not re.fullmatch(r"\d{4,8}", code):
        return {"status": "failed", "tool": "mfa_submit_code", "role": role,
                "reason": REASON_MFA_CODE_REJECTED,
                "evidence": "a one-time code is 4 to 8 digits"}
    mfa_url = rec.get("mfa_url") or ""
    if not (same_origin(rec.get("login_url") or "", mfa_url)
            and same_origin(target, mfa_url)):
        return {"status": "refused", "tool": "mfa_submit_code", "role": role,
                "reason": REASON_IDP,
                "evidence": "the stored second-factor URL is not the target's origin"}
    form = {rec.get("code_field") or "code": code}
    if rec.get("token") and rec.get("token_field"):
        form[rec["token_field"]] = rec["token"]
    headers = {"Content-Type": "application/x-www-form-urlencoded",
               "User-Agent": "Verdict/1.0"}
    if rec.get("cookies"):
        headers["Cookie"] = rec["cookies"]
    status, rh, loc, rb = _http_request(
        "POST", mfa_url, body=urllib.parse.urlencode(form), headers=headers,
        timeout=60, tls_verify=bool(rec.get("tls_verify", True)))
    if status is None:
        return {"status": "failed", "tool": "mfa_submit_code", "role": role,
                "reason": "login-submit-failed"}
    if _success_matches(rec.get("signal") or {}, status, loc, rb):
        new_cookie = _cookie_header_from_set_cookie(rh.get("set-cookie") or [])
        saved = bool(new_cookie) and save_replay_session(
            target, cookie=new_cookie, actor=role, minted_by="mfa-manual") is not None
        _mfa_drop_pending(target, role)
        return {"status": "ok" if saved else "failed", "tool": "mfa_submit_code",
                "target": sanitize_target(target), "role": role, "session_saved": saved,
                "reason": None if saved else "login-failed-success-signal-not-met",
                "evidence": "login ok after the human-submitted code (code length %d)" % len(code)}
    return {"status": "failed", "tool": "mfa_submit_code", "role": role,
            "reason": REASON_MFA_CODE_REJECTED,
            "evidence": ("the code was not accepted (code length %d); the wait stays open "
                         "until it expires" % len(code))}


# --- Login-form auto-detection (2026-11-29, after the DVWA login failure) ---
# The checker reads the form the login page already served (no extra request):
# the username and password fields, the hidden tokens and the submit button.
# It then classifies the response from the response itself. It never guesses
# a success.

class _FormScan(HTMLParser):
    """Collects every <form> and its inputs. Stdlib only; no script runs."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.forms = []
        self._cur = None

    def handle_starttag(self, tag, attrs):
        a = {k.lower(): (v or "") for k, v in attrs}
        if tag == "form":
            self._cur = {"action": a.get("action", "").strip(),
                         "method": (a.get("method") or "get").strip().lower(),
                         "inputs": []}
            self.forms.append(self._cur)
        elif tag in ("input", "button") and self._cur is not None:
            default_type = "text" if tag == "input" else "submit"
            self._cur["inputs"].append({
                "tag": tag, "name": a.get("name", ""),
                "type": (a.get("type") or default_type).strip().lower(),
                "value": a.get("value", "")})

    def handle_endtag(self, tag):
        if tag == "form":
            self._cur = None


_USER_NAME_PREFERENCE = ("username", "user", "email", "login", "userid", "account")
_FAILURE_WORDS = ("invalid", "incorrect", "failed", "wrong", "try again", "error")


def _parse_login_form(html_text, page_url):
    """The login form on a page: the first <form> with a password input, or None.
    Returns field names, types, hidden values and the submit button only."""
    if not html_text:
        return None
    scan = _FormScan()
    try:
        scan.feed(html_text)
        scan.close()
    except Exception:
        return None
    for form in scan.forms:
        inputs = form["inputs"]
        pw = next((i for i, x in enumerate(inputs)
                   if x["tag"] == "input" and x["type"] == "password" and x["name"]), None)
        if pw is None:
            continue
        before = [x for x in inputs[:pw]
                  if x["tag"] == "input" and x["type"] in ("text", "email", "tel")
                  and x["name"]]
        user = None
        for pref in _USER_NAME_PREFERENCE:
            hit = next((x["name"] for x in before if x["name"].lower() == pref), None)
            if hit:
                user = hit
                break
        if user is None and before:
            user = before[-1]["name"]
        hidden = {}
        for x in inputs:
            if x["tag"] == "input" and x["type"] == "hidden" and x["name"]:
                hidden.setdefault(x["name"], x["value"])
        submit = next(((x["name"], x["value"]) for x in inputs
                       if x["type"] == "submit" and x["name"]), (None, None))
        action = (urllib.parse.urljoin(page_url, form["action"])
                  if form["action"] else page_url)
        return {"action": action, "method": form["method"],
                "username_field": user, "password_field": inputs[pw]["name"],
                "hidden": hidden, "submit_name": submit[0],
                "submit_value": submit[1] or ""}
    return None


def _auto_login_outcome(status, location, body, login_url, sent_fields):
    """Classify a login response when the prompt sets NO success signal.
    Success only on strong evidence: a redirect away from the login page, or a
    logout link with no login form. Anything else is a named failure, or
    'unclear' -- never a silent success. Returns (ok, reason, evidence,
    learned_signal). Evidence names the sent fields, never their values."""
    body = body or ""
    sent = ", ".join(sent_fields)
    if status is None:
        return False, "login-request-failed", "no response to the login POST", None
    if status in (301, 302, 303, 307, 308):
        path = urllib.parse.urlsplit(location or "").path or "/"
        if location and "login" not in location.lower():
            return (True, None, "redirect to %s (away from the login page)" % path,
                    {"status": status, "url_contains": path})
        return (False, "login-failed-redirected-to-login",
                "redirect back to %s; sent fields: %s" % (path, sent), None)
    if _parse_login_form(body, login_url) is not None:
        failure = any(w in body.lower() for w in _FAILURE_WORDS)
        return (False, "login-failed-form-rerendered",
                "HTTP %s: the login form was shown again (%s); sent fields: %s"
                % (status, "failure text present" if failure else "no failure text",
                   sent), None)
    if "logout" in body.lower():
        return (True, None, "HTTP %s: logout link present and no login form" % status,
                {"status": status, "body_contains": "logout"})
    return (False, "login-outcome-unclear",
            "HTTP %s, no redirect, no login form, no logout link; sent fields: %s. "
            "Check the app by hand, then set success_signal in the prompt"
            % (status, sent), None)


def _cookie_with_extras(session_cookie, prompt):
    """The cookie string the replay session sends: the app's own cookies plus the
    prompt's extra cookies (DVWA 1.0.7 needs security=low on every request, or a
    new session starts at high). Names and values use the same safe-character
    rule as the login request; a cookie the session already carries is not
    duplicated. (2026-11-30: the saved session dropped these cookies.)"""
    extras = (prompt or {}).get("extra_cookies") or {}
    if not isinstance(extras, dict):
        return session_cookie
    safe = re.compile(r"[A-Za-z0-9_.-]+")
    # An explicit extra_cookies value MUST override the session's own value.
    # DVWA 1.0.7 mints a new session with security=high; if the prompt asks
    # for security=low, the high cookie on the session would otherwise win and
    # every request would silently run at high (all modules hardened). So drop
    # any session cookie whose name is named in extras, then append the
    # prompt's pair. (2026-12-04: the previous `k not in have` test dropped
    # the override exactly when it was needed.)
    override = {k for k in extras if isinstance(k, str)}
    kept = [x for x in (session_cookie or "").split(";")
            if x.strip() and x.split("=", 1)[0].strip() not in override]
    pairs = [k + "=" + v for k, v in extras.items()
             if isinstance(k, str) and isinstance(v, str)
             and safe.fullmatch(k) and safe.fullmatch(v)]
    return "; ".join(x for x in kept + pairs if x)


def attempt_login(target: str, role: str, timeout=60):
    """Deterministic login for (target, role) -- the AWS login-prompt
    model, Verdict-built.

    Uses the learned login skill file first when one exists (replay
    the recorded steps, skip discovery); otherwise follows the
    human-written login prompt. Handles CSRF (fetch token + cookies,
    submit together) and TOTP (a fresh code when a 2FA prompt is
    detected). On success the working steps are recorded/updated in
    the skill file. Returns {"ok": bool, "session_cookie": str|None,
    "steps": [...], "reason": str|None, "evidence": str|None,
    "used_skill": bool}. The session cookie is returned in memory;
    the caller stores it as a replay session if it should persist.
    Never logs a credential value.
    """
    role = (role or "").upper()
    creds = load_target_credentials(target)
    account = creds["app_accounts"].get(role)
    if not account:
        return {"ok": False, "session_cookie": None, "steps": [],
                "reason": "no-app-account-for-role",
                "evidence": "role %s has no stored account" % role,
                "used_skill": False}
    prompt = login_prompt_for(target, role)
    skill = login_skill_for(target, role)
    if prompt is None and skill is None:
        return {"ok": False, "session_cookie": None, "steps": [],
                "reason": "no-login-prompt",
                "evidence": ("role %s has no login prompt and no "
                             "learned skill -- the human must write a "
                             "login prompt first" % role),
                "used_skill": False}
    kind = (prompt or {}).get("kind") or "form"
    if kind == "sso":
        return {"ok": False, "session_cookie": None, "steps": [],
                "reason": "sso-needs-human",
                "evidence": ("SSO / IdP login cannot be automated -- "
                             "the human signs in once and stores a "
                             "replay session"),
                "used_skill": False}
    if kind == "bearer":
        return {"ok": False, "session_cookie": None, "steps": [],
                "reason": "bearer-is-the-credential",
                "evidence": ("bearer auth has no login step -- store "
                             "the token as a replay session"),
                "used_skill": False}
    login_url = (prompt or {}).get("login_url") or target
    # tls_verify: false is an explicit, human-written opt-in for a lab site
    # with a self-signed/mismatched certificate. Default stays verified.
    _tls_verify = (prompt or {}).get("tls_verify") is not False
    fields = (prompt or {}).get("fields") or {}
    user_field = fields.get("username")
    pass_field = fields.get("password")
    totp_field = fields.get("totp", "otp")
    signal = (prompt or {}).get("success_signal") or (
        (skill or {}).get("success_signal") or {})
    email, password = account
    # Auto mode: no configured success signal -> the outcome is classified from
    # the response itself (_auto_login_outcome). A configured signal still applies
    # exactly, as before.
    _auto_mode = not any(signal.get(k) for k in ("status", "url_contains", "body_contains"))
    steps = []
    used_skill = False
    # --- Skill replay (B2): apply the learned steps directly. ---
    if skill and skill.get("steps"):
        used_skill = True
        # A skill's steps are a recorded sequence; the only step the
        # MCP re-executes deterministically is the credential submit
        # (the fetch/CSRF steps are re-derived fresh each run, so a
        # stale token never breaks the replay).
        steps = [{"method": "GET", "url": login_url,
                  "note": "skill replay: fetch login page"}]
    else:
        steps = [{"method": "GET", "url": login_url,
                  "note": "fetch login page (CSRF + cookies)"}]
    # --- Step 1: fetch the login page (CSRF token + cookies). ---
    # The fetch carries the Basic Auth header when the target sits
    # behind Basic Auth -- otherwise the fetch gets a 401 and no
    # CSRF token is found.
    # CRITICAL: it must NOT carry the stored REPLAY-SESSION Cookie. When it
    # does, the app treats the request as an already-authenticated session,
    # issues no fresh PHPSESSID, and serves a CSRF token bound to that OLD
    # session -- so the subsequent login POST (which must present the fresh
    # session) fails with a redirect back to login. A login attempt always
    # starts a NEW session: send only Authorization (Basic), never the app
    # Cookie. (2026-12-04, DVWA security=medium: this is what made a fresh
    # login fail while a hand-rolled curl succeeded.)
    _fetch_headers, _fm = auth_headers_for(target, actor=role)
    _fetch_headers = {k: v for k, v in (_fetch_headers or {}).items()
                      if k.lower() != "cookie"}
    csrf = csrf_fetch(login_url, timeout=timeout,
                      headers=_fetch_headers, tls_verify=_tls_verify)
    if csrf.get("error") and csrf["error"] != "fetch-failed":
        return {"ok": False, "session_cookie": None, "steps": steps,
                "reason": "login-page-fetch-failed",
                "evidence": csrf["error"], "used_skill": used_skill}
    _page_challenge = detect_challenge(csrf.get("status"),
                                       csrf.get("resp_headers") or {},
                                       csrf.get("body") or "")
    if _page_challenge:
        # C1/C5: never submit credentials into a challenge page.
        return {"ok": False, "session_cookie": None, "steps": steps,
                "reason": _page_challenge["reason"],
                "evidence": _page_challenge["evidence"] + "; " + CAPTCHA_ROUTE_HINT,
                "used_skill": used_skill}
    cookies = csrf.get("cookies") or ""
    # Normalize the fetched cookies (dedupe duplicate names, apply the prompt's
    # extra_cookies) ONCE, so the login POST's Cookie header and the session
    # returned on success are identical. This must run even when the fetch set
    # no cookies: a prompt's extra_cookies (e.g. DVWA's security=low) still have
    # to ride the login request, and _cookie_with_extras("", prompt) yields them.
    cookies = _cookie_with_extras(cookies, prompt)
    token = csrf.get("token")
    token_field = (prompt or {}).get("csrf_field") or csrf.get("token_field")
    # --- Login-form auto-detection: the form the page already served. ---
    _det = _parse_login_form(csrf.get("body") or "", login_url)
    if _det is None and not (prompt or {}).get("fields"):
        return {"ok": False, "session_cookie": None, "steps": steps,
                "reason": "login-form-not-found",
                "evidence": ("no login form (a <form> with a password input) on %s, and "
                             "the prompt names no fields. Set login_url and fields "
                             "explicitly, or use a human-minted replay session" % login_url),
                "used_skill": used_skill}
    if _det is not None:
        if _det["method"] != "post":
            return {"ok": False, "session_cookie": None, "steps": steps,
                    "reason": "login-form-method-unsupported",
                    "evidence": "the login form uses method %s; only POST forms are supported"
                                % _det["method"],
                    "used_skill": used_skill}
        if not same_origin(login_url, _det["action"]):
            return {"ok": False, "session_cookie": None, "steps": steps,
                    "reason": "login-form-action-cross-origin",
                    "evidence": ("the login form posts to another origin (%s); credentials "
                                 "are never sent there" % urllib.parse.urlsplit(_det["action"]).hostname),
                    "used_skill": used_skill}
        steps.append({"method": "GET", "url": login_url,
                      "note": ("login form detected: username=%s password=%s hidden=%s submit=%s"
                               % (_det["username_field"], _det["password_field"],
                                  sorted(_det["hidden"].keys()), _det["submit_name"]))})
        if not fields.get("username"):
            user_field = _det["username_field"] or user_field
        if not fields.get("password"):
            pass_field = _det["password_field"] or pass_field
    user_field = user_field or "username"
    pass_field = pass_field or "password"
    # --- Step 1b (api kind, opt-in via prompt "csrf_url"): SPA login
    # CSRF. The app issues its token from a JSON endpoint and an HttpOnly
    # __csrf cookie; the login POST must carry the cookie, the token as
    # the x-csrf-token header and as the _csrf body field. Verified from
    # the app bundle + a live GET (2026-11-29). Without this a POST is 403.
    api_csrf = None
    csrf_url = (prompt or {}).get("csrf_url") if kind == "api" else None
    if csrf_url:
        st, rh, _loc, rb = _http_request(
            "GET", csrf_url, headers=dict(_fetch_headers or {},
                                          **{"User-Agent": "Verdict/1.0"}),
            timeout=timeout, tls_verify=_tls_verify)
        try:
            tok = (json.loads(rb or "{}") or {}).get("token")
        except (ValueError, AttributeError):
            tok = None
        if st != 200 or not tok:
            return {"ok": False, "session_cookie": None, "steps": steps,
                    "reason": "csrf-token-fetch-failed",
                    "evidence": "csrf_url status %s, no token" % st,
                    "used_skill": used_skill}
        api_csrf = str(tok)
        jar = _cookie_header_from_set_cookie(rh.get("set-cookie") or [])
        cookies = _merge_cookie_strings(cookies, jar)
    # --- Step 2: submit the credentials (+ CSRF token). ---
    form = {user_field: email, pass_field: password}
    if _det is not None:
        for _hn, _hv in _det["hidden"].items():
            form.setdefault(_hn, _hv)
        if _det["submit_name"]:
            form.setdefault(_det["submit_name"], _det["submit_value"])
    if token and token_field:
        form[token_field] = token
    if api_csrf:
        form["_csrf"] = api_csrf
    # Constant form fields the app needs with the credentials, e.g. a
    # submit button's name ("Login=Login" on DVWA 1.0.7, which rejects
    # the POST without it). Never allowed to replace the credential fields.
    _extra_fields = (prompt or {}).get("extra_fields") or {}
    if isinstance(_extra_fields, dict):
        for _k, _v in _extra_fields.items():
            if (isinstance(_k, str) and isinstance(_v, str)
                    and _k not in (user_field, pass_field)):
                form[_k] = _v
    _sent_fields = sorted(form.keys())   # names only, for evidence
    _post_url = (_det["action"] if _det is not None else None) or login_url
    if kind == "api":
        body = json.dumps(form)
        req_headers = {"Content-Type": "application/json",
                       "User-Agent": "Verdict/1.0"}
    else:
        body = urllib.parse.urlencode(form)
        req_headers = {"Content-Type":
                       "application/x-www-form-urlencoded",
                       "User-Agent": "Verdict/1.0"}
    if cookies:
        req_headers["Cookie"] = cookies
    if api_csrf:
        req_headers["x-csrf-token"] = api_csrf
    # The login POST carries the Basic Auth header too when the
    # target sits behind Basic Auth (the login page is behind it).
    if _fetch_headers.get("Authorization"):
        req_headers["Authorization"] = _fetch_headers["Authorization"]
    mailbox_state = _mailbox_prepare(target, role)
    post_sent_at = time.time()
    steps.append({"method": "POST", "url": login_url,
                  "note": "submit credentials%s"
                  % (" + CSRF token" if token else "")})
    status, resp_headers, location, resp_body = _http_request(
        "POST", _post_url, body=body, headers=req_headers, timeout=timeout,
        tls_verify=_tls_verify)
    if status is None:
        return {"ok": False, "session_cookie": None, "steps": steps,
                "reason": "login-submit-failed",
                "evidence": resp_body, "used_skill": used_skill}
    _sub_challenge = detect_challenge(status, resp_headers, resp_body)
    if _sub_challenge and not _success_matches(signal, status, location, resp_body):
        return {"ok": False, "session_cookie": None, "steps": steps,
                "reason": _sub_challenge["reason"],
                "evidence": _sub_challenge["evidence"] + "; " + CAPTCHA_ROUTE_HINT,
                "used_skill": used_skill}
    _idp_host = external_redirect(login_url, location)
    if _idp_host and not _success_matches(signal, status, location, resp_body):
        # C3: a delegated sign-in is not automated. Named, never retried.
        return {"ok": False, "session_cookie": None, "steps": steps,
                "reason": REASON_IDP,
                "evidence": ("login redirects to another origin (%s): the sign-in "
                             "is delegated to an identity provider, which Verdict "
                             "does not automate. Use a non-delegated sign-in path "
                             "or a human-minted replay session" % _idp_host),
                "used_skill": used_skill}
    set_cookie = resp_headers.get("set-cookie") or []
    session_cookie = _cookie_header_from_set_cookie(set_cookie)
    if not session_cookie and cookies:
        session_cookie = cookies
    # --- Step 3: TOTP when a 2FA prompt is detected. ---
    # A response that already carries the success signal is a successful
    # login: the 2FA heuristic must never override it. (2026-11-29: a valid
    # login whose JWT contained the substring "2fa" was refused as needing
    # a TOTP secret.)
    if _auto_mode:
        _already_ok = _auto_login_outcome(status, location, resp_body, login_url,
                                          _sent_fields)[0]
    else:
        _already_ok = _success_matches(signal, status, location, resp_body)
    if not _already_ok and _is_2fa_response(status, location, resp_body):
        _method = mfa_method(resp_body, location)
        if _method == "email":
            return _email_second_factor(target, role, login_url, location, resp_body,
                                        session_cookie, cookies, token, token_field,
                                        prompt, signal, steps, used_skill,
                                        mailbox_state, post_sent_at, _tls_verify)
        _unsupported = unsupported_mfa_reason(_method)
        if _unsupported:
            # B4: only TOTP is supported. Email, SMS and push stop here, named.
            return {"ok": False, "session_cookie": None, "steps": steps,
                    "reason": _unsupported,
                    "evidence": ("the second factor is %s; only TOTP is supported. "
                                 "A human-minted replay session is the route" % _method),
                    "used_skill": used_skill}
        secret = load_totp_secret(target, role)
        code = totp_code(secret) if secret else None
        if not code:
            return {"ok": False, "session_cookie": None, "steps": steps,
                    "reason": "totp-needed-no-secret",
                    "evidence": ("a 2FA prompt was detected but no "
                                 "TOTP secret is stored for role %s" % role),
                    "used_skill": used_skill}
        totp_form = {totp_field: code}
        if token and token_field:
            totp_form[token_field] = token
        totp_body = (json.dumps(totp_form) if kind == "api"
                     else urllib.parse.urlencode(totp_form))
        totp_headers = dict(req_headers)
        if session_cookie:
            totp_headers["Cookie"] = session_cookie
        mfa_url = mfa_action_url(login_url, location, resp_body)
        if not same_origin(login_url, mfa_url):
            # A second factor on another origin is delegated sign-in (C3); the
            # code is never sent there.
            return {"ok": False, "session_cookie": None, "steps": steps,
                    "reason": REASON_IDP,
                    "evidence": ("the second-factor step is on another origin (%s); "
                                 "the code is not sent there" % urllib.parse.urlsplit(mfa_url).hostname),
                    "used_skill": used_skill}
        steps.append({"method": "POST", "url": mfa_url,
                      "note": "submit fresh TOTP code"})
        status, resp_headers, location, resp_body = _http_request(
            "POST", mfa_url, body=totp_body, headers=totp_headers,
            timeout=timeout, tls_verify=_tls_verify)
        if status is None:
            return {"ok": False, "session_cookie": None, "steps": steps,
                    "reason": "totp-submit-failed",
                    "evidence": resp_body, "used_skill": used_skill}
        set_cookie = resp_headers.get("set-cookie") or []
        new_cookie = _cookie_header_from_set_cookie(set_cookie)
        if new_cookie:
            session_cookie = new_cookie
    # --- Step 4: check the success signal. ---
    if _auto_mode:
        _ok, _reason, _ev, _learned = _auto_login_outcome(
            status, location, resp_body, login_url, _sent_fields)
        if _ok:
            record_login_skill(target, role, steps, _learned or {})
            return {"ok": True, "session_cookie": _cookie_with_extras(session_cookie, prompt) or None,
                    "steps": steps, "reason": None,
                    "evidence": "login ok: %s" % _ev, "used_skill": used_skill}
        return {"ok": False, "session_cookie": None, "steps": steps,
                "reason": _reason,
                "evidence": _ev + ("; the app set no session cookie"
                                   if not session_cookie else ""),
                "used_skill": used_skill}
    if _success_matches(signal, status, location, resp_body):
        record_login_skill(target, role, steps, signal)
        return {"ok": True, "session_cookie": _cookie_with_extras(session_cookie, prompt) or None,
                "steps": steps, "reason": None,
                "evidence": "login ok (status %s)" % status,
                "used_skill": used_skill}
    return {"ok": False, "session_cookie": None, "steps": steps,
            "reason": "login-failed-success-signal-not-met",
            "evidence": "status %s, location %s"
            % (status, location or ""),
            "used_skill": used_skill}


def save_replay_session(target: str, cookie=None, bearer=None,
                        actor=None, expires_at=None,
                        minted_by="auth_verify"):
    """Store a (fresh) replay session for a target (0600, per-target
    file). Called after a successful login (auth_verify) so the tools
    use the fresh session -- and after a successful re-login inside
    ensure_session (S7), so later probes reuse the fresh session
    instead of re-logging in every time. A successful login mints a
    fresh session per run; the expiry probe is authoritative for its
    lifetime (expires_at is left unset unless the human knows it).
    Returns the file path, or None when the target is not in scope.
    The cookie / bearer values are never logged.
    """
    if not _creds_scope_ok(target):
        return None
    if not cookie and not bearer:
        return None
    path = REPLAY_SESSION_JSON.with_name(
        REPLAY_SESSION_JSON.stem + "-%s.json" % sanitize_target(target))
    data = {"cookie": cookie or None, "bearer": bearer or None,
            "expires_at": expires_at,
            "minted_at": datetime.now(timezone.utc).isoformat(),
            "minted_by": minted_by, "actor": actor}
    return _write_json_0600(path, data)


# --- Extended auth status (Phase 2, A2) -----------------------------


def auth_status_v2(target: str, verification=None):
    """Per-credential auth status (Phase 2). States per credential:
    present-verified / present-unverified / absent / failed(reason).
    `verification` is the last auth_verify result for the target (or
    None) -- a credential whose file changed after its last test is
    'present-unverified' (stale-on-change, AWS Unverified). Returns
    only booleans, counts, names, and reason codes -- never values.
    """
    base = auth_status(target)
    verification = verification or {}
    verified_at = verification.get("verified_at") or {}
    verified_state = verification.get("states") or {}

    def _state(kind, role, present, file_mtime):
        if not present:
            return "absent"
        state = verified_state.get(kind if not role else kind + ":" + role)
        tested_at = verified_at.get(kind if not role else kind + ":" + role)
        if state == "Success" and tested_at and file_mtime:
            try:
                if file_mtime > float(tested_at):
                    return "present-unverified"
            except Exception as _exc:
                _degraded.note('target_credentials', _exc)
                pass
            return "present-verified"
        if state == "Failed":
            reason = (verification.get("reasons") or {}).get(
                kind if not role else kind + ":" + role, "failed")
            return "failed(%s)" % reason
        if state == "Timed out":
            return "failed(timed-out)"
        return "present-unverified"

    basic_mtime = base.get("basic_auth_mtime")
    acct_mtime = base.get("app_accounts_mtime")
    out = {
        "target": sanitize_target(target),
        "basic_auth": _state("basic", None, base["basic_auth"], basic_mtime),
        "basic_auth_source": base["basic_auth_source"],
        "app_accounts": {},
        "replay_session": "absent",
        "replay_session_valid": False,
        "replay_session_reason": "no-replay-session",
        "login_prompts": {},
        "login_skills": {},
        "totp": {},
    }
    for role in base["app_accounts"]:
        out["app_accounts"][role] = _state(
            "app", role, True, acct_mtime)
        out["login_prompts"][role] = (
            "present" if login_prompt_for(target, role) else "absent")
        out["login_skills"][role] = (
            "present" if login_skill_for(target, role) else "absent")
        out["totp"][role] = (
            "present" if load_totp_secret(target, role) else "absent")
    sess_valid, sess_reason = replay_session_valid(target)
    if load_replay_session(target) is not None:
        out["replay_session"] = (
            "present-verified" if sess_valid else "failed(%s)" % sess_reason)
        out["replay_session_valid"] = sess_valid
        out["replay_session_reason"] = sess_reason
    # Authenticated coverage: only 'established' when at least one
    # credential is present-verified (or a valid replay session
    # exists). Unverified / stale-on-change / absent credentials
    # produce 'not-established' -- never zero-findings-as-clean.
    verified = [v for v in out["app_accounts"].values()
                if v == "present-verified"]
    if (out["basic_auth"] == "present-verified" or verified
            or out["replay_session"] == "present-verified"):
        out["authenticated_coverage"] = "established"
    else:
        out["authenticated_coverage"] = "not-established"
    out["shared_stale"] = base["shared_stale"]
    out["creds_for_host"] = base["creds_for_host"]
    return out


# --- End-of-run credential clearing (2026-11-29) ----------------------------
# Only these three families hold TARGET credentials: app-account env files
# (which also hold TOTP_<ROLE> secrets), basic-auth env files, and replay
# sessions (cookie/bearer values). Login prompts and login skills hold URLs
# and field names, not secrets, so they are kept. Tool admin logins
# (.pentagi-*, .redamon-*) are NOT target credentials and are never listed.
CREDENTIAL_FILE_PATTERNS = (
    ".target-app-accounts*.env",
    ".target-basic-auth*.env",
    ".target-replay-session*.json",
)


def list_target_credentials() -> list:
    """Names of the stored target-credential files. Read-only; never reads
    or prints their contents."""
    found = []
    for pattern in CREDENTIAL_FILE_PATTERNS:
        for p in sorted(PIPELINE_DIR.glob(pattern)):
            if p.is_file() and p.name.startswith(".target-"):
                found.append(p.name)
    return sorted(set(found))


def clear_target_credentials() -> dict:
    """Delete every stored target-credential file (see
    CREDENTIAL_FILE_PATTERNS). Returns the names removed. Never touches
    findings, reports, run records, scope, or tool admin logins."""
    removed, failed = [], []
    for name in list_target_credentials():
        try:
            (PIPELINE_DIR / name).unlink()
            removed.append(name)
        except OSError as exc:
            failed.append("%s (%s)" % (name, type(exc).__name__))
    return {"removed": removed, "failed": failed}
