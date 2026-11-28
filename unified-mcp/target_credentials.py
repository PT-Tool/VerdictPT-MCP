#!/usr/bin/env python3
"""Target credential store for the pipeline MCP server (2026-11-28).

Generic, per-target credential handling. The console stores the current
target's credentials in 0600 files in ~/tools/verdict/:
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
"""

import base64
import os
import re
from pathlib import Path

PIPELINE_DIR = Path(__file__).resolve().parent.parent
BASIC_AUTH_ENV = PIPELINE_DIR / ".target-basic-auth.env"
APP_ACCOUNTS_ENV = PIPELINE_DIR / ".target-app-accounts.env"
NUCLEI_BASE_CONFIG = Path.home() / ".config" / "nuclei" / "config.yaml"


def sanitize_target(target: str) -> str:
    """Host part of a target, dots as underscores, for filenames."""
    t = (target or "").strip().lower()
    t = re.sub(r"^https?://", "", t)
    t = t.split("/")[0].split(":")[0]
    return re.sub(r"[^a-z0-9]+", "_", t).strip("_") or "target"


def _read_env_file(path: Path) -> dict:
    """Read a KEY=VALUE env file. Values are never logged or printed."""
    out = {}
    try:
        for line in path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line and "=" in line and not line.startswith("#"):
                k, v = line.split("=", 1)
                out[k.strip()] = v.strip().strip('"').strip("'")
    except Exception:
        pass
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
    except Exception:
        pass
    return hosts


def _scope_mtime():
    """mtime of scope.txt (the authorization record), or None."""
    try:
        return (PIPELINE_DIR / "scope.txt").stat().st_mtime
    except Exception:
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
    except Exception:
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
        except Exception:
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
    if sanitize_target(target) not in _scope_hosts():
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
        except Exception:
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
    }


def deepeye_config_overlay(target: str, base_config, out_path):
    """Per-run Deep Eye config with the basic-auth header injected.

    Copies base_config to out_path (0600) and replaces the
    `custom_headers:` line with one carrying
    `Authorization: Basic <b64>`. Returns (path, attached). If no
    basic-auth credentials exist for the target, the copy is still
    written but unchanged and attached is False -- the caller runs
    unauthenticated and says so. Raises ValueError if the config has
    no `custom_headers:` line (fail loudly -- never run a scan that
    silently pretends to be authenticated).
    """
    out_path = Path(out_path)
    text = Path(base_config).read_text(encoding="utf-8")
    header = basic_auth_header(target)
    if header is None:
        out_path.write_text(text, encoding="utf-8")
        os.chmod(out_path, 0o600)
        return out_path, False
    pattern = re.compile(r"^(\s*custom_headers:\s*)(.*)$", re.MULTILINE)
    match = pattern.search(text)
    if not match:
        raise ValueError(
            "Deep Eye config has no 'custom_headers:' line -- cannot "
            "attach basic-auth without changing the config format")
    value = re.sub(r"\s+#.*$", "", match.group(2)).strip()
    auth_entry = 'Authorization: "Basic %s"' % header.split(" ", 1)[1]
    if value in ("{}", ""):
        new_value = "{%s}" % auth_entry
    elif value.startswith("{") and value.endswith("}"):
        inner = value[1:-1].strip()
        new_value = "{%s, %s}" % (inner, auth_entry) if inner else "{%s}" % auth_entry
    else:
        raise ValueError(
            "Deep Eye config 'custom_headers' is not a flow map -- "
            "cannot inject basic-auth safely")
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
    header = basic_auth_header(target)
    if header is None:
        return None
    if not NUCLEI_BASE_CONFIG.exists():
        raise ValueError(
            "nuclei base config %s missing -- cannot build an "
            "authenticated nuclei config" % NUCLEI_BASE_CONFIG)
    text = NUCLEI_BASE_CONFIG.read_text(encoding="utf-8")
    auth_entry = '"Authorization: Basic %s"' % header.split(" ", 1)[1]
    active = re.compile(r"^header:\s*(.*)$", re.MULTILINE)
    match = active.search(text)
    if match:
        value = match.group(1).strip()
        if value in ("[]", ""):
            new_value = "[%s]" % auth_entry
        elif value.startswith("[") and value.endswith("]"):
            inner = value[1:-1].strip()
            new_value = "[%s, %s]" % (inner, auth_entry) if inner else "[%s]" % auth_entry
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
    except Exception:
        pass
