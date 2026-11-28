# Security Policy

## Reporting a vulnerability

**Do not open a public issue for a security vulnerability.**

This project orchestrates real scanners and proof-of-concept exploits. A
vulnerability in it could be used to attack the machine running it, or to
redirect a scan at the wrong target. Please report privately:

- Open a GitHub issue titled **"Security: <short summary>"** and describe
  the issue **without** exploit details or proof-of-concept code. A maintainer
  will contact you to move the discussion to a private channel.
- Private vulnerability reporting is not enabled on this repository yet, so
  please do not look for a "Report a vulnerability" button — use the issue
  route above.

Include: what the issue is, where it is (file / tool / stage), how it can be
triggered, and what you think the impact is. A proof of concept against your
own system is welcome — never against someone else's.

We will acknowledge the report, investigate, and fix it before disclosing
anything publicly. Please give us reasonable time to do that.

## What counts as in scope

- The MCP server (`unified-mcp/server.py`) — especially the approval gate,
  the scope gate, the envelope validator, and credential handling.
- The runners (`verdict-run.mjs`, `claude-run.mjs`) — allowlist enforcement,
  env handling, findings writing.
- The report generator (`report/generate_report.py`) — anything that could
  inject content into a report or exfiltrate data through one.
- Credential handling (`unified-mcp/target_credentials.py`) — any path that
  could serve one target's credentials to another target, or leak a value
  into logs, commands, or URLs.

## Out of scope

- Vulnerabilities in the six tools themselves (Deep Eye, Strix, Shannon,
  PentAGI, HexStrike AI, RedAmon, GVM) — report those to their own projects.
- Issues that require the reporter to already have access to the operator's
  box or accounts.
- The example targets and credentials in documentation — those are
  placeholders, not real systems.

## Safe use

This tool is for testing systems you own or have written permission to test.
Unauthorized testing is illegal in most jurisdictions. `scope.txt` exists for
exactly this reason — nothing runs against a target that isn't in it. If you
use this project, you are responsible for staying inside that boundary.
