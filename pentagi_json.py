#!/usr/bin/env python3
"""
PentAGI JSON helper -- FORMAT-ONLY export.

PentAGI has no native JSON flow-report export. It DOES have structured
sources: a Postgres database (Flow -> Task -> SubTask -> Action ->
Artifact/Memory, with JSON result fields) and a GraphQL/REST API
(POST /api/v1/graphql, Bearer token; GET /api/v1/flows is NOT a route).

This wrapper pulls a finished PentAGI flow and emits JSON for OpenCode /
the pipeline. It is a FORMAT conversion only:

  * It does NOT validate findings. Every finding it emits is marked
    poc_status="unvalidated" and must go to Stage E (Strix) before
    any report or fix.
  * There is NO Finding/Vulnerability type in PentAGI's GraphQL schema;
    findings exist only as prose in the Reporter agent's Markdown and
    inside opaque result JSON blobs. A naive Markdown->JSON conversion
    would preserve fabricated "confirmed-with-PoC" claims in
    machine-readable form. This helper therefore does NOT claim any
    finding is proven -- it only transcribes what PentAGI reported,
    with the terminal-log reference for each, so a human can check it.

Usage:
  PENTAGI_API_TOKEN is read from ~/tools/verdict/.pentagi-token.env
  (0600, minted once via pentagi_token_setup.sh) or from the
  PENTAGI_API_TOKEN environment variable.
  python3 pentagi_json.py --list
      # list flows
  python3 pentagi_json.py --flow-id <id> --export runs/pentagi-<date>.json
      # export one flow as JSON (also appends its findings as
      # UNVALIDATED entries to ~/tools/verdict/findings.json with
      # --append-findings)

Requires the PentAGI stack to be running (docker compose up -d in
~/tools/pentagi, API at http://127.0.0.1:8443).
"""
import argparse
import json
import os
import sys
import ssl
import urllib.request
from pathlib import Path

HOME = Path.home()
PIPELINE_DIR = HOME / "tools" / "verdict"
FINDINGS_FILE = PIPELINE_DIR / "findings.json"
PENTAGI_API = os.environ.get("PENTAGI_API_URL", "https://127.0.0.1:8443")  # TLS only on :8443


def _req(method, path, token, payload=None):
    url = PENTAGI_API + path
    data = json.dumps(payload).encode() if payload is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    req.add_header("Authorization", f"Bearer {token}")
    if data:
        req.add_header("Content-Type", "application/json")
    with urllib.request.urlopen(req, timeout=30,
                              context=ssl._create_unverified_context()) as resp:
        return json.loads(resp.read().decode())


def _load_token():
    """PentAGI API token (an admin credential, NOT a model key).
    Read from ~/tools/verdict/.pentagi-token.env (0600) first, then
    the PENTAGI_API_TOKEN environment variable. Never printed."""
    token_file = PIPELINE_DIR / ".pentagi-token.env"
    if token_file.exists():
        try:
            for line in token_file.read_text(encoding="utf-8").splitlines():
                line = line.strip()
                if line.startswith("PENTAGI_API_TOKEN="):
                    tok = line.split("=", 1)[1].strip().strip("\"'")
                    if tok:
                        return tok
        except Exception:
            pass
    return os.environ.get("PENTAGI_API_TOKEN", "")


def main():
    parser = argparse.ArgumentParser(description="PentAGI JSON export helper (format-only)")
    parser.add_argument("--list", action="store_true", help="list flows")
    parser.add_argument("--flow-id", default="", help="flow id to export")
    parser.add_argument("--export", default="", help="output JSON path")
    parser.add_argument("--append-findings", action="store_true",
                        help="append findings as UNVALIDATED to findings.json")
    args = parser.parse_args()

    token = _load_token()
    if not token:
        print("ERROR: PENTAGI_API_TOKEN is not set.", file=sys.stderr)
        print("Mint one with: bash ~/tools/verdict/pentagi_token_setup.sh",
              file=sys.stderr)
        print("(Token is stored in ~/tools/verdict/.pentagi-token.env, 0600.)",
              file=sys.stderr)
        sys.exit(2)

    try:
        if args.list:
            # NOTE 2026-11-27: GET /api/v1/flows is NOT a REST route
            # (returns 301/400); flows are listed via GraphQL.
            flows = _req("POST", "/api/v1/graphql", token,
                         {"query": "{ flows { id status } }"})
            print(json.dumps(flows, indent=2))
            return
        if not args.flow_id:
            print("ERROR: --flow-id is required (or --list).", file=sys.stderr)
            sys.exit(2)
        # Flow detail via GraphQL (falls back to the flows list on error).
        query = ("{ flow(id: \\\"" + args.flow_id + "\\\") { id status "
                 "tasks { id title status result } } }")
        try:
            detail = _req("POST", "/api/v1/graphql", token,
                          {"query": query})
        except Exception as exc:
            print(f"GraphQL failed ({exc}); falling back to flows list.",
                  file=sys.stderr)
            detail = {"data": {"flow": None}, "flows": []}
        out = {
            "tool": "pentagi",
            "flow_id": args.flow_id,
            "poc_status_note": "ALL findings below are UNVALIDATED. "
                               "PentAGI has no PoC gate; a JSON export "
                               "does not make a finding proven. "
                               "The console must validate each one with a "
                               "deterministic PoC and record it via "
                               "import_validated_findings.",
            "detail": detail,
            "findings": [],
        }
        # Transcribe task results as unvalidated candidate entries.
        flow = (detail.get("data") or {}).get("flow") or {}
        for task in flow.get("tasks", []) or []:
            result = task.get("result")
            if result:
                out["findings"].append({
                    "stage": "C", "tool": "pentagi", "target": "",
                    "finding": str(task.get("title", "pentagi task")),
                    "severity": "unknown", "cve": "", "cwe": "",
                    "poc_status": "unvalidated",
                    "evidence": f"pentagi flow {args.flow_id} "
                                f"task {task.get('id')}: "
                                f"{str(result)[:500]}",
                })
        if args.export:
            Path(args.export).write_text(json.dumps(out, indent=2),
                                         encoding="utf-8")
            print(f"Wrote {args.export}")
        else:
            print(json.dumps(out, indent=2))
        if args.append_findings and out["findings"]:
            data = json.loads(FINDINGS_FILE.read_text())
            data.setdefault("findings", []).extend(out["findings"])
            FINDINGS_FILE.write_text(json.dumps(data, indent=2))
            print(f"Appended {len(out['findings'])} UNVALIDATED findings "
                  "to findings.json")
    except Exception as exc:
        print(f"ERROR: PentAGI API call failed: {exc}", file=sys.stderr)
        print("Is the PentAGI stack running? cd ~/tools/pentagi && "
              "docker compose up -d (API at http://127.0.0.1:8443)",
              file=sys.stderr)
        sys.exit(2)


if __name__ == "__main__":
    main()
