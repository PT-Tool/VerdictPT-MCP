#!/usr/bin/env python3
"""Print one-line KEY=VALUE status of the live pentest scan on pentest-box.
Run on the box: python3 ~/tools/verdict/watch_status.py
"""
import json, os, subprocess

def sh(cmd):
    try:
        return subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=20).stdout.strip()
    except Exception:
        return ""

approvals = sh("wc -l < ~/tools/verdict/approvals.log")
last = sh("tail -1 ~/tools/verdict/approvals.log")
try:
    lj = json.loads(last)
    last_ts = lj.get("ts", "")
    last_dec = lj.get("decision", "")
    last_stage = lj.get("stage", "")
    last_tool = lj.get("tool", "")
    last_target = lj.get("target", "")
except Exception:
    last_ts, last_dec, last_stage, last_tool, last_target = "", "", "", "", ""
try:
    d = json.load(open(os.path.expanduser("~/tools/verdict/findings.json")))
    findings = len(d.get("findings", []))
except Exception:
    findings = -1
docker_running = sh("docker ps --format '{{.Names}}' | wc -l")
docker_bad = sh("docker ps --format '{{.Names}} {{.Status}}' | grep -ci 'unhealthy'")
vpn = "up" if sh("ip -brief addr show tun0 2>/dev/null | grep -c tun0") not in ("", "0") else "down"
vpn_proc = sh("pgrep -f 'openvpn.*thm' | wc -l")
redamon_up = sh("pgrep -f 'redamon.sh up' | wc -l")
disk_free = sh("df --output=avail -BG / | tail -1 | tr -dc 0-9")
for k, v in [
    ("APPROVALS", approvals), ("LAST_TS", last_ts), ("LAST_DECISION", last_dec),
    ("LAST_STAGE", last_stage), ("LAST_TOOL", last_tool), ("LAST_TARGET", last_target),
    ("FINDINGS", findings), ("DOCKER_RUNNING", docker_running), ("DOCKER_BAD", docker_bad),
    ("VPN", vpn), ("VPN_PROC", vpn_proc), ("REDAMON_UP", redamon_up),
    ("DISK_FREE_GB", disk_free),
]:
    print(f"{k}={v}")
