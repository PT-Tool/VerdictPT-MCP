# GVM solo step — RedAmon + GVM (Greenbone Vulnerability Manager / OpenVAS)

**Tool:** RedAmon with GVM · **Status: LIVE** — RedAmon 7.10.1
installed; GVM images present. GVM is KEPT in the pipeline by the
user's instruction — do not remove it. NOTE (2026-11-28): `up --gvm`
only starts GVM when the `.gvm-enabled` flag file exists in
~/tools/redamon/ — the --gvm flag alone is ignored by `cmd_up` (it
reads is_gvm_enabled only). The flag file was created 2026-11-28 and
the solo feed sync ran (see ~/tools/verdict/runs/gvm-sync-20261128/).

## What GVM is
Greenbone Vulnerability Manager, the open-source scanner formerly
called OpenVAS. Network/service vulnerability scanning with 170,000+
checks (NVTs), 7 scan profiles, scans from ~2 min to ~8 h depending
on scope. It is the network/service backup for Deep Eye (Stage B).

## Why it runs solo
- With GVM, RedAmon needs 4 cores / 10 GB RAM (16 GB recommended) /
  110 GB disk, +4 containers (+~8 one-shot feed containers),
  ~9.4 GB RAM reserved, ~250 GB for a real deployment.
- On this 4 vCPU / 16 GB box that is effectively the whole machine.
  It runs ALONE, everything else stopped, or it will OOM.

## Approval prompt (human reads this first)
> GVM solo step, RedAmon + GVM, target `<target>`.
> Command: `cd ~/tools/redamon && ./redamon.sh up --gvm`
> First run: ~30 min feed sync. All other stacks must be stopped.

## Exact commands
```bash
# 1. Stop everything else first (verify: docker ps shows nothing).
# 2. Start (after approval)
cd ~/tools/redamon && ./redamon.sh up --gvm
# 3. Wait for the first feed sync (~30 min). Check with:
#    gvm_solo(answer='status')
# 4. Trigger the scan (proposal + approved):
#    gvm_solo(answer='scan')   -- shows proposal
#    gvm_solo(answer='scan', approved=true)  -- starts GVM scan via
#    recon-orchestrator POST /gvm/<project_id>/start (no web UI).
#    Results are imported as unvalidated candidates automatically.
# 5. Stop
cd ~/tools/redamon && ./redamon.sh down
```

## Stop before next stage
```bash
cd ~/tools/redamon && ./redamon.sh down
```

## Envelope + no per-tool model (applies to every stage)
- After this stage, PRINT findings in the <<findings-json>> envelope
  (see AGENTS.md). Never write findings.json yourself.
- NO per-tool model (decided 2026-11-27): the console is the only
  brain. No tool points at Ollama or any model; there is no shared
  model endpoint and no setup.env. Strix, Shannon and PentAGI are
  wired to the headless Claude Code backend (2026-12-01); all other
  tools are deterministic CLI — no model, no browser UI.
