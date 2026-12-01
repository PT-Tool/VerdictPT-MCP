# Install Verdict on a new machine

Verdict is one repository. Run these steps once per machine. Everything else is
handled by `install/setup.sh`.

## 1. Prerequisites (you install these once, with sudo)

Run `bash install/setup.sh --check` at any time. It prints each missing
prerequisite with the exact command to fix it. The script never runs sudo.

- Docker (daemon running, your user in the `docker` group)
- GitHub CLI, logged in: `gh auth login`
- Node 22 in `~/.local/node22` (or set `VERDICT_NODE22`)
- Python 3.12 with venv (`python3.12`, `python3-venv`)
- Google Chrome (report screenshots and Playwright)
- Claude Code CLI, then `claude` and `/login` once
- Command Code CLI, then `~/.local/node22/cmd login` once
- Go 1.22 or later (only to rebuild the PentAGI backend)

## 2. Get the code

    gh repo clone PT-Tool/VerdictPT-MCP ~/tools/verdict
    cd ~/tools/verdict

The default branch is `main`. It is the only branch.

## 3. Install everything

    bash install/setup.sh --install

This creates the Python environment, writes the per-machine configs, registers
the Verdict MCP server with Claude Code and Command Code (user scope), clones
and patches the tools at their pinned commits, builds them (PentAGI images,
Strix, Shannon, HexStrike), starts the services, and prints a result table.

## 4. Verify

    bash install/setup.sh --check

Every line should read `ok`. Restart Claude Code and Command Code once so they
load the server.

## Notes

- GVM is not started by setup. A run asks "Do you want GVM for this run?" and
  starts it only on yes (solo step, with an approval).
- Each tool run needs your approval first. Nothing scans a target without it.
- Credentials, findings, scope, runs and reports are never in the repository.
  They stay in your local working copy.
