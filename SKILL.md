---
name: audit-supply-chain-agents
description: Audit Codex, Claude, Gemini, Cursor, VS Code, and agent-created Python/Node environments for packages named in recent software supply-chain attacks and for AI-agent persistence indicators. Use when a user asks to check whether compromised npm/PyPI packages, Shai-Hulud/Mini Shai-Hulud style package names, malicious lockfile versions, or suspicious .claude/settings.json, .vscode/tasks.json, AGENTS.md, CLAUDE.md, GEMINI.md, or Codex markdown/config files are present locally.
---

# Audit Supply Chain Agents

## Workflow

1. Build a current affected-package list.
   - Browse first unless the user supplies a complete advisory list. Supply-chain attacks change quickly.
   - Prefer primary or reputable security sources: GitHub Security Advisories, npm/PyPI advisories, Microsoft, Google/Mandiant, StepSecurity, Socket, Snyk, Wiz, Endor Labs, Chainguard, CISA/NVD, JFrog, Aikido, or vendor incident posts.
   - Record exact package names and bad versions when available. Record watch namespaces/prefixes separately when reports give only ecosystems such as `@antv/*`.
   - Use `references/known-incidents.md` only as seed context, not as a replacement for current browsing.

2. Identify local surfaces to scan.
   - Agent config and instruction files: `~/.codex`, `~/.claude`, `~/.gemini`, project `AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `.claude/settings*.json`, `.vscode/tasks.json`, and related markdown.
   - Dependency manifests and lockfiles: `package.json`, `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `pyproject.toml`, `requirements*.txt`.
   - Installed dependencies: `node_modules/*/package.json` and Python `*.dist-info/METADATA` inside venvs.
   - Scratch areas if relevant: `/private/tmp`, `/tmp`, or user-specified agent work folders.

3. Create a temporary advisory JSON file and run the scanner.
   - Do not put the advisory JSON inside the skill folder; use `/tmp` or the current workspace.
   - Include exact bad versions under `bad_versions`.
   - Include watch-only exact names under `watch_names`.
   - Include watch namespaces/prefixes under `watch_prefixes`.
   - For unattended scheduled scans, use `references/known-advisory.json` and update it as new incidents are confirmed.

Example:

```json
{
  "bad_versions": {
    "debug": ["4.4.2"],
    "chalk": ["5.6.1"],
    "mistralai": ["2.4.6"],
    "guardrails-ai": ["0.10.1"]
  },
  "watch_names": ["echarts-for-react", "timeago.js", "size-sensor"],
  "watch_prefixes": ["@antv/", "@tanstack/", "@mistralai/"]
}
```

Run:

```bash
python3 /Users/salmanjavaid/.codex/skills/audit-supply-chain-agents/scripts/audit_supply_chain_agents.py \
  --advisory /tmp/advisory.json \
  --root "$HOME/.codex" \
  --root "$HOME/.claude" \
  --root "$HOME/.gemini" \
  --root "$PWD" \
  --include-installed
```

Add project roots such as `~/Local Data` only when the user wants a broader machine scan. Broad scans can be slow; exclude media/system directories.

4. Separately inspect persistence indicators.
   - Treat `.claude/settings*.json` with `hooks`, especially `SessionStart`, as high signal.
   - Treat `.vscode/tasks.json` tasks that run unknown `node`, `bun`, `bash`, `curl`, remote scripts, `setup.mjs`, or `router_runtime.js` on folder open as high signal.
   - Hunt for: `gh-token-monitor`, `IfYouRevokeThisTokenItWillWipeTheComputerOfTheOwner`, `router_runtime.js`, `setup.mjs`, `filev2.getsession.org`, `t.m-kosche.com`, unexpected `SessionStart` hooks, unexpected commits/messages such as `chore: update dependencies` when cited by the advisory.
   - Treat matches inside markdown documentation or bundled dependency example lockfiles as review-only until an installed package metadata file or active agent config confirms the finding.

5. Report with exactness.
   - Lead with `BAD_EXACT_VERSION` findings if any.
   - Separate benign name-only matches from exact compromised versions.
   - State which roots were scanned and which were intentionally skipped.
   - Cite web sources used to build the advisory list.
   - If bad versions or persistence are found, advise containment before credential rotation when the advisory mentions destructive persistence.

## Output Shape

Use a concise security-audit format:

- `Verdict`: clear status such as "No exact compromised versions found" or "Compromised package present".
- `High-risk findings`: exact package/version or suspicious persistence file paths.
- `Text-only review findings`: lockfile/documentation mentions that need confirmation.
- `Name-only/watch findings`: installed package names present at non-bad versions or ecosystem-only matches.
- `Coverage`: roots scanned, venv/node_modules counts, skipped paths.
- `Sources`: links to advisories used.
- `Next actions`: only when findings or meaningful uncertainty remain.

## Scanner

Use `scripts/audit_supply_chain_agents.py` for deterministic local scanning. It reads installed npm package metadata, Python package metadata, JSON lockfiles/manifests, requirements files, and agent persistence files. Patch the script only if the local environment needs a new manifest format.

## Twice-Weekly Scheduling

Do not install a background job unless the user explicitly asks to enable scheduling. The skill ships scheduling support in two forms:

- Local macOS schedule: run `scripts/install_twice_weekly_launchd.sh` to install a LaunchAgent that runs Tuesday and Friday at 10:00 local time.
- GitHub schedule: `.github/workflows/twice-weekly-audit.yml` runs on Monday and Thursday by cron and can also be triggered manually.

Scheduled runs use `references/known-advisory.json`, scan installed dependencies when available, and write local macOS reports to `$HOME/.codex/supply-chain-audit-reports`.
