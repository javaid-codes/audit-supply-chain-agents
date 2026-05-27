# Audit Supply Chain Agents

Use this extension when the user asks to audit Codex, Claude, Gemini, Cursor, VS Code, or agent-created Python/Node environments for compromised npm/PyPI packages, recent supply-chain attack exposure, or AI-agent persistence indicators.

## Workflow

1. Browse for current advisories unless the user supplies a complete package list. Prefer GitHub Security Advisories, npm/PyPI advisories, Microsoft, Google/Mandiant, StepSecurity, Socket, Snyk, Wiz, Endor Labs, Chainguard, CISA/NVD, JFrog, Aikido, or vendor incident posts.
2. Record exact package names and affected versions in an advisory JSON file. Use `references/known-advisory.json` as a seed only.
3. Run `scripts/audit_supply_chain_agents.py` from this extension directory. Use `--include-installed` when the user wants venv and `node_modules` inspection.
4. Treat active package metadata and active `.claude/settings*.json` or `.vscode/tasks.json` persistence indicators as high signal. Treat markdown and bundled example lockfile mentions as review-only.
5. Report high-risk findings first, then review-only findings, then benign name-only/non-bad-version matches.

## Commands

Run a one-off audit from the extension directory:

```bash
python3 -B scripts/audit_supply_chain_agents.py \
  --advisory references/known-advisory.json \
  --root "$HOME" \
  --include-installed
```

Run the scheduled-audit wrapper once without installing a background schedule:

```bash
scripts/run_scheduled_audit.sh
```

Install the optional macOS twice-weekly schedule only when the user explicitly asks:

```bash
scripts/install_twice_weekly_launchd.sh
```

