#!/usr/bin/env zsh
set -eu

SCRIPT_DIR="${0:A:h}"
RUNNER="$SCRIPT_DIR/run_scheduled_audit.sh"
PLIST="$HOME/Library/LaunchAgents/com.codex.audit-supply-chain-agents.plist"

mkdir -p "$HOME/Library/LaunchAgents"

cat > "$PLIST" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>com.codex.audit-supply-chain-agents</string>
  <key>ProgramArguments</key>
  <array>
    <string>/bin/zsh</string>
    <string>$RUNNER</string>
  </array>
  <key>StartCalendarInterval</key>
  <array>
    <dict>
      <key>Weekday</key>
      <integer>2</integer>
      <key>Hour</key>
      <integer>10</integer>
      <key>Minute</key>
      <integer>0</integer>
    </dict>
    <dict>
      <key>Weekday</key>
      <integer>5</integer>
      <key>Hour</key>
      <integer>10</integer>
      <key>Minute</key>
      <integer>0</integer>
    </dict>
  </array>
  <key>StandardOutPath</key>
  <string>$HOME/.codex/supply-chain-audit-reports/launchd.out.log</string>
  <key>StandardErrorPath</key>
  <string>$HOME/.codex/supply-chain-audit-reports/launchd.err.log</string>
</dict>
</plist>
EOF

launchctl unload "$PLIST" >/dev/null 2>&1 || true
launchctl load "$PLIST"
echo "Installed twice-weekly scan schedule: Tuesday and Friday at 10:00 local time."
