#!/bin/bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PYTHON="$(command -v python3.11 || command -v python3)"
LABEL="com.firmable.ingestion-worker"
PLIST="$HOME/Library/LaunchAgents/$LABEL.plist"
mkdir -p "$HOME/Library/LaunchAgents" "$ROOT/var/logs" "$ROOT/var/uploads"
cat > "$PLIST" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>Label</key><string>$LABEL</string>
<key>ProgramArguments</key><array><string>$PYTHON</string><string>-u</string><string>-m</string><string>firmable_intelligence.firmable.ingestion_worker</string></array>
<key>WorkingDirectory</key><string>$ROOT</string>
<key>RunAtLoad</key><true/><key>KeepAlive</key><true/>
<key>StandardOutPath</key><string>$ROOT/var/logs/ingestion-worker.log</string>
<key>StandardErrorPath</key><string>$ROOT/var/logs/ingestion-worker-error.log</string>
</dict></plist>
EOF
launchctl bootout "gui/$(id -u)" "$PLIST" >/dev/null 2>&1 || true
launchctl bootstrap "gui/$(id -u)" "$PLIST"

# Keep the existing Gemma discovery consumer alive independently as well.
GEMMA_LABEL="com.firmable.gemma-discovery-worker"
GEMMA_PLIST="$HOME/Library/LaunchAgents/$GEMMA_LABEL.plist"
cat > "$GEMMA_PLIST" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>Label</key><string>$GEMMA_LABEL</string>
<key>ProgramArguments</key><array><string>$PYTHON</string><string>-u</string><string>-m</string><string>firmable_intelligence.firmable.discovery_worker</string></array>
<key>WorkingDirectory</key><string>$ROOT</string>
<key>RunAtLoad</key><true/><key>KeepAlive</key><true/>
<key>StandardOutPath</key><string>$ROOT/var/logs/gemma-worker.log</string>
<key>StandardErrorPath</key><string>$ROOT/var/logs/gemma-worker-error.log</string>
</dict></plist>
EOF
launchctl bootout "gui/$(id -u)" "$GEMMA_PLIST" >/dev/null 2>&1 || true
launchctl bootstrap "gui/$(id -u)" "$GEMMA_PLIST"
echo "Installed $LABEL and $GEMMA_LABEL"
echo "Ingestion logs: tail -f '$ROOT/var/logs/ingestion-worker.log'"
echo "Gemma logs: tail -f '$ROOT/var/logs/gemma-worker.log'"
