#!/usr/bin/env bash
# Install the Inspecto companion as a systemd user service (cloud box).
# Token comes from ~/.config/inspecto-companion.env (chmod 600), never
# from this script.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
CONFIG="$HOME/.inspecto-companion.json"
[ -f "$CONFIG" ] || cp "$HERE/companion.example.json" "$CONFIG"
mkdir -p "$HOME/.config" "$HOME/.config/systemd/user"
ENV_FILE="$HOME/.config/inspecto-companion.env"
if [ ! -f "$ENV_FILE" ]; then
  echo "INSPECTO_TOKEN=replace-me" > "$ENV_FILE"
  chmod 600 "$ENV_FILE"
  echo "Edit $ENV_FILE and set the real token."
fi
cat > "$HOME/.config/systemd/user/inspecto-companion.service" <<EOF
[Unit]
Description=Agent Inspecto companion
After=network-online.target

[Service]
EnvironmentFile=$ENV_FILE
ExecStart=/usr/bin/python3 $HERE/inspecto_companion.py $CONFIG
Restart=always
RestartSec=5

[Install]
WantedBy=default.target
EOF
# Replace any old companion (any path) - it must not keep winning
# the single-instance lock/heartbeat after this install. Legacy
# INSPECTO-KILL is ignored and deleted; there is no lock latch.
rm -f "$(dirname "$CONFIG")/INSPECTO-KILL"
systemctl --user stop inspecto-companion.service 2>/dev/null || true
pkill -f '[i]nspecto_companion.py' 2>/dev/null || true
sleep 1
systemctl --user daemon-reload
systemctl --user enable inspecto-companion.service
systemctl --user restart inspecto-companion.service
echo "inspecto-companion service enabled (new build; old companions terminated). No lock latch."
