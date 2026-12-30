#!/bin/sh
set -e
if [ -d /run/systemd/system ]; then
  systemctl daemon-reload || true
fi
echo "Start Hallow with: sudo systemctl enable --now hallow"
echo "Then open http://127.0.0.1:9090"
