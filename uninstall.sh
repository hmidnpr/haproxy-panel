#!/bin/bash
set -e
systemctl disable --now haproxy-panel.service 2>/dev/null || true
rm -f /etc/systemd/system/haproxy-panel.service /usr/local/bin/haproxy-panel
rm -rf /opt/haproxy-panel
systemctl daemon-reload
echo "Uninstalled."
