#!/bin/bash
set -e
RAW="https://raw.githubusercontent.com/hmidnpr/haproxy-panel/main"
DIR="/opt/haproxy-panel"
cp -r "$DIR" "/opt/haproxy-panel.bak.$(date +%Y%m%d_%H%M%S)"
curl -fsSL "$RAW/app.py" -o "$DIR/app.py"
curl -fsSL "$RAW/index.html" -o "$DIR/index.html"
curl -fsSL "$RAW/cli.sh" -o /usr/local/bin/haproxy-panel
chmod +x /usr/local/bin/haproxy-panel
python3 -m py_compile "$DIR/app.py"
systemctl daemon-reload && systemctl restart haproxy-panel.service
echo "Updated! Refresh browser (Ctrl+F5)."
