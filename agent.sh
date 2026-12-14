#!/bin/bash
set -e
[ "$EUID" -ne 0 ] && echo "Run as root" && exit 1
mkdir -p /opt/haproxy-speed-agent
cat << 'PY' > /opt/haproxy-speed-agent/agent.py
import os
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlparse, parse_qs
PORT, TOKEN, CHUNK = int(os.environ.get("AGENT_PORT", 9099)), os.environ.get("AGENT_TOKEN", ""), b"\x00" * 65536
class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def ok(self):
        if TOKEN and self.headers.get("X-Token", "") != TOKEN:
            self.send_response(403); self.end_headers(); return False
        return True
    def do_GET(self):
        if not self.ok(): return
        p = urlparse(self.path)
        if p.path == "/ping":
            self.send_response(200); self.end_headers(); self.wfile.write(b"PONG")
        elif p.path == "/download":
            total = max(1, min(50, int(parse_qs(p.query).get("mb", ["5"])[0]))) * 1048576
            self.send_response(200); self.send_header("Content-Length", str(total)); self.end_headers()
            s = 0
            while s < total:
                n = min(65536, total - s); self.wfile.write(CHUNK[:n]); s += n
        else: self.send_response(404); self.end_headers()
    def do_POST(self):
        if not self.ok(): return
        if self.path == "/upload":
            rem = int(self.headers.get("Content-Length", 0))
            while rem > 0:
                d = self.rfile.read(min(65536, rem))
                if not d: break
                rem -= len(d)
            self.send_response(200); self.end_headers(); self.wfile.write(b"OK")
        else: self.send_response(404); self.end_headers()
ThreadingHTTPServer(("0.0.0.0", PORT), H).serve_forever()
PY
printf "[Unit]\nDescription=HAProxy Speedtest Agent\nAfter=network.target\n\n[Service]\nExecStart=/usr/bin/python3 /opt/haproxy-speed-agent/agent.py\nRestart=always\nUser=root\n\n[Install]\nWantedBy=multi-user.target\n" > /etc/systemd/system/haproxy-speed-agent.service
systemctl daemon-reload && systemctl enable --now haproxy-speed-agent.service
ufw allow 9099/tcp >/dev/null 2>&1 || true
echo "Speedtest Agent Active on Port 9099!"
