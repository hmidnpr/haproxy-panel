import os, socket, subprocess, time, json, shutil, secrets, threading, urllib.request, urllib.parse, http.client
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlparse, parse_qs
from http.cookies import SimpleCookie

CFG_FILE = "/opt/haproxy-panel/config.json"
HAPROXY_CFG = "/etc/haproxy/haproxy.cfg"
SOCK_PATH = "/run/haproxy/admin.sock"
SESSIONS, LOGIN_FAILS, PING_CACHE, LAST_STATUS = {}, {}, {}, {}
LOCK = threading.Lock()

LOGIN_HTML = """<!DOCTYPE html><html lang="fa" dir="rtl"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1.0"><title>Login | HAProxy Smart Manager</title><style>*{box-sizing:border-box;font-family:Tahoma,sans-serif}body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:radial-gradient(circle at top,#1a1b30 0%,#09090b 60%);color:#f4f4f5;padding:16px}.box{width:100%;max-width:360px;background:rgba(17,17,22,.92);border:1px solid #272732;border-radius:16px;padding:26px;box-shadow:0 20px 50px rgba(0,0,0,.55)}h2{margin:0 0 16px;font-size:16px}.fg{margin-bottom:12px}label{display:block;font-size:12px;color:#a1a1aa;margin-bottom:5px}input{width:100%;background:#09090b;border:1px solid #2a2a35;color:#fff;padding:10px;border-radius:9px;font-size:13px}button{width:100%;background:linear-gradient(135deg,#6366f1,#38bdf8);color:#fff;border:none;padding:10px;border-radius:9px;font-weight:bold;cursor:pointer;margin-top:6px}.err{color:#fca5a5;background:rgba(239,68,68,.12);padding:8px;border-radius:8px;font-size:12px;margin-bottom:10px;display:none}</style></head><body><div class="box"><h2>HAProxy Smart Manager</h2><div id="err" class="err"></div><form onsubmit="doLogin(event)"><div class="fg"><label>Username / نام کاربری</label><input id="u" required></div><div class="fg"><label>Password / رمز عبور</label><input id="p" type="password" required></div><button type="submit">Sign In / ورود</button></form></div><script>async function doLogin(e){e.preventDefault();const err=document.getElementById("err");err.style.display="none";const r=await fetch("/api/login",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({user:document.getElementById("u").value,pass:document.getElementById("p").value})});if(r.ok)location.reload();else{err.innerText=await r.text();err.style.display="block"}}</script></body></html>"""

def load_cfg():
    with open(CFG_FILE, encoding="utf-8") as f:
        d = json.load(f)
    for k, v in [("panel_port", 8090), ("secret_path", ""), ("ip_whitelist", ""), ("agent_port", 9099), ("agent_token", ""), ("github", "https://github.com/hmidnpr/haproxy-panel"), ("telegram", "https://t.me/OxygenNetvpnbot"), ("telegram_alert", {"enabled": False, "bot_token": "", "chat_id": ""}), ("inbounds", [])]:
        d.setdefault(k, v)
    return d

def save_cfg(d):
    with LOCK:
        with open(CFG_FILE, "w", encoding="utf-8") as f:
            json.dump(d, f, indent=2, ensure_ascii=False)

def send_tg_alert(cfg, text):
    ta = cfg.get("telegram_alert", {})
    tok, cid = ta.get("bot_token", "").strip(), str(ta.get("chat_id", "")).strip()
    if not tok or not cid:
        return False, "Token/ChatID empty"
    try:
        data = urllib.parse.urlencode({"chat_id": cid, "text": text, "parse_mode": "HTML"}).encode()
        with urllib.request.urlopen(urllib.request.Request(f"https://api.telegram.org/bot{tok}/sendMessage", data=data), timeout=5) as r:
            return r.status == 200, "OK"
    except Exception as e:
        return False, str(e)

def build_and_apply_haproxy(cfg):
    lines = ["global", "    log /dev/log local0", "    log /dev/log local1 notice", "    chroot /var/lib/haproxy", "    stats socket /run/haproxy/admin.sock mode 660 level admin", "    stats timeout 30s", "    user haproxy", "    group haproxy", "    daemon", "    maxconn 20000", "", "defaults", "    mode tcp", "    log global", "    option tcplog", "    option dontlognull", "    option tcp-smart-accept", "    option tcp-smart-connect", "    timeout connect 10s", "    timeout client 1h", "    timeout server 1h", "    timeout check 5s", ""]
    for inb in cfg.get("inbounds", []):
        fid, bid = inb["id"], f"be_{inb['id']}"
        lines += [f"frontend {fid}", f"    bind *:{inb['port']}", f"    maxconn {inb.get('maxconn', 5000)}"]
        if int(inb.get("ip_limit", 0) or 0) > 0:
            lines += ["    stick-table type ip size 100k expire 30s store conn_cur", "    tcp-request connection track-sc0 src", f"    tcp-request connection reject if {{ src_conn_cur gt {int(inb['ip_limit'])} }}"]
        lines += [f"    default_backend {bid}", "", f"backend {bid}", "    mode tcp", f"    balance {inb.get('balance', 'first')}"]
        for s in inb.get("servers", []):
            bkp = " backup" if s.get("backup") else ""
            sp = " send-proxy-v2" if s.get("send_proxy") == "v2" else (" send-proxy" if s.get("send_proxy") == "v1" else "")
            lines.append(f"    server {s['name']} {s['addr']} check inter {s.get('inter','4s') or '4s'} fall {int(s.get('fall',5) or 5)} rise {int(s.get('rise',2) or 2)} weight {int(s.get('weight',100) or 100)}{bkp}{sp} maxconn {s.get('maxconn', 2000)}")
        lines.append("")
    tmp = "/tmp/haproxy_test.cfg"
    open(tmp, "w", encoding="utf-8").write("\n".join(lines) + "\n")
    chk = subprocess.run(["haproxy", "-c", "-f", tmp], capture_output=True, text=True)
    if chk.returncode != 0:
        return False, chk.stderr
    if os.path.exists(HAPROXY_CFG):
        shutil.copy2(HAPROXY_CFG, HAPROXY_CFG + ".bak")
    shutil.move(tmp, HAPROXY_CFG)
    subprocess.run(["systemctl", "reload", "haproxy"], check=False)
    return True, "OK"

def haproxy_cmd(cmd):
    try:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); s.settimeout(2); s.connect(SOCK_PATH)
        s.sendall((cmd + "\n").encode()); d = b""
        while True:
            c = s.recv(4096)
            if not c: break
            d += c
        s.close(); return d.decode(errors="ignore")
    except Exception: return ""

def get_live_map():
    stats = {}
    for l in haproxy_cmd("show stat").splitlines():
        if l.startswith("#") or not l.strip(): continue
        c = l.split(",")
        if len(c) >= 25:
            stats[f"{c[0]}:{c[1]}"] = {"scur": int(c[4] or 0), "smax": int(c[5] or 0), "slim": int(c[6] or 0), "bin": round(int(c[8] or 0) / (1024**3), 2), "bout": round(int(c[9] or 0) / (1024**3), 2), "econ": int(c[13] or 0), "status": c[17]}
    return stats

def get_sys_stats():
    load = float(open("/proc/loadavg").read().split()[0]); cores = os.cpu_count() or 1
    up = int(float(open("/proc/uptime").read().split()[0])); d, h, m = up // 86400, (up % 86400) // 3600, (up % 3600) // 60
    mem = {l.split()[0].rstrip(":"): int(l.split()[1]) for l in open("/proc/meminfo")}
    rt, ru = mem["MemTotal"] / 1024, (mem["MemTotal"] - mem["MemAvailable"]) / 1024; rx = tx = 0
    for l in open("/proc/net/dev").readlines()[2:]:
        p = l.split(); iface = p[0].rstrip(":")
        if iface != "lo" and not iface.startswith("ct-"): rx += int(p[1]); tx += int(p[9])
    return {"cpu_pct": min(100, round((load / cores) * 100)), "ram_pct": round((ru / rt) * 100), "rx": rx, "tx": tx, "uptime": f"{d}d {h}h {m}m" if d else f"{h}h {m}m", "haproxy_active": subprocess.run(["systemctl", "is-active", "--quiet", "haproxy"]).returncode == 0}

def tcp_ping(addr):
    try:
        h, p = addr.rsplit(":", 1); t0 = time.time(); s = socket.create_connection((h, int(p)), timeout=1.5); s.close()
        return round((time.time() - t0) * 1000)
    except Exception: return -1
