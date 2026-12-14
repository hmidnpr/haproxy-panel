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

def run_real_speedtest(addr, agent_port=9099, agent_token="", mb=5):
    host, tport = addr.rsplit(":", 1)
    hdr = {"X-Token": agent_token} if agent_token else {}
    rtts, agent_ok = [], False
    for _ in range(5):
        try:
            t0 = time.time()
            c = http.client.HTTPConnection(host, int(agent_port), timeout=2.5)
            c.request("GET", "/ping", headers=hdr)
            r = c.getresponse(); r.read(); c.close()
            if r.status == 200:
                agent_ok = True; rtts.append((time.time() - t0) * 1000)
        except Exception: break
    if not agent_ok:
        tr = []
        for _ in range(5):
            try:
                t0 = time.time(); s = socket.create_connection((host, int(tport)), timeout=2.0); s.close()
                tr.append((time.time() - t0) * 1000)
            except Exception: pass
        if not tr:
            return {"ok": False, "agent_ok": False, "ping": -1, "jitter": -1, "dl_mbps": 0, "ul_mbps": 0, "score": 0}
        ap, jit = round(sum(tr)/len(tr), 1), round(max(tr)-min(tr), 1) if len(tr) > 1 else 0.0
        return {"ok": True, "agent_ok": False, "ping": ap, "jitter": jit, "dl_mbps": 0, "ul_mbps": 0, "score": max(1, round(100 - ap*0.25 - jit*0.5, 1))}
    ap, jit = round(sum(rtts)/len(rtts), 1), round(max(rtts)-min(rtts), 1) if len(rtts) > 1 else 0.0
    dl = ul = 0.0
    try:
        t0 = time.time(); c = http.client.HTTPConnection(host, int(agent_port), timeout=15)
        c.request("GET", f"/download?mb={mb}", headers=hdr); r = c.getresponse(); tot = 0
        while True:
            ch = r.read(65536)
            if not ch: break
            tot += len(ch)
        c.close(); dl = round((tot * 8) / (max(0.01, time.time() - t0) * 1e6), 2)
    except Exception: pass
    try:
        tb, ch = int(mb) * 1048576, b"\x00" * 65536
        uh = {"Content-Length": str(tb), **hdr}
        t0 = time.time(); c = http.client.HTTPConnection(host, int(agent_port), timeout=15)
        c.putrequest("POST", "/upload")
        for k, v in uh.items(): c.putheader(k, v)
        c.endheaders(); sent = 0
        while sent < tb:
            n = min(65536, tb - sent); c.send(ch[:n]); sent += n
        r = c.getresponse(); r.read(); c.close()
        ul = round((sent * 8) / (max(0.01, time.time() - t0) * 1e6), 2)
    except Exception: pass
    return {"ok": True, "agent_ok": True, "ping": ap, "jitter": jit, "dl_mbps": dl, "ul_mbps": ul, "score": round(max(0, dl*0.55 + ul*0.35 - ap*0.15 - jit*0.2), 1)}

def monitor_loop():
    while True:
        try:
            cfg, live = load_cfg(), get_live_map()
            ta = cfg.get("telegram_alert", {}).get("enabled", False)
            for inb in cfg.get("inbounds", []):
                be = f"be_{inb['id']}"
                for s in inb.get("servers", []):
                    PING_CACHE[s["addr"]] = tcp_ping(s["addr"])
                    k = f"{be}:{s['name']}"; cur = live.get(k, {}).get("status", "UNKNOWN"); prv = LAST_STATUS.get(k)
                    if prv and prv != cur and ta and (cur.startswith("DOWN") or (prv.startswith("DOWN") and cur.startswith("UP"))):
                        send_tg_alert(cfg, f"{'🔴' if cur.startswith('DOWN') else '🟢'} <b>HAProxy Alert</b>\n{inb['name']} ({inb['port']}) | <b>{s['label']}</b>: {prv} ➔ {cur}")
                    LAST_STATUS[k] = cur
        except Exception: pass
        time.sleep(10)

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def ip_ok(self, cfg):
        wl = [x.strip() for x in cfg.get("ip_whitelist", "").split(",") if x.strip()]
        return not wl or self.client_address[0] in wl or self.client_address[0] == "127.0.0.1"
    def sess(self):
        c = SimpleCookie(self.headers.get("Cookie", ""))
        return c["hp_sess"].value if "hp_sess" in c and SESSIONS.get(c["hp_sess"].value, 0) > time.time() else None
    def jresp(self, o, code=200):
        self.send_response(code); self.send_header("Content-Type", "application/json; charset=utf-8"); self.end_headers()
        self.wfile.write(json.dumps(o, ensure_ascii=False).encode())
    def do_GET(self):
        cfg = load_cfg()
        if not self.ip_ok(cfg): self.send_response(403); self.end_headers(); return
        p = urlparse(self.path); sp = cfg.get("secret_path", "").strip().strip("/"); ep = f"/{sp}" if sp else "/"
        if p.path == ep or (not sp and p.path == "/"):
            self.send_response(200); self.send_header("Content-Type", "text/html; charset=utf-8"); self.end_headers()
            self.wfile.write(open("/opt/haproxy-panel/index.html", "rb").read() if self.sess() else LOGIN_HTML.encode()); return
        if not p.path.startswith("/api/"): self.send_response(404); self.end_headers(); return
        if not self.sess(): self.send_response(401); self.end_headers(); return
        if p.path == "/api/stats": self.jresp({"sys": get_sys_stats(), "live": get_live_map(), "pings": PING_CACHE, "cfg": cfg})
        elif p.path == "/api/logs": self.jresp({"logs": subprocess.run(["journalctl", "-u", "haproxy", "-n", "35", "--no-pager"], capture_output=True, text=True).stdout or "No logs"})
        elif p.path == "/api/raw_cfg": self.jresp({"content": open(HAPROXY_CFG, encoding="utf-8").read() if os.path.exists(HAPROXY_CFG) else ""})
        elif p.path == "/api/backup":
            self.send_response(200); self.send_header("Content-Type", "application/json"); self.send_header("Content-Disposition", 'attachment; filename="haproxy-backup.json"'); self.end_headers()
            self.wfile.write(json.dumps(cfg, indent=2, ensure_ascii=False).encode())
        elif p.path == "/api/action":
            q = parse_qs(p.query); a, be, sv = q.get("act", [""])[0], q.get("be", [""])[0], q.get("sv", [""])[0]
            if a == "disable" and be and sv: haproxy_cmd(f"disable server {be}/{sv}")
            elif a == "enable" and be and sv: haproxy_cmd(f"enable server {be}/{sv}")
            elif a == "clear_counters": haproxy_cmd("clear counters all")
            elif a == "restart_haproxy":
                r = subprocess.run(["systemctl", "restart", "haproxy"], capture_output=True, text=True)
                if r.returncode != 0: self.send_response(500); self.end_headers(); self.wfile.write(r.stderr.encode()); return
            elif a == "test_config":
                r = subprocess.run(["haproxy", "-c", "-f", HAPROXY_CFG], capture_output=True, text=True)
                self.jresp({"ok": r.returncode == 0, "msg": (r.stdout + r.stderr).strip()}); return
            elif a == "test_tg":
                ok, m = send_tg_alert(cfg, "✅ <b>HAProxy Smart Manager</b>\nTelegram alert verified.")
                self.jresp({"ok": ok, "msg": m}, 200 if ok else 400); return
            self.send_response(200); self.end_headers(); self.wfile.write(b"OK")
    def do_POST(self):
        cfg = load_cfg()
        if not self.ip_ok(cfg): self.send_response(403); self.end_headers(); return
        p = urlparse(self.path); raw = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode()
        b = json.loads(raw) if raw else {}
        if p.path == "/api/login":
            ip = self.client_address[0]; f, unl = LOGIN_FAILS.get(ip, (0, 0))
            if time.time() < unl: self.send_response(429); self.end_headers(); self.wfile.write(b"Wait 60s"); return
            if b.get("user") == cfg["auth"]["user"] and b.get("pass") == cfg["auth"]["pass"]:
                LOGIN_FAILS.pop(ip, None); tok = secrets.token_hex(24); SESSIONS[tok] = time.time() + 86400
                self.send_response(200); self.send_header("Set-Cookie", f"hp_sess={tok}; Path=/; HttpOnly; SameSite=Lax; Max-Age=86400"); self.end_headers(); self.wfile.write(b"OK")
            else:
                LOGIN_FAILS[ip] = (f + 1, time.time() + 60 if f + 1 >= 5 else 0)
                self.send_response(401); self.end_headers(); self.wfile.write(b"Invalid credentials")
            return
        if p.path == "/api/logout":
            if self.sess(): SESSIONS.pop(self.sess(), None)
            self.send_response(200); self.send_header("Set-Cookie", "hp_sess=; Path=/; Max-Age=0"); self.end_headers(); self.wfile.write(b"OK"); return
        if not self.sess(): self.send_response(401); self.end_headers(); return
        if p.path == "/api/speedtest":
            self.jresp(run_real_speedtest(b.get("addr", ""), cfg.get("agent_port", 9099), cfg.get("agent_token", ""), max(1, min(25, int(b.get("mb", 5) or 5))))); return
        if p.path == "/api/raw_cfg":
            tmp = "/tmp/haproxy_raw.cfg"; open(tmp, "w", encoding="utf-8").write(b.get("content", ""))
            chk = subprocess.run(["haproxy", "-c", "-f", tmp], capture_output=True, text=True)
            if chk.returncode != 0: self.send_response(400); self.end_headers(); self.wfile.write(chk.stderr.encode()); return
            shutil.move(tmp, HAPROXY_CFG); subprocess.run(["systemctl", "reload", "haproxy"], check=False)
            self.send_response(200); self.end_headers(); self.wfile.write(b"OK"); return
        if p.path == "/api/manage":
            act = b.get("action"); rst = False
            if act == "add_inbound": cfg["inbounds"].append({"id": f"inb_{b['port']}_{int(time.time())%1000}", "name": b["name"], "port": int(b["port"]), "maxconn": int(b["maxconn"]), "balance": b["balance"], "ip_limit": int(b.get("ip_limit", 0) or 0), "servers": []})
            elif act == "edit_inbound":
                for i in cfg["inbounds"]:
                    if i["id"] == b["id"]: i.update({"name": b["name"], "port": int(b["port"]), "maxconn": int(b["maxconn"]), "balance": b["balance"], "ip_limit": int(b.get("ip_limit", 0) or 0)})
            elif act == "del_inbound": cfg["inbounds"] = [x for x in cfg["inbounds"] if x["id"] != b["id"]]
            elif act == "add_server":
                for i in cfg["inbounds"]:
                    if i["id"] == b["inb_id"]: i["servers"].append({"name": f"srv_{int(time.time())%10000}", "label": b["label"], "addr": b["addr"], "maxconn": int(b["maxconn"]), "backup": bool(b["backup"]), "weight": int(b.get("weight", 100) or 100), "send_proxy": b.get("send_proxy", "off"), "inter": b.get("inter", "4s") or "4s", "fall": int(b.get("fall", 5) or 5), "rise": int(b.get("rise", 2) or 2)})
            elif act == "edit_server":
                for i in cfg["inbounds"]:
                    if i["id"] == b["inb_id"]:
                        for s in i["servers"]:
                            if s["name"] == b["name"]: s.update({"label": b["label"], "addr": b["addr"], "maxconn": int(b["maxconn"]), "backup": bool(b["backup"]), "weight": int(b.get("weight", 100) or 100), "send_proxy": b.get("send_proxy", "off"), "inter": b.get("inter", "4s") or "4s", "fall": int(b.get("fall", 5) or 5), "rise": int(b.get("rise", 2) or 2)})
            elif act == "promote_primary":
                for i in cfg["inbounds"]:
                    if i["id"] == b["inb_id"]:
                        for s in i["servers"]: s["backup"] = (s["name"] != b["name"])
            elif act == "del_server":
                for i in cfg["inbounds"]:
                    if i["id"] == b["inb_id"]: i["servers"] = [s for s in i["servers"] if s["name"] != b["name"]]
            elif act == "save_settings":
                if b.get("user"): cfg["auth"]["user"] = b["user"]
                if b.get("pass"): cfg["auth"]["pass"] = b["pass"]
                np = int(b.get("panel_port") or cfg["panel_port"])
                if np != cfg["panel_port"]: cfg["panel_port"] = np; rst = True
                cfg["secret_path"] = b.get("secret_path", "").strip().strip("/")
                cfg["ip_whitelist"] = b.get("ip_whitelist", "").strip()
                cfg["agent_port"] = int(b.get("agent_port") or 9099)
                cfg["agent_token"] = b.get("agent_token", "").strip()
                cfg["telegram_alert"] = {"enabled": bool(b.get("tg_enabled")), "bot_token": b.get("tg_token", "").strip(), "chat_id": b.get("tg_chat_id", "").strip()}
                save_cfg(cfg); self.jresp({"ok": True, "restart": rst, "port": cfg["panel_port"], "secret_path": cfg["secret_path"]})
                if rst: threading.Timer(1.2, lambda: subprocess.run(["systemctl", "restart", "haproxy-panel.service"], check=False)).start()
                return
            elif act == "restore_backup": cfg = b["data"]
            ok, msg = build_and_apply_haproxy(cfg)
            if ok: save_cfg(cfg); self.send_response(200); self.end_headers(); self.wfile.write(b"OK")
            else: self.send_response(400); self.end_headers(); self.wfile.write(msg.encode())

cfg = load_cfg(); build_and_apply_haproxy(cfg)
threading.Thread(target=monitor_loop, daemon=True).start()
ThreadingHTTPServer(("0.0.0.0", cfg.get("panel_port", 8090)), Handler).serve_forever()
