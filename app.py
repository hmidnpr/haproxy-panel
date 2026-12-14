import os, socket, subprocess, time, json, shutil, secrets, threading, urllib.request, urllib.parse
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlparse, parse_qs
from http.cookies import SimpleCookie

CFG_FILE = "/opt/haproxy-panel/config.json"
HAPROXY_CFG = "/etc/haproxy/haproxy.cfg"
SOCK_PATH = "/run/haproxy/admin.sock"

SESSIONS = {}
LOGIN_FAILS = {}
PING_CACHE = {}
LAST_STATUS = {}
LOCK = threading.Lock()

LOGIN_HTML = """<!DOCTYPE html>
<html lang="fa" dir="rtl"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1.0">
<title>ورود | HAProxy Smart Manager</title>
<style>
*{box-sizing:border-box;font-family:Tahoma,sans-serif}
body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:radial-gradient(circle at top,#1a1b30 0%,#09090b 60%);color:#f4f4f5;padding:16px}
.box{width:100%;max-width:370px;background:rgba(17,17,22,.9);border:1px solid #272732;border-radius:16px;padding:28px;box-shadow:0 20px 50px rgba(0,0,0,.5)}
.logo{display:flex;align-items:center;gap:10px;margin-bottom:20px}
.dot{width:10px;height:10px;border-radius:50%;background:#22c55e;box-shadow:0 0 12px #22c55e}
h2{margin:0;font-size:17px}p{margin:4px 0 0;font-size:12px;color:#a1a1aa}
.fg{margin-bottom:14px}label{display:block;font-size:12px;color:#a1a1aa;margin-bottom:6px}
input{width:100%;background:#09090b;border:1px solid #2a2a35;color:#fff;padding:11px 12px;border-radius:10px;font-size:13px;outline:none}
input:focus{border-color:#6366f1}
button{width:100%;background:linear-gradient(135deg,#6366f1,#38bdf8);color:#fff;border:none;padding:11px;border-radius:10px;font-weight:bold;font-size:13px;cursor:pointer;margin-top:6px}
button:hover{opacity:.92}
.err{color:#fca5a5;background:rgba(239,68,68,.12);border:1px solid rgba(239,68,68,.3);padding:8px 10px;border-radius:8px;font-size:12px;margin-bottom:12px;display:none}
</style></head><body>
<div class="box">
  <div class="logo"><span class="dot"></span><div><h2>HAProxy Smart Manager</h2><p>ورود به داشبورد مدیریت</p></div></div>
  <div id="err" class="err"></div>
  <form onsubmit="doLogin(event)">
    <div class="fg"><label>نام کاربری</label><input id="u" autocomplete="username" required></div>
    <div class="fg"><label>رمز عبور</label><input id="p" type="password" autocomplete="current-password" required></div>
    <button type="submit">ورود به پنل</button>
  </form>
</div>
<script>
async function doLogin(e){
  e.preventDefault();
  const err=document.getElementById("err");err.style.display="none";
  const r=await fetch("/api/login",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({user:document.getElementById("u").value,pass:document.getElementById("p").value})});
  if(r.ok){location.reload()}else{err.innerText=await r.text();err.style.display="block"}
}
</script></body></html>"""

def load_cfg():
    with open(CFG_FILE, encoding="utf-8") as f:
        d = json.load(f)
    d.setdefault("panel_port", 8090)
    d.setdefault("secret_path", "")
    d.setdefault("github", "https://github.com/hmidnpr/haproxy-panel")
    d.setdefault("telegram", "https://t.me/OxygenNetvpnbot")
    d.setdefault("telegram_alert", {"enabled": False, "bot_token": "", "chat_id": ""})
    d.setdefault("inbounds", [])
    return d

def save_cfg(d):
    with LOCK:
        with open(CFG_FILE, "w", encoding="utf-8") as f:
            json.dump(d, f, indent=2, ensure_ascii=False)

def send_tg_alert(cfg, text):
    ta = cfg.get("telegram_alert", {})
    token, chat_id = ta.get("bot_token", "").strip(), str(ta.get("chat_id", "")).strip()
    if not token or not chat_id:
        return False, "Token or Chat ID is empty"
    try:
        url = f"https://api.telegram.org/bot{token}/sendMessage"
        data = urllib.parse.urlencode({"chat_id": chat_id, "text": text, "parse_mode": "HTML"}).encode()
        req = urllib.request.Request(url, data=data)
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status == 200, "OK"
    except Exception as e:
        return False, str(e)

def build_and_apply_haproxy(cfg):
    lines = [
        "global", "    log /dev/log local0", "    log /dev/log local1 notice",
        "    chroot /var/lib/haproxy", "    stats socket /run/haproxy/admin.sock mode 660 level admin",
        "    stats timeout 30s", "    user haproxy", "    group haproxy", "    daemon", "    maxconn 20000", "",
        "defaults", "    mode tcp", "    log global", "    option tcplog", "    option dontlognull",
        "    option tcp-smart-accept", "    option tcp-smart-connect",
        "    timeout connect 10s", "    timeout client 1h", "    timeout server 1h", "    timeout check 5s", ""
    ]
    for inb in cfg.get("inbounds", []):
        fid, bid = inb["id"], f"be_{inb['id']}"
        lines += [f"frontend {fid}", f"    bind *:{inb['port']}", f"    maxconn {inb.get('maxconn', 5000)}", f"    default_backend {bid}", ""]
        lines += [f"backend {bid}", "    mode tcp", f"    balance {inb.get('balance', 'first')}"]
        for srv in inb.get("servers", []):
            bkp = " backup" if srv.get("backup") else ""
            lines.append(f"    server {srv['name']} {srv['addr']} check inter 4s fall 5 rise 2{bkp} maxconn {srv.get('maxconn', 2000)}")
        lines.append("")
    tmp = "/tmp/haproxy_test.cfg"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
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
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(2)
        s.connect(SOCK_PATH)
        s.sendall((cmd + "\n").encode())
        d = b""
        while True:
            c = s.recv(4096)
            if not c:
                break
            d += c
        s.close()
        return d.decode(errors="ignore")
    except Exception:
        return ""

def get_live_map():
    stats = {}
    for l in haproxy_cmd("show stat").splitlines():
        if l.startswith("#") or not l.strip():
            continue
        c = l.split(",")
        if len(c) >= 25:
            stats[f"{c[0]}:{c[1]}"] = {
                "scur": int(c[4] or 0), "smax": int(c[5] or 0), "slim": int(c[6] or 0),
                "bin": round(int(c[8] or 0) / (1024 ** 3), 2), "bout": round(int(c[9] or 0) / (1024 ** 3), 2),
                "econ": int(c[13] or 0), "status": c[17]
            }
    return stats

def get_sys_stats():
    load = float(open("/proc/loadavg").read().split()[0])
    cores = os.cpu_count() or 1
    up_sec = int(float(open("/proc/uptime").read().split()[0]))
    d, h, m = up_sec // 86400, (up_sec % 86400) // 3600, (up_sec % 3600) // 60
    uptime_str = f"{d}d {h}h {m}m" if d else f"{h}h {m}m"
    mem = {l.split()[0].rstrip(":"): int(l.split()[1]) for l in open("/proc/meminfo")}
    rt, ru = mem["MemTotal"] / 1024, (mem["MemTotal"] - mem["MemAvailable"]) / 1024
    rx = tx = 0
    for l in open("/proc/net/dev").readlines()[2:]:
        p = l.split()
        iface = p[0].rstrip(":")
        if iface != "lo" and not iface.startswith("ct-"):
            rx += int(p[1])
            tx += int(p[9])
    ha_ok = subprocess.run(["systemctl", "is-active", "--quiet", "haproxy"]).returncode == 0
    return {
        "cpu_pct": min(100, round((load / cores) * 100)), "load": load, "cores": cores,
        "ram_pct": round((ru / rt) * 100), "ram_used": round(ru), "ram_total": round(rt),
        "rx": rx, "tx": tx, "uptime": uptime_str, "haproxy_active": ha_ok
    }

def tcp_ping(addr):
    try:
        host, port = addr.rsplit(":", 1)
        t0 = time.time()
        s = socket.create_connection((host, int(port)), timeout=1.5)
        s.close()
        return round((time.time() - t0) * 1000)
    except Exception:
        return -1

def monitor_loop():
    while True:
        try:
            cfg = load_cfg()
            live = get_live_map()
            ta_on = cfg.get("telegram_alert", {}).get("enabled", False)
            for inb in cfg.get("inbounds", []):
                be = f"be_{inb['id']}"
                for srv in inb.get("servers", []):
                    PING_CACHE[srv["addr"]] = tcp_ping(srv["addr"])
                    key = f"{be}:{srv['name']}"
                    cur_st = live.get(key, {}).get("status", "UNKNOWN")
                    prev_st = LAST_STATUS.get(key)
                    if prev_st and prev_st != cur_st and ta_on:
                        if cur_st.startswith("DOWN") or (prev_st.startswith("DOWN") and cur_st.startswith("UP")):
                            icon = "🔴" if cur_st.startswith("DOWN") else "🟢"
                            msg = f"{icon} <b>HAProxy Alert</b>\nپورت: <code>{inb['name']} ({inb['port']})</code>\nتانل: <b>{srv['label']}</b> (<code>{srv['addr']}</code>)\nوضعیت: <b>{prev_st} ➔ {cur_st}</b>"
                            send_tg_alert(cfg, msg)
                    LAST_STATUS[key] = cur_st
        except Exception:
            pass
        time.sleep(10)

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def get_session(self):
        c = SimpleCookie(self.headers.get("Cookie", ""))
        if "hp_sess" in c:
            tok = c["hp_sess"].value
            exp = SESSIONS.get(tok, 0)
            if exp > time.time():
                return tok
            SESSIONS.pop(tok, None)
        return None

    def send_json(self, obj, code=200):
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.end_headers()
        self.wfile.write(json.dumps(obj, ensure_ascii=False).encode())

    def do_GET(self):
        cfg = load_cfg()
        p = urlparse(self.path)
        sp = cfg.get("secret_path", "").strip().strip("/")
        entry_path = f"/{sp}" if sp else "/"

        if p.path == entry_path or (not sp and p.path == "/"):
            if not self.get_session():
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.end_headers()
                self.wfile.write(LOGIN_HTML.encode("utf-8"))
                return
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            self.wfile.write(open("/opt/haproxy-panel/index.html", "rb").read())
            return

        if not p.path.startswith("/api/"):
            self.send_response(404)
            self.end_headers()
            self.wfile.write(b"Not Found")
            return

        if not self.get_session():
            self.send_response(401)
            self.end_headers()
            self.wfile.write(b"Unauthorized")
            return

        if p.path == "/api/stats":
            self.send_json({"sys": get_sys_stats(), "live": get_live_map(), "pings": PING_CACHE, "cfg": cfg})
        elif p.path == "/api/logs":
            res = subprocess.run(["journalctl", "-u", "haproxy", "-n", "30", "--no-pager"], capture_output=True, text=True)
            self.send_json({"logs": res.stdout or res.stderr or "No logs available"})
        elif p.path == "/api/backup":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Disposition", 'attachment; filename="haproxy-panel-backup.json"')
            self.end_headers()
            self.wfile.write(json.dumps(cfg, indent=2, ensure_ascii=False).encode())
        elif p.path == "/api/action":
            q = parse_qs(p.query)
            a, be, sv = q.get("act", [""])[0], q.get("be", [""])[0], q.get("sv", [""])[0]
            if a == "disable" and be and sv:
                haproxy_cmd(f"disable server {be}/{sv}")
            elif a == "enable" and be and sv:
                haproxy_cmd(f"enable server {be}/{sv}")
            elif a == "clear_counters":
                haproxy_cmd("clear counters all")
            elif a == "restart_haproxy":
                res = subprocess.run(["systemctl", "restart", "haproxy"], capture_output=True, text=True)
                if res.returncode != 0:
                    self.send_response(500); self.end_headers(); self.wfile.write((res.stderr or "Restart failed").encode()); return
            elif a == "test_config":
                res = subprocess.run(["haproxy", "-c", "-f", HAPROXY_CFG], capture_output=True, text=True)
                self.send_json({"ok": res.returncode == 0, "msg": (res.stdout + res.stderr).strip()})
                return
            elif a == "test_tg":
                ok, msg = send_tg_alert(cfg, "✅ <b>HAProxy Smart Manager</b>\nاتصال ربات تلگرام با موفقیت تست شد.")
                self.send_json({"ok": ok, "msg": msg}, 200 if ok else 400)
                return
            self.send_response(200); self.end_headers(); self.wfile.write(b"OK")

    def do_POST(self):
        p = urlparse(self.path)
        body_raw = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode()
        body = json.loads(body_raw) if body_raw else {}
        cfg = load_cfg()

        if p.path == "/api/login":
            ip = self.client_address[0]
            fails, unlock = LOGIN_FAILS.get(ip, (0, 0))
            if time.time() < unlock:
                self.send_response(429); self.end_headers(); self.wfile.write("تعداد تلاش ناموفق زیاد است. ۱ دقیقه صبر کنید.".encode()); return
            if body.get("user") == cfg["auth"]["user"] and body.get("pass") == cfg["auth"]["pass"]:
                LOGIN_FAILS.pop(ip, None)
                tok = secrets.token_hex(24)
                SESSIONS[tok] = time.time() + 86400
                self.send_response(200)
                self.send_header("Set-Cookie", f"hp_sess={tok}; Path=/; HttpOnly; SameSite=Lax; Max-Age=86400")
                self.end_headers()
                self.wfile.write(b"OK")
            else:
                fails += 1
                LOGIN_FAILS[ip] = (fails, time.time() + 60 if fails >= 5 else 0)
                self.send_response(401); self.end_headers(); self.wfile.write("نام کاربری یا رمز عبور اشتباه است.".encode())
            return

        if p.path == "/api/logout":
            tok = self.get_session()
            if tok:
                SESSIONS.pop(tok, None)
            self.send_response(200)
            self.send_header("Set-Cookie", "hp_sess=; Path=/; Max-Age=0")
            self.end_headers()
            self.wfile.write(b"OK")
            return

        if not self.get_session():
            self.send_response(401); self.end_headers(); self.wfile.write(b"Unauthorized"); return

        if p.path == "/api/manage":
            act = body.get("action")
            need_panel_restart = False

            if act == "add_inbound":
                cfg["inbounds"].append({
                    "id": f"inb_{body['port']}_{int(time.time())%1000}",
                    "name": body["name"], "port": int(body["port"]),
                    "maxconn": int(body["maxconn"]), "balance": body["balance"], "servers": []
                })
            elif act == "edit_inbound":
                for inb in cfg["inbounds"]:
                    if inb["id"] == body["id"]:
                        inb["name"] = body["name"]
                        inb["port"] = int(body["port"])
                        inb["maxconn"] = int(body["maxconn"])
                        inb["balance"] = body["balance"]
            elif act == "del_inbound":
                cfg["inbounds"] = [x for x in cfg["inbounds"] if x["id"] != body["id"]]
            elif act == "add_server":
                for inb in cfg["inbounds"]:
                    if inb["id"] == body["inb_id"]:
                        inb["servers"].append({
                            "name": f"srv_{int(time.time())%10000}", "label": body["label"],
                            "addr": body["addr"], "maxconn": int(body["maxconn"]), "backup": bool(body["backup"])
                        })
            elif act == "edit_server":
                for inb in cfg["inbounds"]:
                    if inb["id"] == body["inb_id"]:
                        for s in inb["servers"]:
                            if s["name"] == body["name"]:
                                s["label"] = body["label"]
                                s["addr"] = body["addr"]
                                s["maxconn"] = int(body["maxconn"])
                                s["backup"] = bool(body["backup"])
            elif act == "del_server":
                for inb in cfg["inbounds"]:
                    if inb["id"] == body["inb_id"]:
                        inb["servers"] = [s for s in inb["servers"] if s["name"] != body["name"]]
            elif act == "save_settings":
                if body.get("user"): cfg["auth"]["user"] = body["user"]
                if body.get("pass"): cfg["auth"]["pass"] = body["pass"]
                new_port = int(body.get("panel_port") or cfg["panel_port"])
                if new_port != cfg["panel_port"]:
                    cfg["panel_port"] = new_port
                    subprocess.run(["ufw", "allow", f"{new_port}/tcp"], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                    need_panel_restart = True
                cfg["secret_path"] = body.get("secret_path", "").strip().strip("/")
                cfg["telegram_alert"] = {
                    "enabled": bool(body.get("tg_enabled", False)),
                    "bot_token": body.get("tg_token", "").strip(),
                    "chat_id": body.get("tg_chat_id", "").strip()
                }
                save_cfg(cfg)
                self.send_json({"ok": True, "restart": need_panel_restart, "port": cfg["panel_port"], "secret_path": cfg["secret_path"]})
                if need_panel_restart:
                    threading.Timer(1.2, lambda: subprocess.run(["systemctl", "restart", "haproxy-panel.service"], check=False)).start()
                return
            elif act == "restore_backup":
                new_cfg = body.get("data")
                if not isinstance(new_cfg, dict) or "inbounds" not in new_cfg:
                    self.send_response(400); self.end_headers(); self.wfile.write("فایل بکاپ نامعتبر است.".encode()); return
                cfg = new_cfg

            ok, msg = build_and_apply_haproxy(cfg)
            if ok:
                save_cfg(cfg)
                self.send_response(200); self.end_headers(); self.wfile.write(b"OK")
            else:
                self.send_response(400); self.end_headers(); self.wfile.write(msg.encode())

cfg = load_cfg()
build_and_apply_haproxy(cfg)
threading.Thread(target=monitor_loop, daemon=True).start()
ThreadingHTTPServer(("0.0.0.0", cfg.get("panel_port", 8090)), Handler).serve_forever()
