#!/bin/bash
set -e

GITHUB_URL="https://github.com/hmidnpr/haproxy-panel"
TELEGRAM_URL="https://t.me/OxygenNetvpnbot"

echo -e "\e[32m==================================================\e[0m"
echo -e "\e[36m   HAProxy Smart Manager & Monitor Installer\e[0m"
echo -e "\e[33m   GitHub:   $GITHUB_URL\e[0m"
echo -e "\e[33m   Telegram: $TELEGRAM_URL\e[0m"
echo -e "\e[32m==================================================\e[0m"

if [ "$EUID" -ne 0 ]; then
  echo -e "\e[31mPlease run as root (sudo bash install.sh)\e[0m"
  exit 1
fi

read -p "Enter Panel Port [default: 8090]: " PANEL_PORT
PANEL_PORT=${PANEL_PORT:-8090}

read -p "Enter Admin Username [default: admin]: " ADMIN_USER
ADMIN_USER=${ADMIN_USER:-admin}

read -p "Enter Admin Password [default: admin123]: " ADMIN_PASS
ADMIN_PASS=${ADMIN_PASS:-admin123}

echo -e "\e[36m[1/4] Installing dependencies (HAProxy & Python3)...\e[0m"
apt-get update -qq && apt-get install -y -qq haproxy python3 curl

echo -e "\e[36m[2/4] Optimizing Linux Kernel (TCP BBR & Limits)...\e[0m"
grep -q "net.core.default_qdisc=fq" /etc/sysctl.conf || echo "net.core.default_qdisc=fq" >> /etc/sysctl.conf
grep -q "net.ipv4.tcp_congestion_control=bbr" /etc/sysctl.conf || echo "net.ipv4.tcp_congestion_control=bbr" >> /etc/sysctl.conf
sysctl -p >/dev/null 2>&1 || true

mkdir -p /etc/systemd/system/haproxy.service.d
cat << 'EOF' > /etc/systemd/system/haproxy.service.d/limits.conf
[Service]
LimitNOFILE=65535
EOF

echo -e "\e[36m[3/4] Creating Panel Backend & Config...\e[0m"
mkdir -p /opt/haproxy-panel

cat << EOF > /opt/haproxy-panel/config.json
{
  "auth": {"user": "$ADMIN_USER", "pass": "$ADMIN_PASS"},
  "panel_port": $PANEL_PORT,
  "github": "$GITHUB_URL",
  "telegram": "$TELEGRAM_URL",
  "inbounds": []
}
EOF

cat << 'EOF' > /opt/haproxy-panel/app.py
import os, socket, subprocess, time, base64, json, shutil
from http.server import HTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlparse, parse_qs

CFG_FILE = "/opt/haproxy-panel/config.json"
HAPROXY_CFG = "/etc/haproxy/haproxy.cfg"
SOCK_PATH = "/run/haproxy/admin.sock"

def load_cfg(): return json.load(open(CFG_FILE, encoding="utf-8"))
def save_cfg(d): json.dump(d, open(CFG_FILE, "w", encoding="utf-8"), indent=2, ensure_ascii=False)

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
    open(tmp, "w").write("\n".join(lines) + "\n")
    chk = subprocess.run(["haproxy", "-c", "-f", tmp], capture_output=True, text=True)
    if chk.returncode != 0: return False, chk.stderr
    if os.path.exists(HAPROXY_CFG): shutil.copy2(HAPROXY_CFG, HAPROXY_CFG + ".bak")
    shutil.move(tmp, HAPROXY_CFG)
    subprocess.run(["systemctl", "reload", "haproxy"], check=False)
    return True, "OK"

def haproxy_cmd(cmd):
    try:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); s.settimeout(2); s.connect(SOCK_PATH); s.sendall((cmd + "\n").encode()); d = b""
        while True:
            c = s.recv(4096)
            if not c: break
            d += c
        s.close(); return d.decode(errors="ignore")
    except: return ""

def get_sys_stats():
    load = float(open("/proc/loadavg").read().split()[0]); cores = os.cpu_count() or 1
    mem = {l.split()[0].rstrip(":"): int(l.split()[1]) for l in open("/proc/meminfo")}
    rt, ru = mem["MemTotal"]/1024, (mem["MemTotal"]-mem["MemAvailable"])/1024; rx = tx = 0
    for l in open("/proc/net/dev").readlines()[2:]:
        p = l.split(); iface = p[0].rstrip(":")
        if iface != "lo" and not iface.startswith("ct-"): rx += int(p[1]); tx += int(p[9])
    return {"cpu_pct": min(100, round((load/cores)*100)), "load": load, "cores": cores, "ram_pct": round((ru/rt)*100), "ram_used": round(ru), "ram_total": round(rt), "rx": rx, "tx": tx}

def get_live_map():
    stats = {}
    for l in haproxy_cmd("show stat").splitlines():
        if l.startswith("#") or not l.strip(): continue
        c = l.split(",")
        if len(c) >= 25: stats[f"{c[0]}:{c[1]}"] = {"scur": int(c[4] or 0), "smax": int(c[5] or 0), "slim": int(c[6] or 0), "bin": round(int(c[8] or 0)/(1024**3), 2), "bout": round(int(c[9] or 0)/(1024**3), 2), "econ": int(c[13] or 0), "status": c[17]}
    return stats

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def check_auth(self):
        cfg = load_cfg(); exp = "Basic " + base64.b64encode(f"{cfg['auth']['user']}:{cfg['auth']['pass']}".encode()).decode()
        if self.headers.get("Authorization") != exp:
            self.send_response(401); self.send_header("WWW-Authenticate", 'Basic realm="HAProxy Manager"'); self.end_headers(); return False
        return True
    def do_GET(self):
        if not self.check_auth(): return
        p = urlparse(self.path)
        if p.path == "/":
            self.send_response(200); self.send_header("Content-Type", "text/html; charset=utf-8"); self.end_headers(); self.wfile.write(open("/opt/haproxy-panel/index.html", "rb").read())
        elif p.path == "/api/stats":
            self.send_response(200); self.send_header("Content-Type", "application/json"); self.end_headers(); self.wfile.write(json.dumps({"sys": get_sys_stats(), "live": get_live_map(), "cfg": load_cfg()}).encode())
        elif p.path == "/api/action":
            q = parse_qs(p.query); a, be, sv = q.get("act",[""])[0], q.get("be",[""])[0], q.get("sv",[""])[0]
            if a == "disable" and be and sv: haproxy_cmd(f"disable server {be}/{sv}")
            elif a == "enable" and be and sv: haproxy_cmd(f"enable server {be}/{sv}")
            elif a == "clear_counters": haproxy_cmd("clear counters all")
            self.send_response(200); self.end_headers(); self.wfile.write(b"OK")
    def do_POST(self):
        if not self.check_auth(): return
        if self.path == "/api/manage":
            body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))).decode()); cfg = load_cfg(); act = body.get("action")
            if act == "add_inbound": cfg["inbounds"].append({"id": f"inb_{body['port']}_{int(time.time())%1000}", "name": body["name"], "port": body["port"], "maxconn": body["maxconn"], "balance": body["balance"], "servers": []})
            elif act == "del_inbound": cfg["inbounds"] = [x for x in cfg["inbounds"] if x["id"] != body["id"]]
            elif act == "add_server":
                for inb in cfg["inbounds"]:
                    if inb["id"] == body["inb_id"]: inb["servers"].append({"name": f"srv_{int(time.time())%10000}", "label": body["label"], "addr": body["addr"], "maxconn": body["maxconn"], "backup": body["backup"]})
            elif act == "del_server":
                for inb in cfg["inbounds"]:
                    if inb["id"] == body["inb_id"]: inb["servers"] = [s for s in inb["servers"] if s["name"] != body["name"]]
            elif act == "save_auth": cfg["auth"]["user"] = body["user"]; cfg["auth"]["pass"] = body["pass"]
            ok, msg = build_and_apply_haproxy(cfg)
            if ok: save_cfg(cfg); self.send_response(200); self.end_headers(); self.wfile.write(b"OK")
            else: self.send_response(400); self.end_headers(); self.wfile.write(msg.encode())

cfg = load_cfg(); build_and_apply_haproxy(cfg)
HTTPServer(("0.0.0.0", cfg.get("panel_port", 8090)), Handler).serve_forever()
EOF

cat << 'EOF' > /opt/haproxy-panel/index.html
<!DOCTYPE html><html lang="fa" dir="rtl"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1.0"><title>HAProxy Smart Manager</title>
<style>
:root{--bg:#09090b;--card:#121215;--border:#27272a;--text:#fafafa;--muted:#a1a1aa;--green:#22c55e;--red:#ef4444;--amber:#f59e0b}
*{box-sizing:border-box;font-family:Tahoma,sans-serif}body{background:var(--bg);color:var(--text);margin:0;padding:18px}
.c{max-width:1150px;margin:0 auto}.hd{display:flex;justify-content:space-between;align-items:center;background:var(--card);border:1px solid var(--border);padding:14px 20px;border-radius:12px;margin-bottom:18px;flex-wrap:wrap;gap:10px}
.btn{background:#18181b;color:var(--text);border:1px solid var(--border);padding:8px 14px;border-radius:8px;cursor:pointer;font-size:12px;text-decoration:none;display:inline-flex;align-items:center}
.bp{background:#fafafa;color:#09090b;font-weight:bold;border:none}.bd{border-color:#7f1d1d;color:#fca5a5}.bs{border-color:#14532d;color:#86efac}
.g4{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:14px;margin-bottom:18px}
.g2{display:grid;grid-template-columns:repeat(auto-fit,minmax(310px,1fr));gap:14px;margin-bottom:18px}
.cd,.ib{background:var(--card);border:1px solid var(--border);border-radius:12px;padding:16px;margin-bottom:16px}.sc{background:#16161a;border:1px solid var(--border);border-radius:10px;padding:14px}
.bg{padding:3px 8px;border-radius:6px;font-size:11px;font-weight:bold}.bu{background:rgba(34,197,94,.15);color:var(--green)}.bdown{background:rgba(239,68,68,.15);color:var(--red)}.bm{background:rgba(245,158,11,.15);color:var(--amber)}
.md{display:none;position:fixed;inset:0;background:rgba(0,0,0,.8);z-index:50;align-items:center;justify-content:center;padding:15px}
.mc{background:var(--card);border:1px solid var(--border);border-radius:12px;padding:20px;width:100%;max-width:420px}
.fg{margin-bottom:12px}.fg label{display:block;font-size:12px;color:var(--muted);margin-bottom:5px}.fg input,.fg select{width:100%;background:#09090b;border:1px solid var(--border);color:var(--text);padding:9px;border-radius:8px}
</style></head><body><div class="c">
<div class="hd">
  <div style="display:flex;align-items:center;gap:12px;flex-wrap:wrap">
    <strong>مدیریت و مانیتورینگ HAProxy</strong>
    <a id="gh-link" href="#" target="_blank" class="btn" style="padding:4px 10px;font-size:11px;color:#a1a1aa">GitHub</a>
    <a id="tg-link" href="#" target="_blank" class="btn" style="padding:4px 10px;font-size:11px;color:#38bdf8">@OxygenNetvpnbot</a>
  </div>
  <div style="display:flex;gap:8px;flex-wrap:wrap">
    <button class="btn bp" onclick="openM('m-inb')">+ افزودن پورت جدید</button>
    <button class="btn" onclick="openSet()">تنظیمات</button>
    <button class="btn" onclick="api('/api/action?act=clear_counters')">صفر کردن خطاها</button>
  </div>
</div>
<div class="g4">
<div class="cd"><div style="font-size:12px;color:var(--muted)">کل کاربران آنلاین</div><div id="tu" style="font-size:28px;font-weight:bold;color:var(--green);margin-top:8px">0</div></div>
<div class="cd"><div style="font-size:12px;color:var(--muted)">پردازنده (CPU)</div><div id="cv" style="font-size:28px;font-weight:bold;margin-top:8px">0%</div></div>
<div class="cd"><div style="font-size:12px;color:var(--muted)">حافظه رم (RAM)</div><div id="rv" style="font-size:28px;font-weight:bold;margin-top:8px">0%</div></div>
<div class="cd"><div style="font-size:12px;color:var(--muted)">سرعت شبکه (DL/UL)</div><div id="ns" style="font-size:20px;font-weight:bold;margin-top:12px;direction:ltr;text-align:right">0 / 0 Mbps</div></div>
</div><div id="ic"></div></div>
<div class="md" id="m-inb"><div class="mc"><h3 style="margin-top:0">افزودن پورت ورودی</h3>
<div class="fg"><label>عنوان</label><input id="in-n" placeholder="ورودی جدید"></div>
<div class="fg"><label>شماره پورت</label><input id="in-p" type="number" placeholder="8443"></div>
<div class="fg"><label>سقف کاربران</label><input id="in-m" type="number" value="5000"></div>
<div class="fg"><label>الگوریتم</label><select id="in-b"><option value="first">Failover (بکاپ خودکار)</option><option value="roundrobin">Load Balance (تقسیم مساوی)</option><option value="leastconn">LeastConn (خلوت‌ترین)</option></select></div>
<div style="display:flex;gap:8px;justify-content:flex-end"><button class="btn" onclick="closeM()">لغو</button><button class="btn bp" onclick="addInb()">ذخیره</button></div></div></div>
<div class="md" id="m-srv"><div class="mc"><h3 style="margin-top:0">افزودن تانل مقصد</h3><input type="hidden" id="sv-id">
<div class="fg"><label>نام تانل</label><input id="sv-l" placeholder="تانل جدید"></div>
<div class="fg"><label>آدرس (IP:PORT)</label><input id="sv-a" dir="ltr" placeholder="10.77.1.2:2013"></div>
<div class="fg"><label>سقف کاربران</label><input id="sv-m" type="number" value="3000"></div>
<div class="fg"><label>نقش</label><select id="sv-b"><option value="0">مسیر اصلی (Primary)</option><option value="1">مسیر پشتیبان (Backup)</option></select></div>
<div style="display:flex;gap:8px;justify-content:flex-end"><button class="btn" onclick="closeM()">لغو</button><button class="btn bp" onclick="addSrv()">افزودن</button></div></div></div>
<div class="md" id="m-set"><div class="mc"><h3 style="margin-top:0">تنظیمات ورود</h3>
<div class="fg"><label>نام کاربری</label><input id="st-u"></div><div class="fg"><label>رمز عبور</label><input id="st-p" type="password"></div>
<div style="display:flex;gap:8px;justify-content:flex-end"><button class="btn" onclick="closeM()">بستن</button><button class="btn bp" onclick="saveSet()">ذخیره</button></div></div></div>
<script>
let lastNet=null,curCfg=null;
function openM(i){document.getElementById(i).style.display="flex"}
function closeM(){document.querySelectorAll(".md").forEach(m=>m.style.display="none")}
function openAddSrv(id){document.getElementById("sv-id").value=id;openM("m-srv")}
function openSet(){if(curCfg){document.getElementById("st-u").value=curCfg.auth.user;document.getElementById("st-p").value=curCfg.auth.pass}openM("m-set")}
async function api(u,b=null){const r=await fetch(u,b?{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(b)}:{});if(!r.ok)alert(await r.text());upd()}
function addInb(){const name=document.getElementById("in-n").value||"پورت جدید",port=parseInt(document.getElementById("in-p").value),maxconn=parseInt(document.getElementById("in-m").value)||5000,balance=document.getElementById("in-b").value;if(!port)return alert("پورت را وارد کنید");closeM();api("/api/manage",{action:"add_inbound",name,port,maxconn,balance})}
function delInb(id){if(confirm("حذف شود؟"))api("/api/manage",{action:"del_inbound",id})}
function addSrv(){const inb_id=document.getElementById("sv-id").value,label=document.getElementById("sv-l").value||"تانل",addr=document.getElementById("sv-a").value.trim(),maxconn=parseInt(document.getElementById("sv-m").value)||3000,backup=document.getElementById("sv-b").value==="1";if(!addr.includes(":"))return alert("فرمت IP:PORT اشتباه است");closeM();api("/api/manage",{action:"add_server",inb_id,label,addr,maxconn,backup})}
function delSrv(inb_id,name){if(confirm("حذف شود؟"))api("/api/manage",{action:"del_server",inb_id,name})}
function saveSet(){const user=document.getElementById("st-u").value.trim(),pass=document.getElementById("st-p").value.trim();if(!user||!pass)return alert("الزامی است");closeM();api("/api/manage",{action:"save_auth",user,pass})}
async function upd(){try{const r=await fetch("/api/stats"),d=await r.json();curCfg=d.cfg;const s=d.sys,l=d.live;
if(curCfg.github)document.getElementById("gh-link").href=curCfg.github;
if(curCfg.telegram)document.getElementById("tg-link").href=curCfg.telegram;
document.getElementById("cv").innerText=s.cpu_pct+"%";document.getElementById("rv").innerText=s.ram_pct+"%";
const now=Date.now();if(lastNet){const dt=(now-lastNet.t)/1000,rx=Math.max(0,((s.rx-lastNet.rx)*8)/(dt*1e6)).toFixed(1),tx=Math.max(0,((s.tx-lastNet.tx)*8)/(dt*1e6)).toFixed(1);document.getElementById("ns").innerText=rx+" / "+tx+" Mbps"}lastNet={rx:s.rx,tx:s.tx,t:now};
let tu=0,h="";for(const inb of curCfg.inbounds){const fe=l[inb.id+":FRONTEND"]||{scur:0};tu+=fe.scur;const be="be_"+inb.id;let sh="";
for(const sv of inb.servers){const st=l[be+":"+sv.name]||{scur:0,slim:sv.maxconn,bin:0,bout:0,econ:0,status:"WAIT"},up=st.status.startsWith("UP"),mt=st.status.includes("MAINT"),bc=mt?"bm":(up?"bu":"bdown");
sh+=`<div class="sc"><div style="display:flex;justify-content:space-between"><strong>${sv.label}</strong><span class="bg ${bc}">${st.status}</span></div><div style="font-size:11px;color:var(--muted);margin-top:4px;direction:ltr;text-align:right">${sv.addr} ${sv.backup?"(Backup)":"(Primary)"}</div><div style="font-size:24px;font-weight:bold;margin:10px 0">${st.scur} <span style="font-size:11px;color:var(--muted)">/ ${st.slim}</span></div><div style="display:flex;justify-content:space-between;font-size:11px;color:var(--muted);border-top:1px solid #27272a;padding-top:6px"><span>${st.bin}/${st.bout} GB</span><span>خطا: ${st.econ}</span></div><div style="display:flex;gap:6px;margin-top:8px">${mt?`<button class="btn bs" style="flex:1;padding:5px" onclick="api('/api/action?act=enable&be=${be}&sv=${sv.name}')">فعال</button>`:`<button class="btn" style="flex:1;padding:5px" onclick="api('/api/action?act=disable&be=${be}&sv=${sv.name}')">توقف</button>`}<button class="btn bd" style="padding:5px 8px" onclick="delSrv('${inb.id}','${sv.name}')">حذف</button></div></div>`}
h+=`<div class="ib"><div style="display:flex;justify-content:space-between;align-items:center;border-bottom:1px solid var(--border);padding-bottom:10px;margin-bottom:12px;flex-wrap:wrap;gap:8px"><div><strong>${inb.name}</strong> <span style="background:#27272a;padding:2px 8px;border-radius:6px;font-size:12px">پورت: ${inb.port}</span> <span style="font-size:12px;color:var(--muted)">آنلاین: <strong style="color:var(--green)">${fe.scur}</strong>/${inb.maxconn}</span></div><div style="display:flex;gap:6px"><button class="btn bp" onclick="openAddSrv('${inb.id}')">+ افزودن تانل</button><button class="btn bd" onclick="delInb('${inb.id}')">حذف پورت</button></div></div><div class="g2" style="margin-bottom:0">${sh||"بدون تانل"}</div></div>`}
document.getElementById("tu").innerText=tu;document.getElementById("ic").innerHTML=h}catch(e){}}
upd();setInterval(upd,2000);
</script></body></html>
EOF

echo -e "\e[36m[4/4] Setting up Systemd Service...\e[0m"
cat << 'EOF' > /etc/systemd/system/haproxy-panel.service
[Unit]
Description=HAProxy Smart Manager & Monitor
After=network.target haproxy.service

[Service]
ExecStart=/usr/bin/python3 /opt/haproxy-panel/app.py
Restart=always
User=root

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now haproxy haproxy-panel.service
systemctl restart haproxy haproxy-panel.service
ufw allow "$PANEL_PORT"/tcp >/dev/null 2>&1 || true

IP=$(curl -s4 ifconfig.me || hostname -I | awk '{print $1}')
echo -e "\e[32m==================================================\e[0m"
echo -e "\e[32m Installation Completed Successfully!\e[0m"
echo -e " Panel URL:  \e[36mhttp://$IP:$PANEL_PORT\e[0m"
echo -e " Username:   \e[33m$ADMIN_USER\e[0m"
echo -e " Password:   \e[33m$ADMIN_PASS\e[0m"
echo -e " GitHub:     $GITHUB_URL"
echo -e " Telegram:   $TELEGRAM_URL"
echo -e "\e[32m==================================================\e[0m"
