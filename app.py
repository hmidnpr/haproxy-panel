#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
HAProxy Smart Manager (haproxy-panel) v2.1.0
Zero-dependency Python 3 backend using ThreadingHTTPServer.
Repo: https://github.com/hmidnpr/haproxy-panel
"""

import csv
import datetime
import hmac
import http.client
import http.cookies
import io
import ipaddress
import json
import os
import re
import secrets
import shutil
import socket
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

VERSION = "2.1.0"
BASE_DIR = "/opt/haproxy-panel"
CFG_PATH = os.path.join(BASE_DIR, "config.json")
INDEX_PATH = os.path.join(BASE_DIR, "index.html")
HAPROXY_CFG = "/etc/haproxy/haproxy.cfg"
ADMIN_SOCK = "/run/haproxy/admin.sock"

SESSION_COOKIE = "hp_sess"
SESSION_TTL = 86400  # 24 hours
MAX_LOGIN_FAILS = 5
LOCKOUT_SECONDS = 60

SAFE_NAME_RE = re.compile(r"^[a-zA-Z0-9_.\-]{1,64}$")
SAFE_HAPROXY_ID_RE = re.compile(r"^[a-zA-Z0-9_.\-:]{1,128}$")
TERM_CODE_RE = re.compile(r"(?:^|\s)(sC|SC|cD|CD|sH|SD|sQ|SQ|cQ|CQ|LR|PR|CC|CH|cR|sR|cT|sT)(?:[A-Z\-]{2}(?=\s)|(?=\s+\d+/\d+/\d+/\d+/\d+))")

TERM_CODE_INFO = {
    "sC": {
        "title_fa": "خطا در اتصال به سرور بک‌اند (sC)",
        "title_en": "Backend connection failure (sC)",
        "desc_fa": "HAProxy نتوانست اتصال TCP به سرور مقصد برقرار کند (Connection refused / timeout / unreachable).",
        "desc_en": "HAProxy could not establish a TCP connection to the backend server.",
        "fix_fa": "پورت تانل روی سرور مقصد، فایروال و سلامت سرویس بک‌اند را بررسی کنید.",
        "fix_en": "Check the target tunnel port, firewall rules, and whether the backend service is running.",
        "severity": "critical",
    },
    "SC": {
        "title_fa": "اتصال به سرور مقصد قطع شد (SC)",
        "title_en": "Backend connection aborted during transfer (SC)",
        "desc_fa": "سرور مقصد در میانه انتقال داده اتصال را Reset کرد یا بست.",
        "desc_en": "The backend server abruptly reset or closed the connection during data transfer.",
        "fix_fa": "کیفیت لینک تانل، مصرف رم/CPU و لاگ سرویس مقصد را بررسی کنید.",
        "fix_en": "Inspect tunnel stability, backend memory/CPU pressure, and remote service logs.",
        "severity": "warning",
    },
    "cD": {
        "title_fa": "اتمام زمان کلاینت (cD)",
        "title_en": "Client timeout during data phase (cD)",
        "desc_fa": "کلاینت در بازه timeout client هیچ داده‌ای ارسال یا دریافت نکرد و اتصال بسته شد.",
        "desc_en": "The client remained idle longer than timeout client and the session was closed.",
        "fix_fa": "اگر اتصال‌های طولانی (مثل وب‌سوکت یا تانل) دارید، مقدار timeout client را افزایش دهید.",
        "fix_en": "Consider raising timeout client for long-lived tunnel or streaming connections.",
        "severity": "info",
    },
    "CD": {
        "title_fa": "قطع ناگهانی اتصال توسط کلاینت (CD)",
        "title_en": "Client abruptly disconnected (CD)",
        "desc_fa": "کاربر قبل از پایان پاسخ سرور، اتصال را بست (مرورگر بسته شد یا اینترنت کاربر قطع شد).",
        "desc_en": "The client closed the connection before the transfer completed.",
        "fix_fa": "در ترافیک کاربران موبایل طبیعی است؛ اگر جهش ناگهانی دارد، پکت‌لاس مسیر ورودی را بررسی کنید.",
        "fix_en": "Normal on mobile networks; spikes can indicate inbound packet loss or latency issues.",
        "severity": "info",
    },
    "sH": {
        "title_fa": "اتمام زمان پاسخ سرور (sH)",
        "title_en": "Server response timeout (sH)",
        "desc_fa": "سرور بک‌اند در بازه timeout server پاسخی ارسال نکرد.",
        "desc_en": "The backend server failed to respond within timeout server.",
        "fix_fa": "فشار بار یا پینگ بالای سرور خارج را بررسی و در صورت نیاز timeout server را بیشتر کنید.",
        "fix_en": "Check load/latency on the remote server and raise timeout server if appropriate.",
        "severity": "warning",
    },
    "SD": {
        "title_fa": "قطع اتصال سمت سرور در حین انتقال (SD)",
        "title_en": "Server connection aborted in data phase (SD)",
        "desc_fa": "در حال انتقال داده، ارتباط با بک‌اند به دلیل تایم‌اوت یا خطای شبکه قطع شد.",
        "desc_en": "The server-side connection terminated unexpectedly during data transfer.",
        "fix_fa": "ثبات تانل و میزان ارسال مجدد (retrans) را در سمت سرور خارج چک کنید.",
        "fix_en": "Check tunnel stability and TCP retransmissions on the backend host.",
        "severity": "warning",
    },
    "sQ": {
        "title_fa": "پر شدن صف اتصال بک‌اند (sQ)",
        "title_en": "Backend queue timeout (sQ)",
        "desc_fa": "تعداد اتصال‌های هم‌زمان از سقف maxconn سرور فراتر رفته و درخواست در صف منقضی شده است.",
        "desc_en": "Requests timed out waiting in the server queue because maxconn was reached.",
        "fix_fa": "مقدار maxconn سرور/اینباند را افزایش دهید یا بار را بین چند مسیر تقسیم کنید.",
        "fix_en": "Increase server/inbound maxconn or distribute load across additional backends.",
        "severity": "warning",
    },
    "LR": {
        "title_fa": "رد درخواست توسط قانون امنیتی / ACL (LR)",
        "title_en": "Request rejected by ACL / limit rule (LR)",
        "desc_fa": "قانون محدودیت IP یا ACL در HAProxy اتصال را رد کرده است.",
        "desc_en": "An ACL or connection-limit rule rejected the incoming connection.",
        "fix_fa": "مقدار ip_limit اینباند را بررسی کنید تا کاربران واقعی محدود نشوند.",
        "fix_en": "Review the inbound ip_limit setting to avoid throttling legitimate clients.",
        "severity": "info",
    },
    "PR": {
        "title_fa": "خطای پروتکل یا Proxy Protocol (PR)",
        "title_en": "Protocol error / Proxy Protocol mismatch (PR)",
        "desc_fa": "درخواست دریافتی یا هدر Proxy Protocol با تنظیمات سمت مقابل هم‌خوان نیست.",
        "desc_en": "Incoming bytes violated the expected protocol or Proxy Protocol header.",
        "fix_fa": "گزینه Send Proxy را روی HAProxy با تنظیم accept proxy سمت سرویس مقصد هماهنگ کنید.",
        "fix_en": "Verify send-proxy matches the backend's proxy-protocol expectation.",
        "severity": "critical",
    },
}

DEFAULT_CFG = {
    "auth": {"user": "admin", "pass": "admin"},
    "panel_port": 8090,
    "secret_path": "",
    "ip_whitelist": [],
    "telegram_alert": {"enabled": False, "bot_token": "", "chat_id": ""},
    "agent_port": 9099,
    "agent_token": "",
    "inbounds": [],
}

CFG_LOCK = threading.Lock()
SESS_LOCK = threading.Lock()
FAIL_LOCK = threading.Lock()
PING_LOCK = threading.Lock()
NET_LOCK = threading.Lock()
TG_LOCK = threading.Lock()

SESSIONS = {}       # token -> expiry timestamp
LOGIN_FAILS = {}    # ip -> {"count": int, "until": float}
PINGS = {}          # addr -> int ms or None
NET_STATE = {"ts": 0.0, "rx": 0, "tx": 0, "rx_rate": 0, "tx_rate": 0}
CPU_STATE = {"idle": 0, "total": 0, "pct": 0.0}
TG_STATE = {"statuses": {}}  # "be/sv" -> status


def _deep_merge_defaults(data, defaults):
    if not isinstance(data, dict):
        return json.loads(json.dumps(defaults))
    out = dict(data)
    for k, v in defaults.items():
        if k not in out or out[k] is None:
            out[k] = json.loads(json.dumps(v))
        elif isinstance(v, dict) and isinstance(out[k], dict):
            out[k] = _deep_merge_defaults(out[k], v)
    return out


def normalize_whitelist(wl):
    if isinstance(wl, list):
        items = [str(x).strip() for x in wl if str(x).strip()]
    elif isinstance(wl, str):
        items = [x.strip() for x in re.split(r"[\s,;]+", wl) if x.strip()]
    else:
        items = []
    return items


def load_cfg():
    with CFG_LOCK:
        if not os.path.exists(CFG_PATH):
            return json.loads(json.dumps(DEFAULT_CFG))
        try:
            with open(CFG_PATH, "r", encoding="utf-8") as f:
                data = json.load(f)
        except Exception:
            return json.loads(json.dumps(DEFAULT_CFG))
        cfg = _deep_merge_defaults(data, DEFAULT_CFG)
        if not isinstance(cfg.get("inbounds"), list):
            cfg["inbounds"] = []
        cfg["secret_path"] = str(cfg.get("secret_path") or "").strip().strip("/")
        try:
            cfg["panel_port"] = int(cfg.get("panel_port") or 8090)
        except Exception:
            cfg["panel_port"] = 8090
        try:
            cfg["agent_port"] = int(cfg.get("agent_port") or 9099)
        except Exception:
            cfg["agent_port"] = 9099
        return cfg


def save_cfg(cfg):
    os.makedirs(BASE_DIR, exist_ok=True)
    with CFG_LOCK:
        fd, tmp = tempfile.mkstemp(prefix="cfg_", suffix=".tmp", dir=BASE_DIR)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(cfg, f, indent=2, ensure_ascii=False)
                f.flush()
                os.fsync(f.fileno())
            os.chmod(tmp, 0o600)
            os.replace(tmp, CFG_PATH)
        finally:
            if os.path.exists(tmp):
                try:
                    os.unlink(tmp)
                except OSError:
                    pass


def sanitize_ident(val, fallback="node"):
    s = re.sub(r"[^a-zA-Z0-9_.\-]", "_", str(val or "").strip())
    s = s.strip("_") or fallback
    return s[:64]


def normalize_interval(val, default="3s"):
    s = str(val if val is not None else "").strip().lower()
    if not s:
        return default
    if re.match(r"^\d+(us|ms|s|m|h|d)$", s):
        return s
    if s.isdigit():
        n = int(s)
        if n >= 250:
            return f"{n}ms"
        return f"{max(1, n)}s"
    return default


def split_host_port(addr, default_port=None):
    raw = str(addr or "").strip()
    if not raw:
        return "", default_port
    if raw.startswith("["):
        m = re.match(r"^\[([^\]]+)\](?::(\d+))?$", raw)
        if not m:
            return "", default_port
        return m.group(1), int(m.group(2)) if m.group(2) else default_port
    if raw.count(":") == 1:
        host, port_s = raw.rsplit(":", 1)
        if port_s.isdigit():
            return host.strip(), int(port_s)
    return raw, default_port


def is_valid_host(host):
    if not host or len(host) > 253:
        return False
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        pass
    return bool(re.match(r"^[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?)*$", host))


def safe_int(val, default=0):
    try:
        if val is None or val == "":
            return default
        return int(float(val))
    except (TypeError, ValueError):
        return default


def send_telegram(cfg, text):
    tg = cfg.get("telegram_alert") or {}
    if not tg.get("enabled") or not tg.get("bot_token") or not tg.get("chat_id"):
        return False, "Telegram alerts not configured"
    token = str(tg["bot_token"]).strip()
    chat_id = str(tg["chat_id"]).strip()
    url = f"https://api.telegram.org/bot{token}/sendMessage"
    payload = urllib.parse.urlencode({"chat_id": chat_id, "text": text, "parse_mode": "HTML"}).encode("utf-8")
    req = urllib.request.Request(url, data=payload, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=8) as resp:
            return resp.status == 200, "OK" if resp.status == 200 else f"HTTP {resp.status}"
    except Exception as e:
        return False, str(e)


def haproxy_cmd(command, sock_path=ADMIN_SOCK, timeout=3.0):
    if not os.path.exists(sock_path):
        return ""
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect(sock_path)
        s.sendall((command.strip() + "\n").encode("utf-8"))
        chunks = []
        while True:
            try:
                data = s.recv(65536)
                if not data:
                    break
                chunks.append(data)
            except socket.timeout:
                break
        return b"".join(chunks).decode("utf-8", errors="replace")
    except Exception:
        return ""
    finally:
        try:
            s.close()
        except OSError:
            pass


def parse_show_stat_rows(raw_csv=None):
    if raw_csv is None:
        raw_csv = haproxy_cmd("show stat")
    if not raw_csv:
        return []
    lines = [ln for ln in raw_csv.splitlines() if ln.strip()]
    if not lines:
        return []
    header_idx = -1
    for i, ln in enumerate(lines):
        if ln.startswith("# pxname,") or ln.startswith("pxname,"):
            header_idx = i
            break
    if header_idx < 0:
        return []
    header_line = lines[header_idx].lstrip("#").strip()
    reader = csv.DictReader(io.StringIO("\n".join([header_line] + lines[header_idx + 1:])))
    rows = []
    for row in reader:
        px = (row.get("pxname") or "").strip()
        sv = (row.get("svname") or "").strip()
        if not px or not sv:
            continue
        rows.append(row)
    return rows


def get_live_map(raw_rows=None):
    rows = raw_rows if raw_rows is not None else parse_show_stat_rows()
    live = {}
    for row in rows:
        px = (row.get("pxname") or "").strip()
        sv = (row.get("svname") or "").strip()
        key = f"{px}/{sv}"
        live[key] = {
            "pxname": px,
            "svname": sv,
            "scur": safe_int(row.get("scur")),
            "smax": safe_int(row.get("smax")),
            "slim": safe_int(row.get("slim")),
            "stot": safe_int(row.get("stot")),
            "qcur": safe_int(row.get("qcur")),
            "qmax": safe_int(row.get("qmax")),
            "bin": safe_int(row.get("bin")),
            "bout": safe_int(row.get("bout")),
            "dreq": safe_int(row.get("dreq")),
            "dresp": safe_int(row.get("dresp")),
            "ereq": safe_int(row.get("ereq")),
            "econ": safe_int(row.get("econ")),
            "eresp": safe_int(row.get("eresp")),
            "wretr": safe_int(row.get("wretr")),
            "wredis": safe_int(row.get("wredis")),
            "chkfail": safe_int(row.get("chkfail")),
            "chkdown": safe_int(row.get("chkdown")),
            "lastchg": safe_int(row.get("lastchg")),
            "downtime": safe_int(row.get("downtime")),
            "cli_abrt": safe_int(row.get("cli_abrt")),
            "srv_abrt": safe_int(row.get("srv_abrt")),
            "hrsp_4xx": safe_int(row.get("hrsp_4xx")),
            "hrsp_5xx": safe_int(row.get("hrsp_5xx")),
            "weight": safe_int(row.get("weight"), 1),
            "bck": safe_int(row.get("bck")),
            "act": safe_int(row.get("act")),
            "rtime": safe_int(row.get("rtime")),
            "ctime": safe_int(row.get("ctime")),
            "qtime": safe_int(row.get("qtime")),
            "status": (row.get("status") or "").strip(),
            "last_chk": (row.get("last_chk") or "").strip(),
            "check_status": (row.get("check_status") or "").strip(),
            "check_code": (row.get("check_code") or "").strip(),
            "check_duration": safe_int(row.get("check_duration")),
            "check_desc": (row.get("check_desc") or "").strip(),
        }
    return live


def get_haproxy_logs(lines=150):
    lines = max(10, min(int(lines or 150), 1000))
    try:
        p = subprocess.run(
            ["journalctl", "-u", "haproxy", "-n", str(lines), "--no-pager", "-o", "short-iso"],
            capture_output=True, text=True, timeout=5
        )
        out = (p.stdout or "").strip()
        if not out and p.stderr:
            out = p.stderr.strip()
        return out
    except FileNotFoundError:
        return "journalctl not found on this system."
    except Exception as e:
        return f"Log read error: {e}"


def test_haproxy_cfg(path=HAPROXY_CFG):
    try:
        p = subprocess.run(["haproxy", "-c", "-f", path], capture_output=True, text=True, timeout=6)
        msg = ((p.stdout or "") + "\n" + (p.stderr or "")).strip()
        return p.returncode == 0, msg or ("Configuration file is valid" if p.returncode == 0 else "Invalid config")
    except FileNotFoundError:
        return False, "haproxy binary not found"
    except Exception as e:
        return False, str(e)


def is_haproxy_active():
    try:
        p = subprocess.run(["systemctl", "is-active", "haproxy"], capture_output=True, text=True, timeout=3)
        return p.stdout.strip() == "active"
    except Exception:
        return False


def get_sys_stats():
    # CPU
    cpu_pct = CPU_STATE["pct"]
    try:
        with open("/proc/stat", "r", encoding="utf-8") as f:
            parts = f.readline().split()
        vals = [int(x) for x in parts[1:]]
        idle = vals[3] + (vals[4] if len(vals) > 4 else 0)
        total = sum(vals)
        prev_idle, prev_total = CPU_STATE["idle"], CPU_STATE["total"]
        if prev_total > 0 and total > prev_total:
            d_total = total - prev_total
            d_idle = idle - prev_idle
            cpu_pct = max(0.0, min(100.0, (1.0 - d_idle / d_total) * 100.0))
        CPU_STATE["idle"], CPU_STATE["total"], CPU_STATE["pct"] = idle, total, cpu_pct
    except Exception:
        pass

    # Load & Cores
    try:
        l1, l5, l15 = os.getloadavg()
        load = f"{l1:.2f} / {l5:.2f} / {l15:.2f}"
    except Exception:
        load = "0.00"
    cores = os.cpu_count() or 1

    # RAM
    ram_total = 0
    ram_avail = 0
    try:
        with open("/proc/meminfo", "r", encoding="utf-8") as f:
            for ln in f:
                if ln.startswith("MemTotal:"):
                    ram_total = int(ln.split()[1]) * 1024
                elif ln.startswith("MemAvailable:"):
                    ram_avail = int(ln.split()[1]) * 1024
    except Exception:
        pass
    ram_used = max(0, ram_total - ram_avail)
    ram_pct = round((ram_used / ram_total * 100.0), 1) if ram_total > 0 else 0.0

    # Net RX/TX rates (bytes/s across non-loopback interfaces)
    rx_total = 0
    tx_total = 0
    try:
        with open("/proc/net/dev", "r", encoding="utf-8") as f:
            for ln in f.readlines()[2:]:
                if ":" not in ln:
                    continue
                iface, data = ln.split(":", 1)
                iface = iface.strip()
                if iface == "lo" or iface.startswith("veth") or iface.startswith("docker"):
                    continue
                cols = data.split()
                if len(cols) >= 9:
                    rx_total += int(cols[0])
                    tx_total += int(cols[8])
    except Exception:
        pass
    now = time.time()
    with NET_LOCK:
        if NET_STATE["ts"] > 0 and now > NET_STATE["ts"]:
            dt = now - NET_STATE["ts"]
            NET_STATE["rx_rate"] = max(0, int((rx_total - NET_STATE["rx"]) / dt))
            NET_STATE["tx_rate"] = max(0, int((tx_total - NET_STATE["tx"]) / dt))
        NET_STATE["ts"], NET_STATE["rx"], NET_STATE["tx"] = now, rx_total, tx_total
        rx_rate, tx_rate = NET_STATE["rx_rate"], NET_STATE["tx_rate"]

    # Uptime
    uptime_s = 0
    try:
        with open("/proc/uptime", "r", encoding="utf-8") as f:
            uptime_s = int(float(f.read().split()[0]))
    except Exception:
        pass
    days, rem = divmod(uptime_s, 86400)
    hours, rem = divmod(rem, 3600)
    mins, _ = divmod(rem, 60)
    uptime_str = f"{days}d {hours}h {mins}m" if days else f"{hours}h {mins}m"

    return {
        "cpu_pct": round(cpu_pct, 1),
        "load": load,
        "cores": cores,
        "ram_pct": ram_pct,
        "ram_used": ram_used,
        "ram_total": ram_total,
        "rx": rx_rate,
        "tx": tx_rate,
        "rx_total": rx_total,
        "tx_total": tx_total,
        "uptime": uptime_str,
        "haproxy_active": is_haproxy_active(),
        "version": VERSION,
    }


def diagnose_errors(live_map=None, include_logs=True, check_cfg=True):
    if live_map is None:
        live_map = get_live_map()
    show_err_raw = haproxy_cmd("show errors") if include_logs else ""
    cfg_ok, cfg_msg = test_haproxy_cfg(HAPROXY_CFG) if check_cfg else (True, "")
    sock_ok = os.path.exists(ADMIN_SOCK)

    summary = {
        "econ": 0,
        "eresp": 0,
        "ereq": 0,
        "wretr": 0,
        "wredis": 0,
        "chkfail": 0,
        "chkdown": 0,
        "cli_abrt": 0,
        "srv_abrt": 0,
        "dreq": 0,
        "dresp": 0,
        "hrsp_4xx": 0,
        "hrsp_5xx": 0,
        "qcur": 0,
        "down_servers": 0,
        "maint_servers": 0,
        "up_servers": 0,
        "total_errors": 0,
        "protocol_events": 0,
        "socket_ok": sock_ok,
        "cfg_ok": cfg_ok,
    }

    rows = []
    findings = []

    for key, st in live_map.items():
        sv = st["svname"]
        px = st["pxname"]
        if px == "stats":
            continue
        is_fe = sv == "FRONTEND"
        is_be = sv == "BACKEND"
        is_sv = not is_fe and not is_be
        status = st["status"]

        if is_sv:
            if "DOWN" in status:
                summary["down_servers"] += 1
            elif "MAINT" in status or "DRAIN" in status:
                summary["maint_servers"] += 1
            elif "UP" in status:
                summary["up_servers"] += 1

        # Avoid double-counting backend aggregates vs individual servers for key error counters
        if is_fe:
            summary["ereq"] += st["ereq"]
            summary["dreq"] += st["dreq"]
        elif is_sv:
            for f in ("econ", "eresp", "wretr", "wredis", "chkfail", "chkdown", "cli_abrt", "srv_abrt", "dresp", "hrsp_4xx", "hrsp_5xx", "qcur"):
                summary[f] += st[f]

        row_err_total = st["ereq"] + st["econ"] + st["eresp"] + st["wretr"] + st["wredis"] + st["chkfail"] + st["dreq"] + st["dresp"]
        rows.append({
            "key": key,
            "pxname": px,
            "svname": sv,
            "role": "FRONTEND" if is_fe else ("BACKEND" if is_be else "SERVER"),
            "status": status,
            "scur": st["scur"],
            "smax": st["smax"],
            "slim": st["slim"],
            "stot": st["stot"],
            "qcur": st["qcur"],
            "econ": st["econ"],
            "eresp": st["eresp"],
            "ereq": st["ereq"],
            "wretr": st["wretr"],
            "wredis": st["wredis"],
            "chkfail": st["chkfail"],
            "chkdown": st["chkdown"],
            "downtime": st["downtime"],
            "cli_abrt": st["cli_abrt"],
            "srv_abrt": st["srv_abrt"],
            "dreq": st["dreq"],
            "dresp": st["dresp"],
            "hrsp_4xx": st["hrsp_4xx"],
            "hrsp_5xx": st["hrsp_5xx"],
            "last_chk": st["last_chk"],
            "check_status": st["check_status"],
            "check_code": st["check_code"],
            "check_desc": st["check_desc"],
            "err_total": row_err_total,
        })

        # Automatic human-readable diagnostics
        if is_sv and "DOWN" in status:
            findings.append({
                "severity": "critical",
                "code": "DOWN",
                "target": key,
                "count": st["chkdown"] or 1,
                "title_fa": f"تانل {key} آفلاین (DOWN) است",
                "title_en": f"Backend {key} is DOWN",
                "desc_fa": f"آخرین بررسی سلامت: {st['last_chk'] or 'نامشخص'} ({st['check_status']} {st['check_desc']}).",
                "desc_en": f"Last check: {st['last_chk'] or 'unknown'} ({st['check_status']} {st['check_desc']}).",
                "fix_fa": "در دسترس بودن پورت تانل روی سرور مقصد، قوانین فایروال و سرویس تانل (BackPack/Xray/...) را چک کنید.",
                "fix_en": "Verify the target port is reachable, firewall rules allow traffic, and the tunnel daemon is running.",
            })
        if is_sv and st["econ"] > 0:
            findings.append({
                "severity": "critical" if st["econ"] >= 20 else "warning",
                "code": "ECON",
                "target": key,
                "count": st["econ"],
                "title_fa": f"خطای اتصال (econ={st['econ']}) روی {key}",
                "title_en": f"Connection errors (econ={st['econ']}) on {key}",
                "desc_fa": "HAProxy در برقراری اتصال TCP به سرور مقصد با خطا روبه‌رو شده است.",
                "desc_en": "HAProxy encountered errors connecting to the backend server.",
                "fix_fa": "پایداری تانل، سقف maxconn و پورت مقصد را بررسی کنید.",
                "fix_en": "Check tunnel stability, maxconn limits, and remote listener availability.",
            })
        if is_sv and st["chkfail"] > 0:
            findings.append({
                "severity": "warning",
                "code": "CHKFAIL",
                "target": key,
                "count": st["chkfail"],
                "title_fa": f"شکست در Health Check ({st['chkfail']} بار) روی {key}",
                "title_en": f"Health check failures ({st['chkfail']}) on {key}",
                "desc_fa": f"وضعیت آخرین چک: {st['last_chk'] or st['check_status'] or '—'} | دفعات افت کامل: {st['chkdown']}",
                "desc_en": f"Last check: {st['last_chk'] or st['check_status'] or '—'} | Full DOWN transitions: {st['chkdown']}",
                "fix_fa": "در صورت وجود نوسان لحظه‌ای، مقدار inter یا fall را کمی افزایش دهید تا سوییچ کاذب رخ ندهد.",
                "fix_en": "If caused by transient jitter, raise inter/fall thresholds slightly to avoid flapping.",
            })
        if is_sv and (st["wretr"] > 0 or st["wredis"] > 0):
            findings.append({
                "severity": "warning",
                "code": "WRETR",
                "target": key,
                "count": st["wretr"] + st["wredis"],
                "title_fa": f"تلاش مجدد / انتقال بار روی {key}",
                "title_en": f"Retries / Redispatches on {key}",
                "desc_fa": f"wretr={st['wretr']} (تلاش اتصال مجدد) | wredis={st['wredis']} (انتقال به سرور دیگر)",
                "desc_en": f"wretr={st['wretr']} (retries) | wredis={st['wredis']} (redispatches)",
                "fix_fa": "نشان‌دهنده قطعی لحظه‌ای یا ازدحام روی این مسیر است؛ سرعت و پکت‌لاس سرور مقصد را بسنجید.",
                "fix_en": "Indicates intermittent drops or congestion; benchmark packet loss and throughput to this node.",
            })
        if st["slim"] > 0 and st["scur"] >= int(st["slim"] * 0.85):
            findings.append({
                "severity": "warning",
                "code": "MAXCONN",
                "target": key,
                "count": st["scur"],
                "title_fa": f"نزدیک به سقف اتصال هم‌زمان ({st['scur']}/{st['slim']})",
                "title_en": f"Near maxconn capacity ({st['scur']}/{st['slim']})",
                "desc_fa": f"سرویس {key} بیش از ۸۵٪ از ظرفیت maxconn خود را مصرف کرده است.",
                "desc_en": f"{key} is using over 85% of its configured maxconn limit.",
                "fix_fa": "مقدار maxconn را بالا ببرید یا بار را بین چند مسیر تقسیم کنید.",
                "fix_en": "Increase maxconn or balance traffic across additional servers.",
            })
        if is_sv and st["qcur"] > 0:
            findings.append({
                "severity": "warning",
                "code": "QUEUE",
                "target": key,
                "count": st["qcur"],
                "title_fa": f"ایجاد صف انتظار (qcur={st['qcur']}) روی {key}",
                "title_en": f"Requests queued (qcur={st['qcur']}) on {key}",
                "desc_fa": "درخواست‌های جدید به دلیل پر شدن ظرفیت سرور در صف مانده‌اند.",
                "desc_en": "Incoming connections are queued waiting for a free server slot.",
                "fix_fa": "maxconn سرور را افزایش دهید یا سرور پشتیبان را فعال کنید.",
                "fix_en": "Raise server maxconn or offload connections to a backup/secondary server.",
            })
        if is_fe and st["ereq"] > 0:
            findings.append({
                "severity": "warning",
                "code": "EREQ",
                "target": key,
                "count": st["ereq"],
                "title_fa": f"خطای درخواست ورودی (ereq={st['ereq']}) روی {key}",
                "title_en": f"Client request errors (ereq={st['ereq']}) on {key}",
                "desc_fa": "بسته‌های ناقص یا نامعتبر (یا عدم تطابق Proxy Protocol) به فرانت‌اند رسیده‌اند.",
                "desc_en": "Malformed requests or protocol mismatches hit this frontend.",
                "fix_fa": "تنظیمات Proxy Protocol و اسکنرهای احتمالی روی پورت ورودی را بررسی کنید.",
                "fix_en": "Check Proxy Protocol settings and inspect logs for port scanners.",
            })

    if not cfg_ok:
        findings.insert(0, {
            "severity": "critical",
            "code": "CFG_ERR",
            "target": HAPROXY_CFG,
            "count": 1,
            "title_fa": "خطای سینتکس در فایل haproxy.cfg",
            "title_en": "Syntax error in haproxy.cfg",
            "desc_fa": cfg_msg[:400],
            "desc_en": cfg_msg[:400],
            "fix_fa": "از بخش «کانفیگ خام» خطای مشخص‌شده را اصلاح و با دکمه تست کانفیگ بررسی کنید.",
            "fix_en": "Open Raw Config, fix the reported line, and validate using Test Config.",
        })

    if not sock_ok:
        findings.insert(0, {
            "severity": "critical",
            "code": "SOCK_MISSING",
            "target": ADMIN_SOCK,
            "count": 1,
            "title_fa": "سوکت ادمین HAProxy در دسترس نیست",
            "title_en": "HAProxy admin socket not found",
            "desc_fa": f"مسیر {ADMIN_SOCK} وجود ندارد؛ آمار زنده و نمایش خطاهای داخلی غیرفعال است.",
            "desc_en": f"{ADMIN_SOCK} does not exist; live stats and show errors are unavailable.",
            "fix_fa": "مطمئن شوید سرویس HAProxy فعال است و خط stats socket در بخش global قرار دارد.",
            "fix_en": "Ensure HAProxy is running and global contains the stats socket directive.",
        })

    # Count protocol events in show errors
    proto_events = 0
    for ln in (show_err_raw or "").splitlines():
        if "Total events captured" in ln:
            m = re.search(r"(\d+)", ln)
            if m:
                proto_events = int(m.group(1))
    summary["protocol_events"] = proto_events
    if proto_events > 0:
        findings.append({
            "severity": "warning",
            "code": "PROTO_ERR",
            "target": "show errors",
            "count": proto_events,
            "title_fa": f"{proto_events} خطای پروتکل در show errors ثبت شده",
            "title_en": f"{proto_events} protocol error event(s) captured",
            "desc_fa": "HAProxy خطاهای سطح پروتکل (درخواست یا پاسخ نامعتبر) را ثبت کرده است.",
            "desc_en": "HAProxy captured malformed protocol frames in its runtime buffer.",
            "fix_fa": "جزئیات خام بخش «خروجی show errors» در همین صفحه را بررسی کنید.",
            "fix_en": "Inspect the raw show errors dump below for offending payloads.",
        })

    # Parse journalctl logs for error entries & termination flags
    error_logs = []
    term_counts = {}
    if include_logs:
        raw_log = get_haproxy_logs(250)
        err_kw = re.compile(r"(DOWN|ALERT|CRIT|ERR|WARNING|WARN|refused|timeout|failed|Cannot bind|Permission denied|maxconn|error)", re.I)
        for ln in raw_log.splitlines():
            for m in TERM_CODE_RE.finditer(ln):
                code = m.group(1)
                term_counts[code] = term_counts.get(code, 0) + 1
            if err_kw.search(ln) or TERM_CODE_RE.search(ln):
                sev = "critical" if re.search(r"(DOWN|ALERT|CRIT|Cannot bind|Permission denied|refused)", ln, re.I) else "warning"
                error_logs.append({"line": ln, "severity": sev})
        error_logs = error_logs[-120:][::-1]

        for code, cnt in sorted(term_counts.items(), key=lambda x: -x[1]):
            info = TERM_CODE_INFO.get(code)
            if info:
                findings.append({
                    "severity": info["severity"],
                    "code": code,
                    "target": "journalctl",
                    "count": cnt,
                    "title_fa": f"{info['title_fa']} — {cnt} مورد",
                    "title_en": f"{info['title_en']} — {cnt} occurrence(s)",
                    "desc_fa": info["desc_fa"],
                    "desc_en": info["desc_en"],
                    "fix_fa": info["fix_fa"],
                    "fix_en": info["fix_en"],
                })

    summary["total_errors"] = (
        summary["econ"] + summary["eresp"] + summary["ereq"]
        + summary["wretr"] + summary["wredis"] + summary["chkfail"]
        + summary["dreq"] + summary["dresp"] + summary["protocol_events"]
    )

    # Sort findings by severity then count
    sev_rank = {"critical": 0, "warning": 1, "info": 2}
    findings.sort(key=lambda x: (sev_rank.get(x["severity"], 3), -x["count"]))
    rows.sort(key=lambda r: (0 if "DOWN" in r["status"] else 1, -r["err_total"], r["pxname"], r["svname"]))

    return {
        "summary": summary,
        "findings": findings,
        "rows": rows,
        "show_errors": (show_err_raw or "").strip() or "No protocol errors captured.",
        "term_counts": term_counts,
        "term_reference": TERM_CODE_INFO,
        "error_logs": error_logs,
        "cfg_msg": cfg_msg,
        "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
    }


def generate_haproxy_cfg(cfg):
    lines = [
        "# Generated by HAProxy Smart Manager v" + VERSION,
        "global",
        "    log /dev/log local0",
        "    log /dev/log local1 notice",
        "    chroot /var/lib/haproxy",
        f"    stats socket {ADMIN_SOCK} mode 660 level admin expose-fd listeners",
        "    stats timeout 30s",
        "    user haproxy",
        "    group haproxy",
        "    daemon",
        "    maxconn 50000",
        "    tune.bufsize 32768",
        "",
        "defaults",
        "    log global",
        "    mode tcp",
        "    option tcplog",
        "    option dontlognull",
        "    retries 3",
        "    option redispatch",
        "    timeout connect 5s",
        "    timeout client 50s",
        "    timeout server 50s",
        "    timeout check 5s",
        "",
    ]
    for inb in cfg.get("inbounds", []):
        name = sanitize_ident(inb.get("name") or inb.get("id") or f"in_{inb.get('port', 0)}")
        port = safe_int(inb.get("port"), 0)
        if port <= 0 or port > 65535:
            continue
        maxconn = max(1, safe_int(inb.get("maxconn"), 5000))
        balance = str(inb.get("balance") or "roundrobin").lower()
        if balance not in ("roundrobin", "leastconn", "source", "first"):
            balance = "roundrobin"
        ip_limit = max(0, safe_int(inb.get("ip_limit"), 0))
        be_name = f"be_{name}"

        lines.append(f"frontend ft_{name}")
        lines.append(f"    bind *:{port}")
        lines.append("    mode tcp")
        lines.append(f"    maxconn {maxconn}")
        if ip_limit > 0:
            lines.append("    stick-table type ip size 100k expire 30m store conn_cur")
            lines.append("    tcp-request connection track-sc0 src")
            lines.append(f"    tcp-request connection reject if {{ sc_conn_cur(0) gt {ip_limit} }}")
        lines.append(f"    default_backend {be_name}")
        lines.append("")

        lines.append(f"backend {be_name}")
        lines.append("    mode tcp")
        lines.append(f"    balance {balance}")
        for sv in inb.get("servers", []):
            sv_name = sanitize_ident(sv.get("name") or sv.get("label") or "srv")
            addr = str(sv.get("addr") or "").strip()
            h, p = split_host_port(addr)
            if not is_valid_host(h) or not p or p <= 0 or p > 65535:
                continue
            sv_mc = max(1, safe_int(sv.get("maxconn"), 2000))
            weight = max(1, min(256, safe_int(sv.get("weight"), 100)))
            inter = normalize_interval(sv.get("inter"), "3s")
            fall = max(1, min(50, safe_int(sv.get("fall"), 3)))
            rise = max(1, min(50, safe_int(sv.get("rise"), 2)))
            parts = [
                f"    server {sv_name} {addr}",
                f"maxconn {sv_mc}",
                f"weight {weight}",
                f"check inter {inter} fall {fall} rise {rise}",
            ]
            if sv.get("backup"):
                parts.append("backup")
            if sv.get("send_proxy"):
                parts.append("send-proxy")
            lines.append(" ".join(parts))
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"


def apply_haproxy_content(content):
    cfg_dir = os.path.dirname(HAPROXY_CFG) or "/etc/haproxy"
    os.makedirs(cfg_dir, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix="hap_", suffix=".cfg", dir=cfg_dir)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(content)
            f.flush()
            os.fsync(f.fileno())
        ok, msg = test_haproxy_cfg(tmp)
        if not ok:
            return False, f"Validation failed: {msg}"
        if os.path.exists(HAPROXY_CFG):
            shutil.copy2(HAPROXY_CFG, HAPROXY_CFG + ".bak")
        os.chmod(tmp, 0o644)
        os.replace(tmp, HAPROXY_CFG)
    finally:
        if os.path.exists(tmp):
            try:
                os.unlink(tmp)
            except OSError:
                pass
    try:
        p = subprocess.run(["systemctl", "reload", "haproxy"], capture_output=True, text=True, timeout=8)
        if p.returncode != 0:
            p2 = subprocess.run(["systemctl", "restart", "haproxy"], capture_output=True, text=True, timeout=10)
            if p2.returncode != 0:
                return False, (p2.stderr or p2.stdout or "Failed to reload/restart haproxy").strip()
        return True, "Applied and reloaded successfully"
    except Exception as e:
        return False, str(e)


def build_and_apply_haproxy(cfg):
    return apply_haproxy_content(generate_haproxy_cfg(cfg))


def tcp_ping(addr, timeout=2.0):
    host, port = split_host_port(addr)
    if not is_valid_host(host) or not port:
        return None
    t0 = time.monotonic()
    s = socket.socket(socket.AF_INET6 if ":" in host else socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect((host, port))
        return round((time.monotonic() - t0) * 1000.0, 1)
    except Exception:
        return None
    finally:
        try:
            s.close()
        except OSError:
            pass


def run_speedtest(cfg, addr, mb=10):
    host, _ = split_host_port(addr)
    if not is_valid_host(host):
        return False, {"error": "Invalid target host address"}
    mb = max(1, min(int(mb or 10), 100))
    agent_port = int(cfg.get("agent_port") or 9099)
    agent_token = str(cfg.get("agent_token") or "").strip()
    headers = {}
    if agent_token:
        headers["X-Token"] = agent_token

    base = f"http://[{host}]:{agent_port}" if ":" in host else f"http://{host}:{agent_port}"

    # 1. Ping & jitter (5 samples)
    rtts = []
    for _ in range(5):
        t0 = time.monotonic()
        req = urllib.request.Request(f"{base}/ping", headers=headers, method="GET")
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                resp.read()
            rtts.append((time.monotonic() - t0) * 1000.0)
        except Exception as e:
            if not rtts:
                return False, {"error": f"Agent unreachable on {host}:{agent_port} ({e})"}
        time.sleep(0.05)

    avg_ping = round(sum(rtts) / len(rtts), 1)
    if len(rtts) > 1:
        jitter = round(sum(abs(rtts[i] - rtts[i - 1]) for i in range(1, len(rtts))) / (len(rtts) - 1), 1)
    else:
        jitter = 0.0

    # 2. Download
    dl_bytes = 0
    t0 = time.monotonic()
    req = urllib.request.Request(f"{base}/download?mb={mb}", headers=headers, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=45) as resp:
            while True:
                chunk = resp.read(65536)
                if not chunk:
                    break
                dl_bytes += len(chunk)
    except Exception as e:
        return False, {"error": f"Download test failed: {e}"}
    dl_dt = max(time.monotonic() - t0, 0.001)
    dl_mbps = round((dl_bytes * 8) / dl_dt / 1_000_000, 2)

    # 3. Upload (streaming to keep RAM usage flat even on 50-100 MB payloads)
    ul_bytes = mb * 1024 * 1024
    chunk_64k = b"\x55" * 65536
    ul_headers = dict(headers)
    ul_headers["Content-Length"] = str(ul_bytes)
    ul_headers["Content-Type"] = "application/octet-stream"
    t0 = time.monotonic()
    conn = None
    try:
        conn = http.client.HTTPConnection(host, agent_port, timeout=45)
        conn.putrequest("POST", "/upload")
        for hk, hv in ul_headers.items():
            conn.putheader(hk, hv)
        conn.endheaders()
        rem = ul_bytes
        while rem > 0:
            n = min(rem, len(chunk_64k))
            conn.send(chunk_64k[:n])
            rem -= n
        resp = conn.getresponse()
        resp.read()
        if resp.status >= 400:
            return False, {"error": f"Upload test failed: HTTP {resp.status}"}
    except Exception as e:
        return False, {"error": f"Upload test failed: {e}"}
    finally:
        if conn:
            try:
                conn.close()
            except Exception:
                pass
    ul_dt = max(time.monotonic() - t0, 0.001)
    ul_mbps = round((ul_bytes * 8) / ul_dt / 1_000_000, 2)

    # Score for route recommendation
    score = round(dl_mbps * 0.55 + ul_mbps * 0.25 - avg_ping * 0.15 - jitter * 0.4, 1)
    return True, {
        "addr": addr,
        "host": host,
        "agent_port": agent_port,
        "mb": mb,
        "ping_ms": avg_ping,
        "jitter_ms": jitter,
        "download_mbps": dl_mbps,
        "upload_mbps": ul_mbps,
        "score": score,
        "ts": datetime.datetime.now(datetime.timezone.utc).isoformat(),
    }


def monitor_loop():
    while True:
        try:
            cfg = load_cfg()
            # TCP ping servers
            addrs = set()
            for inb in cfg.get("inbounds", []):
                for sv in inb.get("servers", []):
                    a = str(sv.get("addr") or "").strip()
                    if a:
                        addrs.add(a)
            for a in addrs:
                ms = tcp_ping(a, timeout=2.0)
                with PING_LOCK:
                    PINGS[a] = ms

            # Check server UP/DOWN transitions for Telegram alert
            live = get_live_map()
            with TG_LOCK:
                prev_map = dict(TG_STATE["statuses"])
                for key, st in live.items():
                    if st["svname"] in ("FRONTEND", "BACKEND") or st["pxname"] == "stats":
                        continue
                    cur = "DOWN" if "DOWN" in st["status"] else ("MAINT" if "MAINT" in st["status"] else ("UP" if "UP" in st["status"] else st["status"]))
                    prev = prev_map.get(key)
                    TG_STATE["statuses"][key] = cur
                    if prev and prev != cur and (cur == "DOWN" or (prev == "DOWN" and cur == "UP")):
                        emoji = "🔴" if cur == "DOWN" else "🟢"
                        msg = (
                            f"{emoji} <b>HAProxy Smart Manager</b>\n"
                            f"Tunnel: <code>{key}</code>\n"
                            f"Status: <b>{prev} → {cur}</b>\n"
                            f"Check: <code>{st['last_chk'] or st['check_status'] or '-'}</code>"
                        )
                        send_telegram(cfg, msg)
        except Exception:
            pass
        time.sleep(10)


def check_ip_allowed(client_ip, whitelist):
    wl = normalize_whitelist(whitelist)
    if not wl:
        return True
    try:
        cip = ipaddress.ip_address(client_ip)
    except ValueError:
        return False
    for entry in wl:
        try:
            if "/" in entry:
                if cip in ipaddress.ip_network(entry, strict=False):
                    return True
            else:
                if cip == ipaddress.ip_address(entry):
                    return True
        except ValueError:
            continue
    return False


def is_locked_out(ip):
    now = time.time()
    with FAIL_LOCK:
        rec = LOGIN_FAILS.get(ip)
        if not rec:
            return False, 0
        if rec["until"] > now:
            return True, int(rec["until"] - now)
        if rec["until"] > 0 and rec["until"] <= now:
            LOGIN_FAILS.pop(ip, None)
        return False, 0


def record_login_fail(ip):
    now = time.time()
    with FAIL_LOCK:
        rec = LOGIN_FAILS.get(ip, {"count": 0, "until": 0.0})
        rec["count"] += 1
        if rec["count"] >= MAX_LOGIN_FAILS:
            rec["until"] = now + LOCKOUT_SECONDS
            rec["count"] = 0
        LOGIN_FAILS[ip] = rec


def clear_login_fail(ip):
    with FAIL_LOCK:
        LOGIN_FAILS.pop(ip, None)


class PanelHandler(BaseHTTPRequestHandler):
    server_version = f"HAProxySmartManager/{VERSION}"

    def log_message(self, format, *args):
        return  # Keep journald clean

    def _client_ip(self):
        return self.client_address[0] if self.client_address else ""

    def _send_json(self, data, status=200, extra_headers=None):
        body = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _send_404(self):
        body = b"404 Not Found"
        self.send_response(404)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _read_json_body(self, max_len=2 * 1024 * 1024):
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            return None
        if length <= 0 or length > max_len:
            return {}
        raw = self.rfile.read(length)
        try:
            return json.loads(raw.decode("utf-8"))
        except Exception:
            return None

    def _is_authed(self):
        cookie_hdr = self.headers.get("Cookie")
        if not cookie_hdr:
            return False
        c = http.cookies.SimpleCookie()
        try:
            c.load(cookie_hdr)
        except Exception:
            return False
        morsel = c.get(SESSION_COOKIE)
        if not morsel:
            return False
        tok = morsel.value
        now = time.time()
        with SESS_LOCK:
            exp = SESSIONS.get(tok)
            if not exp:
                return False
            if exp < now:
                SESSIONS.pop(tok, None)
                return False
            return True

    def _strip_secret_prefix(self, path, secret_path):
        if not secret_path:
            return path, True
        prefix = "/" + secret_path
        if path == prefix or path == prefix + "/":
            return "/", True
        if path.startswith(prefix + "/"):
            return path[len(prefix):], True
        return path, False

    def _sanitize_cfg_for_ui(self, cfg):
        out = json.loads(json.dumps(cfg))
        out["auth"] = {"user": out["auth"].get("user", "admin"), "pass_set": bool(out["auth"].get("pass"))}
        return out

    def _require_access(self, cfg, raw_path):
        if not check_ip_allowed(self._client_ip(), cfg.get("ip_whitelist")):
            self._send_404()
            return None
        secret_path = cfg.get("secret_path") or ""
        stripped, matched = self._strip_secret_prefix(raw_path, secret_path)
        if matched and stripped.startswith("/api/"):
            return stripped
        if raw_path.startswith("/api/"):
            # Backward-compatible API path (still guarded by IP whitelist + auth cookie)
            return raw_path
        if not matched:
            self._send_404()
            return None
        return stripped

    def do_GET(self):
        cfg = load_cfg()
        parsed = urllib.parse.urlparse(self.path)
        route = self._require_access(cfg, parsed.path)
        if route is None:
            return
        qs = urllib.parse.parse_qs(parsed.query)

        if route == "/favicon.ico":
            self.send_response(204)
            self.end_headers()
            return

        # Serve main dashboard HTML
        if route in ("/", "/index.html"):
            try:
                with open(INDEX_PATH, "rb") as f:
                    body = f.read()
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("X-Frame-Options", "DENY")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.end_headers()
                self.wfile.write(body)
            except Exception as e:
                self._send_json({"error": f"index.html missing: {e}"}, 500)
            return

        if route == "/api/auth_check":
            return self._send_json({
                "authed": self._is_authed(),
                "version": VERSION,
            })

        if route.startswith("/api/"):
            if not self._is_authed():
                return self._send_json({"error": "Unauthorized"}, 401)

        if route == "/api/stats":
            rows = parse_show_stat_rows()
            live = get_live_map(rows)
            err_info = diagnose_errors(live, include_logs=False, check_cfg=False)
            with PING_LOCK:
                pings = dict(PINGS)
            return self._send_json({
                "sys": get_sys_stats(),
                "live": live,
                "pings": pings,
                "cfg": self._sanitize_cfg_for_ui(cfg),
                "errors_summary": err_info["summary"],
            })

        if route == "/api/errors":
            live = get_live_map()
            return self._send_json(diagnose_errors(live, include_logs=True))

        if route == "/api/logs":
            n = safe_int((qs.get("lines") or ["200"])[0], 200)
            text = get_haproxy_logs(n)
            return self._send_json({"logs": text, "lines": len(text.splitlines()) if text else 0})

        if route == "/api/raw_cfg":
            try:
                with open(HAPROXY_CFG, "r", encoding="utf-8") as f:
                    content = f.read()
                ok, msg = test_haproxy_cfg(HAPROXY_CFG)
                return self._send_json({"content": content, "valid": ok, "message": msg})
            except Exception as e:
                return self._send_json({"content": "", "valid": False, "message": str(e)})

        if route == "/api/backup":
            body = json.dumps(cfg, indent=2, ensure_ascii=False).encode("utf-8")
            ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Disposition", f'attachment; filename="haproxy-panel-backup-{ts}.json"')
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        if route == "/api/action":
            return self._handle_action(cfg, qs)

        return self._send_404()

    def do_POST(self):
        cfg = load_cfg()
        parsed = urllib.parse.urlparse(self.path)
        route = self._require_access(cfg, parsed.path)
        if route is None:
            return
        qs = urllib.parse.parse_qs(parsed.query)

        if route == "/api/login":
            ip = self._client_ip()
            locked, wait_s = is_locked_out(ip)
            if locked:
                return self._send_json({"ok": False, "error": f"Locked out. Retry in {wait_s}s.", "retry_after": wait_s}, 429)
            body = self._read_json_body()
            if body is None:
                return self._send_json({"ok": False, "error": "Invalid JSON"}, 400)
            u = str(body.get("user") or "")
            p = str(body.get("pass") or "")
            ok_u = hmac.compare_digest(u, str(cfg["auth"].get("user", "")))
            ok_p = hmac.compare_digest(p, str(cfg["auth"].get("pass", "")))
            if ok_u and ok_p:
                clear_login_fail(ip)
                tok = secrets.token_hex(24)
                with SESS_LOCK:
                    SESSIONS[tok] = time.time() + SESSION_TTL
                cookie = f"{SESSION_COOKIE}={tok}; Max-Age={SESSION_TTL}; Path=/; HttpOnly; SameSite=Lax"
                return self._send_json({"ok": True, "version": VERSION}, 200, {"Set-Cookie": cookie})
            record_login_fail(ip)
            return self._send_json({"ok": False, "error": "Invalid credentials"}, 401)

        if route == "/api/logout":
            cookie_hdr = self.headers.get("Cookie")
            if cookie_hdr:
                c = http.cookies.SimpleCookie()
                try:
                    c.load(cookie_hdr)
                    m = c.get(SESSION_COOKIE)
                    if m:
                        with SESS_LOCK:
                            SESSIONS.pop(m.value, None)
                except Exception:
                    pass
            return self._send_json({"ok": True}, 200, {"Set-Cookie": f"{SESSION_COOKIE}=; Max-Age=0; Path=/; HttpOnly; SameSite=Lax"})

        if not self._is_authed():
            return self._send_json({"error": "Unauthorized"}, 401)

        if route == "/api/action":
            return self._handle_action(cfg, qs)

        if route == "/api/raw_cfg":
            body = self._read_json_body()
            if body is None or "content" not in body:
                return self._send_json({"ok": False, "error": "Missing content"}, 400)
            ok, msg = apply_haproxy_content(str(body["content"]))
            return self._send_json({"ok": ok, "message": msg}, 200 if ok else 400)

        if route == "/api/speedtest":
            body = self._read_json_body()
            if body is None:
                return self._send_json({"ok": False, "error": "Invalid JSON"}, 400)
            addr = str(body.get("addr") or "").strip()
            mb = safe_int(body.get("mb"), 10)
            ok, result = run_speedtest(cfg, addr, mb)
            return self._send_json({"ok": ok, **result}, 200 if ok else 400)

        if route == "/api/manage":
            body = self._read_json_body()
            if body is None:
                return self._send_json({"ok": False, "error": "Invalid JSON"}, 400)
            return self._handle_manage(cfg, body)

        return self._send_404()

    def _handle_action(self, cfg, qs):
        act = str((qs.get("act") or [""])[0]).strip()
        be = str((qs.get("be") or [""])[0]).strip()
        sv = str((qs.get("sv") or [""])[0]).strip()

        if act in ("disable", "enable", "drain"):
            if not SAFE_HAPROXY_ID_RE.match(be) or not SAFE_HAPROXY_ID_RE.match(sv):
                return self._send_json({"ok": False, "error": "Invalid backend/server name"}, 400)
            if act == "disable":
                out = haproxy_cmd(f"disable server {be}/{sv}")
            elif act == "drain":
                out = haproxy_cmd(f"set server {be}/{sv} state drain")
            else:
                out = haproxy_cmd(f"enable server {be}/{sv}")
            return self._send_json({"ok": True, "message": (out or f"{act} sent to {be}/{sv}").strip()})

        if act == "clear_counters":
            out = haproxy_cmd("clear counters all")
            return self._send_json({"ok": True, "message": (out or "Counters cleared").strip()})

        if act == "restart_haproxy":
            try:
                p = subprocess.run(["systemctl", "restart", "haproxy"], capture_output=True, text=True, timeout=12)
                ok = p.returncode == 0
                return self._send_json({"ok": ok, "message": "HAProxy restarted" if ok else (p.stderr or p.stdout).strip()}, 200 if ok else 500)
            except Exception as e:
                return self._send_json({"ok": False, "message": str(e)}, 500)

        if act == "reload_haproxy":
            try:
                p = subprocess.run(["systemctl", "reload", "haproxy"], capture_output=True, text=True, timeout=10)
                ok = p.returncode == 0
                return self._send_json({"ok": ok, "message": "HAProxy reloaded" if ok else (p.stderr or p.stdout).strip()}, 200 if ok else 500)
            except Exception as e:
                return self._send_json({"ok": False, "message": str(e)}, 500)

        if act == "test_config":
            ok, msg = test_haproxy_cfg(HAPROXY_CFG)
            return self._send_json({"ok": ok, "message": msg}, 200 if ok else 400)

        if act == "test_tg":
            ok, msg = send_telegram(cfg, f"✅ <b>HAProxy Smart Manager v{VERSION}</b>\nTest notification succeeded.")
            return self._send_json({"ok": ok, "message": msg}, 200 if ok else 400)

        return self._send_json({"ok": False, "error": f"Unknown action: {act}"}, 400)

    def _find_inbound(self, cfg, inb_id):
        for i, inb in enumerate(cfg.get("inbounds", [])):
            if str(inb.get("id")) == str(inb_id) or str(inb.get("name")) == str(inb_id):
                return i, inb
        return -1, None

    def _handle_manage(self, cfg, body):
        action = str(body.get("action") or "").strip()

        if action == "add_inbound":
            name = sanitize_ident(body.get("name"), "")
            port = safe_int(body.get("port"), 0)
            if not name or port <= 0 or port > 65535:
                return self._send_json({"ok": False, "error": "Valid name and port (1-65535) required"}, 400)
            new_inb = {
                "id": secrets.token_hex(4),
                "name": name,
                "port": port,
                "maxconn": max(1, safe_int(body.get("maxconn"), 5000)),
                "balance": str(body.get("balance") or "roundrobin"),
                "ip_limit": max(0, safe_int(body.get("ip_limit"), 0)),
                "servers": [],
            }
            cfg["inbounds"].append(new_inb)
            ok, msg = build_and_apply_haproxy(cfg)
            if not ok:
                return self._send_json({"ok": False, "error": msg}, 400)
            save_cfg(cfg)
            return self._send_json({"ok": True, "message": msg, "inbound": new_inb})

        if action == "edit_inbound":
            idx, inb = self._find_inbound(cfg, body.get("id") or body.get("inbound_id"))
            if idx < 0:
                return self._send_json({"ok": False, "error": "Inbound not found"}, 404)
            if "name" in body:
                inb["name"] = sanitize_ident(body.get("name"), inb["name"])
            if "port" in body:
                p = safe_int(body.get("port"), inb["port"])
                if p <= 0 or p > 65535:
                    return self._send_json({"ok": False, "error": "Invalid port"}, 400)
                inb["port"] = p
            if "maxconn" in body:
                inb["maxconn"] = max(1, safe_int(body.get("maxconn"), inb["maxconn"]))
            if "balance" in body:
                inb["balance"] = str(body.get("balance") or "roundrobin")
            if "ip_limit" in body:
                inb["ip_limit"] = max(0, safe_int(body.get("ip_limit"), 0))
            ok, msg = build_and_apply_haproxy(cfg)
            if not ok:
                return self._send_json({"ok": False, "error": msg}, 400)
            save_cfg(cfg)
            return self._send_json({"ok": True, "message": msg})

        if action == "del_inbound":
            idx, _ = self._find_inbound(cfg, body.get("id") or body.get("inbound_id"))
            if idx < 0:
                return self._send_json({"ok": False, "error": "Inbound not found"}, 404)
            cfg["inbounds"].pop(idx)
            ok, msg = build_and_apply_haproxy(cfg)
            if not ok:
                return self._send_json({"ok": False, "error": msg}, 400)
            save_cfg(cfg)
            return self._send_json({"ok": True, "message": msg})

        if action == "add_server":
            idx, inb = self._find_inbound(cfg, body.get("inbound_id") or body.get("id"))
            if idx < 0:
                return self._send_json({"ok": False, "error": "Inbound not found"}, 404)
            addr = str(body.get("addr") or "").strip()
            h, p = split_host_port(addr)
            if not is_valid_host(h) or not p:
                return self._send_json({"ok": False, "error": "Valid host:port address required"}, 400)
            sv_name = sanitize_ident(body.get("name") or f"srv_{len(inb.get('servers', [])) + 1}")
            sv = {
                "name": sv_name,
                "label": str(body.get("label") or sv_name)[:64],
                "addr": addr,
                "maxconn": max(1, safe_int(body.get("maxconn"), 2000)),
                "weight": max(1, min(256, safe_int(body.get("weight"), 100))),
                "backup": bool(body.get("backup", False)),
                "send_proxy": bool(body.get("send_proxy", False)),
                "inter": normalize_interval(body.get("inter"), "3s"),
                "fall": max(1, min(50, safe_int(body.get("fall"), 3))),
                "rise": max(1, min(50, safe_int(body.get("rise"), 2))),
            }
            inb.setdefault("servers", []).append(sv)
            ok, msg = build_and_apply_haproxy(cfg)
            if not ok:
                return self._send_json({"ok": False, "error": msg}, 400)
            save_cfg(cfg)
            return self._send_json({"ok": True, "message": msg, "server": sv})

        if action == "edit_server":
            idx, inb = self._find_inbound(cfg, body.get("inbound_id"))
            if idx < 0:
                return self._send_json({"ok": False, "error": "Inbound not found"}, 404)
            target_name = str(body.get("old_name") or body.get("name") or "")
            sv = next((s for s in inb.get("servers", []) if s.get("name") == target_name), None)
            if not sv:
                return self._send_json({"ok": False, "error": "Server not found"}, 404)
            if "name" in body and body.get("name"):
                sv["name"] = sanitize_ident(body.get("name"), sv["name"])
            if "label" in body:
                sv["label"] = str(body.get("label") or sv["name"])[:64]
            if "addr" in body:
                addr = str(body.get("addr") or "").strip()
                h, p = split_host_port(addr)
                if not is_valid_host(h) or not p:
                    return self._send_json({"ok": False, "error": "Invalid host:port"}, 400)
                sv["addr"] = addr
            if "maxconn" in body:
                sv["maxconn"] = max(1, safe_int(body.get("maxconn"), sv.get("maxconn", 2000)))
            if "weight" in body:
                sv["weight"] = max(1, min(256, safe_int(body.get("weight"), sv.get("weight", 100))))
            if "backup" in body:
                sv["backup"] = bool(body.get("backup"))
            if "send_proxy" in body:
                sv["send_proxy"] = bool(body.get("send_proxy"))
            if "inter" in body:
                sv["inter"] = normalize_interval(body.get("inter"), "3s")
            if "fall" in body:
                sv["fall"] = max(1, min(50, safe_int(body.get("fall"), 3)))
            if "rise" in body:
                sv["rise"] = max(1, min(50, safe_int(body.get("rise"), 2)))
            ok, msg = build_and_apply_haproxy(cfg)
            if not ok:
                return self._send_json({"ok": False, "error": msg}, 400)
            save_cfg(cfg)
            return self._send_json({"ok": True, "message": msg})

        if action == "del_server":
            idx, inb = self._find_inbound(cfg, body.get("inbound_id"))
            if idx < 0:
                return self._send_json({"ok": False, "error": "Inbound not found"}, 404)
            target_name = str(body.get("name") or "")
            before = len(inb.get("servers", []))
            inb["servers"] = [s for s in inb.get("servers", []) if s.get("name") != target_name]
            if len(inb["servers"]) == before:
                return self._send_json({"ok": False, "error": "Server not found"}, 404)
            ok, msg = build_and_apply_haproxy(cfg)
            if not ok:
                return self._send_json({"ok": False, "error": msg}, 400)
            save_cfg(cfg)
            return self._send_json({"ok": True, "message": msg})

        if action == "promote_primary":
            idx, inb = self._find_inbound(cfg, body.get("inbound_id"))
            if idx < 0:
                return self._send_json({"ok": False, "error": "Inbound not found"}, 404)
            target_name = str(body.get("name") or "")
            found = False
            for s in inb.get("servers", []):
                if s.get("name") == target_name:
                    s["backup"] = False
                    found = True
                else:
                    s["backup"] = True
            if not found:
                return self._send_json({"ok": False, "error": "Server not found"}, 404)
            ok, msg = build_and_apply_haproxy(cfg)
            if not ok:
                return self._send_json({"ok": False, "error": msg}, 400)
            save_cfg(cfg)
            return self._send_json({"ok": True, "message": msg})

        if action == "save_settings":
            if "panel_port" in body:
                pp = safe_int(body.get("panel_port"), cfg["panel_port"])
                if 1 <= pp <= 65535:
                    cfg["panel_port"] = pp
            if "secret_path" in body:
                cfg["secret_path"] = str(body.get("secret_path") or "").strip().strip("/")
            if "ip_whitelist" in body:
                cfg["ip_whitelist"] = normalize_whitelist(body.get("ip_whitelist"))
            if "agent_port" in body:
                ap = safe_int(body.get("agent_port"), cfg["agent_port"])
                if 1 <= ap <= 65535:
                    cfg["agent_port"] = ap
            if "agent_token" in body:
                cfg["agent_token"] = str(body.get("agent_token") or "").strip()
            if isinstance(body.get("auth"), dict):
                if body["auth"].get("user"):
                    cfg["auth"]["user"] = str(body["auth"]["user"]).strip()
                if body["auth"].get("pass"):
                    cfg["auth"]["pass"] = str(body["auth"]["pass"])
            if isinstance(body.get("telegram_alert"), dict):
                tg = body["telegram_alert"]
                cfg["telegram_alert"]["enabled"] = bool(tg.get("enabled", cfg["telegram_alert"].get("enabled")))
                if "bot_token" in tg:
                    cfg["telegram_alert"]["bot_token"] = str(tg.get("bot_token") or "").strip()
                if "chat_id" in tg:
                    cfg["telegram_alert"]["chat_id"] = str(tg.get("chat_id") or "").strip()
            save_cfg(cfg)
            return self._send_json({"ok": True, "message": "Settings saved (restart panel service if port changed)."})

        if action == "restore_backup":
            data = body.get("data")
            if isinstance(data, str):
                try:
                    data = json.loads(data)
                except Exception:
                    return self._send_json({"ok": False, "error": "Invalid backup JSON"}, 400)
            if not isinstance(data, dict) or "inbounds" not in data:
                return self._send_json({"ok": False, "error": "Invalid backup schema"}, 400)
            merged = _deep_merge_defaults(data, DEFAULT_CFG)
            ok, msg = build_and_apply_haproxy(merged)
            if not ok:
                return self._send_json({"ok": False, "error": msg}, 400)
            save_cfg(merged)
            return self._send_json({"ok": True, "message": "Backup restored and HAProxy reloaded."})

        return self._send_json({"ok": False, "error": f"Unknown manage action: {action}"}, 400)


def main():
    os.makedirs(BASE_DIR, exist_ok=True)
    cfg = load_cfg()
    if not os.path.exists(CFG_PATH):
        save_cfg(cfg)
    t = threading.Thread(target=monitor_loop, daemon=True)
    t.start()
    port = int(cfg.get("panel_port") or 8090)
    server = ThreadingHTTPServer(("0.0.0.0", port), PanelHandler)
    print(f"HAProxy Smart Manager v{VERSION} listening on 0.0.0.0:{port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
