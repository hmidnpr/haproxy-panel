<div align="center">

# HAProxy Smart Manager (`haproxy-panel`)

**Zero-CDN, bilingual (EN/FA) dark-mode web dashboard & CLI manager for HAProxy — with an Errors & Diagnostics center, failover routing, and real-time tunnel speed tests.**

[![Version](https://img.shields.io/badge/version-v2.1.0-2563eb.svg)](https://github.com/hmidnpr/haproxy-panel/releases)
[![Platform](https://img.shields.io/badge/platform-Linux%20%7C%20systemd-0f766e.svg)]()
[![Core](https://img.shields.io/badge/core-HAProxy%20%7C%20Python%20stdlib-4f46e5.svg)]()
[![UI](https://img.shields.io/badge/UI-Zero--CDN%20%7C%20Dark%20Mode-1e293b.svg)]()
[![Language](https://img.shields.io/badge/language-EN%20%7C%20FA%20(RTL)-6d28d9.svg)](README_FA.md)

[English](README.md) · [نسخه فارسی](README_FA.md) · [Screenshots](#screenshots) · [Quick Install](#quick-installation) · [Update](#update--rollback)

</div>

---

## Overview

**HAProxy Smart Manager** simplifies deploying, monitoring, troubleshooting, and tuning HAProxy servers through a fast dark-mode web dashboard and an interactive terminal menu (`haproxy-panel`).

**v2.1.0** introduces a full UI redesign with **zero external CDN dependencies** (fast loading even on restricted networks), a dedicated **Errors & Diagnostics center** powered by HAProxy's admin socket and `journalctl`, streaming upload speed tests with lower memory usage, and a safer updater with automatic rollback.

---

## Screenshots

> *UI preview mockups using documentation IPs (`192.0.2.x`, `198.51.100.x`, `203.0.113.x`) and illustrative sample data.*

### Dashboard
![HAProxy Smart Manager — Dashboard](assets/dashboard.jpg)

### Errors & Diagnostics Center
![HAProxy Smart Manager — Errors & Diagnostics](assets/errors.jpg)

### Tunnels & Routes
![HAProxy Smart Manager — Tunnels & Routes](assets/tunnels.jpg)

### Tunnel Speed Test
![HAProxy Smart Manager — Speed Test](assets/speedtest.jpg)

---

## Features

### Errors & Diagnostics Center (`v2.1.0`)
- **Live Error Counters (`GET /api/errors`)** — Parses HAProxy `show stat` dynamically by CSV header names (compatible across HAProxy versions) to surface `econ`, `eresp`, `ereq`, `wretr`, `wredis`, `chkfail`, `chkdown`, `cli_abrt`, and `srv_abrt`.
- **Automated Root-Cause Analysis** — Generates bilingual (EN/FA) explanations and actionable fix recommendations alongside a live alert badge in the sidebar.
- **Session Termination Codes** — Extracts and counts termination flags from `journalctl -u haproxy` for both **HTTP** (4-char flags such as `sC--`) and **TCP** (`mode tcp` / `option tcplog`, 2-char flags such as `sC`, `CD`, `SD`, `sH`, `cD`, `sQ`, `LR`, `PR`).
- **Admin Socket & Config Validation** — Displays raw `show errors` output, live admin socket status, and `haproxy -c -f` syntax validation results.

### Routing, Load Balancing & Performance
- **Visual Tunnel & Route Management** — Configure frontends and backends with **failover (`backup`)**, **weight** balancing, health-check interval (`inter`) normalization, and **Proxy Protocol (`send-proxy`)**.
- **Real-Time Tunnel Speed Testing** — Deploy the lightweight Python speedtest agent on remote nodes (default port `9099`) to benchmark **download, upload, ping, and jitter** with automated route scoring. Uploads stream directly via `http.client` to keep RAM usage flat on large payloads.
- **Zero-CDN Dark-Mode UI (EN / FA)** — Native HTML5 Canvas charts and inline SVG icons, full **RTL Persian** and **LTR English** support, and live traffic monitoring.

### Security, Logs & Operations
- **Hardened Access Control** — Session cookie auth (`hp_sess`, 24h TTL), **brute-force lockout** (5 failed attempts → 60s), configurable **secret URL path**, and **IP whitelist**.
- **Anti-Abuse Controls** — Built-in `stick-table` inbound **IP / connection limiting** (`ip_limit`).
- **Raw Config & Backup Manager** — Edit raw `haproxy.cfg` with validation and backup (`haproxy.cfg.bak`), plus download/restore `config.json` from the UI.
- **Live Logs & Telegram Alerts** — Tail HAProxy logs in the panel and receive Telegram alerts on UP/DOWN transitions.
- **Interactive CLI (`haproxy-panel`)** — Check status, reset credentials, change panel port, restart services, update, or uninstall from SSH.

---

## Requirements

- Linux server with `systemd` and `root` / `sudo` access
- `python3` (standard library only — no extra `pip` packages) and `curl`
- HAProxy with an admin stats socket enabled (`/run/haproxy/admin.sock`)
- Open ports: **`8090`** (default, configurable) on the main server and **`9099`** (default) on remote target nodes running `agent.sh`

---

## Quick Installation

### 1. Main Server (Dashboard + HAProxy Manager)

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/hmidnpr/haproxy-panel/main/install.sh)
```

Open the URL printed upon completion: `http://<SERVER_IP>:8090/<SECRET_PATH>`.

### 2. Remote Server (Speedtest Agent)

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/hmidnpr/haproxy-panel/main/agent.sh)
```

---

## Update & Rollback

Preserves `config.json`, creates a timestamped backup in `/opt/haproxy-panel-backups/` (keeps the 5 most recent backups), validates syntax (`py_compile` / `bash -n`) before replacing files, and **rolls back automatically** if `haproxy-panel.service` fails to start:

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/hmidnpr/haproxy-panel/main/update.sh)
```

Press **`Ctrl + Shift + R`** in your browser after updating to bypass cache.

### Manual Rollback

```bash
ls -lt /opt/haproxy-panel-backups/
cp -a /opt/haproxy-panel-backups/backup_<TIMESTAMP>/app.py /opt/haproxy-panel/app.py
cp -a /opt/haproxy-panel-backups/backup_<TIMESTAMP>/index.html /opt/haproxy-panel/index.html
systemctl restart haproxy-panel.service
```

---

## CLI Management

```bash
haproxy-panel
```

### Uninstall

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/hmidnpr/haproxy-panel/main/uninstall.sh)
```

---

## API Overview

Protected endpoints use the `hp_sess` session cookie and work at both `/api/...` and `/<secret_path>/api/...`:

| Endpoint | Purpose |
| :--- | :--- |
| `GET /api/auth_check` | Check session status and panel version |
| `POST /api/login` · `POST /api/logout` | Session login/logout with brute-force protection |
| `GET /api/stats` | Live system metrics, HAProxy map, pings, sanitized config, and error summary |
| `GET /api/errors` | Full `show stat` matrix, `show errors`, `haproxy -c -f`, termination codes & root-cause hints |
| `GET /api/logs` | Recent HAProxy log entries (`?lines=`) |
| `GET / POST /api/raw_cfg` | Read or validate-and-apply `/etc/haproxy/haproxy.cfg` |
| `GET /api/backup` | Download `config.json` backup |
| `POST /api/speedtest` | Run remote agent benchmark (`addr`, `mb`) |
| `GET / POST /api/action` | Service controls (`disable`, `enable`, `drain`, `clear_counters`, `reload_haproxy`, `restart_haproxy`, `test_config`, `test_tg`) |
| `POST /api/manage` | CRUD for inbounds/servers, `promote_primary`, `save_settings`, and `restore_backup` |

---

## Project Structure

```text
haproxy-panel/
├── app.py          # Zero-dependency Python backend, security, diagnostics & HAProxy logic
├── index.html      # Zero-CDN bilingual (EN/FA) dark-mode web dashboard UI
├── install.sh      # Main server installer & systemd service setup
├── agent.sh        # Lightweight Python speedtest agent installer (port 9099)
├── update.sh       # Safe updater with backups, validation & automatic rollback
├── uninstall.sh    # Cleanup & uninstall script
├── assets/
│   ├── dashboard.jpg
│   ├── errors.jpg
│   ├── tunnels.jpg
│   └── speedtest.jpg
├── README.md       # English documentation
└── README_FA.md    # Persian documentation
```

---

## Troubleshooting

- **`Admin Socket: MISSING` in Errors & Diagnostics:** Add the following under `global` in `/etc/haproxy/haproxy.cfg`, validate with `haproxy -c -f /etc/haproxy/haproxy.cfg`, and reload HAProxy:
  ```haproxy
  stats socket /run/haproxy/admin.sock mode 660 level admin
  ```
- **Old UI shown after update:** Hard-refresh (`Ctrl + Shift + R`) or check in an incognito window.
- **Speed test cannot reach remote node:** Ensure `agent.sh` is running and port `9099` (or your custom port) is allowed in the firewall.
- **Panel service fails to start:** Check `journalctl -u haproxy-panel.service -n 50 --no-pager` or restore from `/opt/haproxy-panel-backups/`.

---

## Security Notes

- Restrict panel port **`8090`** and agent port **`9099`** using `ufw` / `iptables` or the built-in **IP Whitelist**.
- Always configure a strong password and a non-trivial **secret URL path**.
- Place the dashboard behind **HTTPS** when exposing it over the public internet.

---

## Contributing

Issues and pull requests are welcome.
