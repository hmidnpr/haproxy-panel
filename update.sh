#!/usr/bin/env bash
set -euo pipefail

# HAProxy Smart Manager (haproxy-panel) — Safe Updater v2.1.0
# Repo: https://github.com/hmidnpr/haproxy-panel

REPO_RAW="https://raw.githubusercontent.com/hmidnpr/haproxy-panel/main"
BASE_DIR="/opt/haproxy-panel"
CLI_PATH="/usr/local/bin/haproxy-panel"
SERVICE_NAME="haproxy-panel.service"
BACKUP_ROOT="/opt/haproxy-panel-backups"
TS="$(date +%Y%m%d_%H%M%S)"
BACKUP_DIR="${BACKUP_ROOT}/backup_${TS}"
TMP_DIR="$(mktemp -d /tmp/hp_update_XXXXXX)"

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

cleanup() { rm -rf "$TMP_DIR"; }
trap cleanup EXIT

if [[ $EUID -ne 0 ]]; then
  echo -e "${RED}[ERROR] Please run this updater as root (sudo).${NC}"
  exit 1
fi

for cmd in curl python3 systemctl; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo -e "${RED}[ERROR] Missing required command: ${cmd}${NC}"
    exit 1
  fi
done

echo -e "${BLUE}================================================${NC}"
echo -e "${BLUE}  HAProxy Smart Manager — GitHub Updater v2.1.0 ${NC}"
echo -e "${BLUE}================================================${NC}"

mkdir -p "$BASE_DIR" "$BACKUP_ROOT"

# 1. Timestamped backup (preserves config.json & old code)
echo -e "${YELLOW}[1/5] Creating backup at ${BACKUP_DIR}...${NC}"
mkdir -p "$BACKUP_DIR"
cp -a "${BASE_DIR}/." "$BACKUP_DIR/" 2>/dev/null || true
if [[ -f "$CLI_PATH" ]]; then
  cp -a "$CLI_PATH" "${BACKUP_DIR}/haproxy-panel.cli.bak" 2>/dev/null || true
fi

# 2. Download latest files with cache-busting timestamp
CACHE_BUST="?t=$(date +%s)"
echo -e "${YELLOW}[2/5] Downloading latest files from GitHub...${NC}"

curl -fsSL --retry 3 --connect-timeout 10 --max-time 60 \
  "${REPO_RAW}/app.py${CACHE_BUST}" -o "${TMP_DIR}/app.py"
curl -fsSL --retry 3 --connect-timeout 10 --max-time 60 \
  "${REPO_RAW}/index.html${CACHE_BUST}" -o "${TMP_DIR}/index.html"

CLI_UPDATED=0
if curl -fsSL --retry 2 --connect-timeout 10 --max-time 40 \
  "${REPO_RAW}/cli.sh${CACHE_BUST}" -o "${TMP_DIR}/cli.sh" 2>/dev/null; then
  if [[ -s "${TMP_DIR}/cli.sh" ]] && bash -n "${TMP_DIR}/cli.sh" 2>/dev/null; then
    CLI_UPDATED=1
  else
    echo -e "${YELLOW}[WARN] Downloaded cli.sh failed syntax check; keeping existing CLI.${NC}"
  fi
else
  echo -e "${YELLOW}[WARN] cli.sh not fetched; keeping existing CLI if installed.${NC}"
fi

# 3. Validate downloaded files before touching live installation
echo -e "${YELLOW}[3/5] Validating app.py and index.html...${NC}"
if [[ ! -s "${TMP_DIR}/app.py" ]]; then
  echo -e "${RED}[ERROR] Downloaded app.py is empty. Aborting.${NC}"
  exit 1
fi
if ! python3 -m py_compile "${TMP_DIR}/app.py"; then
  echo -e "${RED}[ERROR] app.py failed Python syntax verification. Aborting.${NC}"
  exit 1
fi
if [[ ! -s "${TMP_DIR}/index.html" ]] || ! grep -qi "</html>" "${TMP_DIR}/index.html"; then
  echo -e "${RED}[ERROR] Downloaded index.html appears incomplete. Aborting.${NC}"
  exit 1
fi

# 4. Atomic swap (config.json is never overwritten)
echo -e "${YELLOW}[4/5] Applying update (config.json preserved)...${NC}"
install -m 755 "${TMP_DIR}/app.py" "${BASE_DIR}/app.py"
install -m 644 "${TMP_DIR}/index.html" "${BASE_DIR}/index.html"
if [[ "$CLI_UPDATED" -eq 1 ]]; then
  install -m 755 "${TMP_DIR}/cli.sh" "$CLI_PATH"
fi

# 5. Restart systemd service with automatic rollback on failure
echo -e "${YELLOW}[5/5] Reloading systemd and restarting ${SERVICE_NAME}...${NC}"
systemctl daemon-reload
systemctl restart "$SERVICE_NAME"
sleep 2

if ! systemctl is-active --quiet "$SERVICE_NAME"; then
  echo -e "${RED}[ERROR] ${SERVICE_NAME} failed to start! Rolling back...${NC}"
  cp -a "${BACKUP_DIR}/app.py" "${BASE_DIR}/app.py" 2>/dev/null || true
  cp -a "${BACKUP_DIR}/index.html" "${BASE_DIR}/index.html" 2>/dev/null || true
  if [[ -f "${BACKUP_DIR}/haproxy-panel.cli.bak" ]]; then
    install -m 755 "${BACKUP_DIR}/haproxy-panel.cli.bak" "$CLI_PATH"
  fi
  systemctl restart "$SERVICE_NAME" || true
  echo -e "${YELLOW}Rollback complete. Check logs: journalctl -u ${SERVICE_NAME} -n 40 --no-pager${NC}"
  exit 1
fi

# Read current panel port & secret path for quick health hint
PANEL_INFO="$(python3 - <<'PY' 2>/dev/null || echo "8090|"
import json
try:
    c = json.load(open("/opt/haproxy-panel/config.json", encoding="utf-8"))
    print(f"{c.get('panel_port', 8090)}|{str(c.get('secret_path', '')).strip('/')}")
except Exception:
    print("8090|")
PY
)"
PANEL_PORT="${PANEL_INFO%%|*}"
SECRET_PATH="${PANEL_INFO#*|}"
URL_PATH=""
[[ -n "$SECRET_PATH" ]] && URL_PATH="/${SECRET_PATH}"

# Keep only the 5 most recent backups
ls -1dt "${BACKUP_ROOT}"/backup_* 2>/dev/null | tail -n +6 | xargs -r rm -rf || true

echo -e "${GREEN}================================================${NC}"
echo -e "${GREEN}  Update completed successfully! (v2.1.0)${NC}"
echo -e "${GREEN}  Service: ${SERVICE_NAME} (active)${NC}"
echo -e "${GREEN}  Backup : ${BACKUP_DIR}${NC}"
echo -e "${GREEN}  Panel  : http://<SERVER_IP>:${PANEL_PORT}${URL_PATH}${NC}"
echo -e "${GREEN}================================================${NC}"
echo -e "${YELLOW}Tip: Hard-refresh your browser (Ctrl+Shift+R) to load the new UI.${NC}"
