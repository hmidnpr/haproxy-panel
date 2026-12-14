#!/bin/bash
CFG="/opt/haproxy-panel/config.json"
while true; do
  clear
  echo "=== HAProxy Smart Manager CLI ==="
  echo "1) Status & Info  2) Reset User/Pass  3) Change Port"
  echo "4) Restart        5) Update           6) Uninstall  0) Exit"
  read -p "Select: " opt
  case $opt in
    1) systemctl status haproxy-panel.service --no-pager -n 5
       python3 -c 'import json; d=json.load(open("/opt/haproxy-panel/config.json")); print("Port:", d.get("panel_port"), "| User:", d["auth"]["user"], "| Path:", d.get("secret_path",""))'
       read -p "Enter..." ;;
    2) read -p "New User: " nu; read -p "New Pass: " np
       python3 -c "import json; p='$CFG'; d=json.load(open(p)); d['auth']={'user':'$nu','pass':'$np'}; json.dump(d,open(p,'w'),indent=2)"
       systemctl restart haproxy-panel.service; echo "Updated!"; read -p "Enter..." ;;
    3) read -p "New Port: " np
       python3 -c "import json; p='$CFG'; d=json.load(open(p)); d['panel_port']=int('$np'); json.dump(d,open(p,'w'),indent=2)"
       ufw allow "$np"/tcp >/dev/null 2>&1 || true; systemctl restart haproxy-panel.service; echo "Updated!"; read -p "Enter..." ;;
    4) systemctl restart haproxy haproxy-panel.service; echo "Restarted!"; read -p "Enter..." ;;
    5) bash <(curl -Ls https://raw.githubusercontent.com/hmidnpr/haproxy-panel/main/update.sh); read -p "Enter..." ;;
    6) read -p "Uninstall? (y/n): " yn
       [ "$yn" = "y" ] && systemctl disable --now haproxy-panel.service && rm -f /etc/systemd/system/haproxy-panel.service /usr/local/bin/haproxy-panel && rm -rf /opt/haproxy-panel && systemctl daemon-reload && exit 0 ;;
    0) exit 0 ;;
  esac
done
