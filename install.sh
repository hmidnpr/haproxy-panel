#!/bin/bash
set -e
RAW="https://raw.githubusercontent.com/hmidnpr/haproxy-panel/main"
[ "$EUID" -ne 0 ] && echo "Run as root" && exit 1
read -p "Panel Port [8090]: " P; P=${P:-8090}
read -p "Admin User [admin]: " U; U=${U:-admin}
read -p "Admin Pass [admin123]: " W; W=${W:-admin123}

apt-get update -qq && apt-get install -y -qq haproxy python3 curl
grep -q "default_qdisc=fq" /etc/sysctl.conf || printf "net.core.default_qdisc=fq\nnet.ipv4.tcp_congestion_control=bbr\n" >> /etc/sysctl.conf
sysctl -p >/dev/null 2>&1 || true

mkdir -p /etc/systemd/system/haproxy.service.d /opt/haproxy-panel
printf "[Service]\nLimitNOFILE=65535\n" > /etc/systemd/system/haproxy.service.d/limits.conf

curl -fsSL "$RAW/app.py" -o /opt/haproxy-panel/app.py
curl -fsSL "$RAW/index.html" -o /opt/haproxy-panel/index.html
curl -fsSL "$RAW/cli.sh" -o /usr/local/bin/haproxy-panel
chmod +x /usr/local/bin/haproxy-panel

if [ ! -f /opt/haproxy-panel/config.json ]; then
  python3 -c "import json; json.dump({'auth':{'user':'$U','pass':'$W'},'panel_port':int('$P'),'secret_path':'','ip_whitelist':'','agent_port':9099,'agent_token':'','github':'https://github.com/hmidnpr/haproxy-panel','telegram':'https://t.me/OxygenNetvpnbot','telegram_alert':{'enabled':False,'bot_token':'','chat_id':''},'inbounds':[]}, open('/opt/haproxy-panel/config.json','w'), indent=2)"
fi

printf "[Unit]\nDescription=HAProxy Smart Manager\nAfter=network.target haproxy.service\n\n[Service]\nExecStart=/usr/bin/python3 /opt/haproxy-panel/app.py\nRestart=always\nUser=root\n\n[Install]\nWantedBy=multi-user.target\n" > /etc/systemd/system/haproxy-panel.service
systemctl daemon-reload && systemctl enable --now haproxy haproxy-panel.service && systemctl restart haproxy haproxy-panel.service
ufw allow "$P"/tcp >/dev/null 2>&1 || true
IP=$(curl -s4 ifconfig.me || hostname -I | awk '{print $1}')
echo "Done! URL: http://$IP:$P | User: $U | Pass: $W | CLI: haproxy-panel"
