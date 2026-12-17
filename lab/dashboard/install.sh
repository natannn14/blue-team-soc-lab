#!/bin/sh
# Installs the dashboard as a systemd service running as an unprivileged user.
# Run: sudo sh lab/dashboard/install.sh      Remove: sudo sh lab/dashboard/install.sh --remove
set -eu
[ "$(id -u)" -eq 0 ] || { echo "run with sudo"; exit 1; }
src=$(cd "$(dirname "$0")" && pwd)

if [ "${1:-}" = "--remove" ]; then
  systemctl disable --now soclab-dashboard 2>/dev/null || true
  rm -f /etc/systemd/system/soclab-dashboard.service /etc/sudoers.d/soclab /usr/local/sbin/soclab-attack /usr/local/sbin/soclab-firewall
  rm -rf /opt/soclab
  userdel soclab 2>/dev/null || true
  systemctl daemon-reload
  echo "removed"; exit 0
fi

id soclab >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin soclab
usermod -aG wazuh soclab
install -d -m 755 /opt/soclab
install -m 644 "$src/server.py" "$src/index.html" /opt/soclab/
install -m 755 -o root -g root "$src/soclab-attack" "$src/soclab-firewall" /usr/local/sbin/

# The web process may run exactly these two root-owned scripts, nothing else.
tmp=$(mktemp)
echo 'soclab ALL=(root) NOPASSWD: /usr/local/sbin/soclab-attack, /usr/local/sbin/soclab-firewall' > "$tmp"
visudo -cf "$tmp"
install -m 440 -o root -g root "$tmp" /etc/sudoers.d/soclab
rm -f "$tmp"

cat > /etc/systemd/system/soclab-dashboard.service <<'UNIT'
[Unit]
Description=SOC lab live dashboard
After=network-online.target docker.service wazuh-manager.service

[Service]
User=soclab
ExecStart=/usr/bin/python3 /opt/soclab/server.py
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl enable soclab-dashboard
systemctl restart soclab-dashboard
sleep 4
systemctl is-active soclab-dashboard
ip=$(hostname -I | awk '{print $1}')
echo "open: http://$ip:8080"
