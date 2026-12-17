#!/bin/sh
# Installs the dashboard as a systemd service running as an unprivileged user.
# Run: sudo sh lab/dashboard/install.sh      Remove: sudo sh lab/dashboard/install.sh --remove
set -eu
[ "$(id -u)" -eq 0 ] || { echo "run with sudo"; exit 1; }
src=$(cd "$(dirname "$0")" && pwd)

if [ "${1:-}" = "--remove" ]; then
  systemctl disable --now soclab-dashboard 2>/dev/null || true
  rm -f /etc/systemd/system/soclab-dashboard.service /etc/sudoers.d/soclab /usr/local/sbin/soclab-attack /usr/local/sbin/soclab-firewall /usr/local/sbin/soclab-authlog /usr/local/sbin/soclab-alerts
  rm -rf /opt/soclab
  userdel soclab 2>/dev/null || true
  systemctl daemon-reload
  echo "removed"; exit 0
fi

# Wazuh: install the lab rules, prove them with wazuh-logtest, roll back if they don't fire.
conf=/var/ossec/etc/ossec.conf
rules=/var/ossec/etc/rules/soclab-live.xml
if ! cmp -s "$src/soclab-live.xml" "$rules" || ! grep -q '<rules_id>100002,100004</rules_id>' "$conf"; then
  grep -q '<rules_id>100002' "$conf" || { echo "active-response for 100002 not found in $conf"; exit 1; }
  bak=$(mktemp -d)
  cp -p "$conf" "$bak/ossec.conf"
  [ ! -f "$rules" ] || cp -p "$rules" "$bak/rules.xml"
  rollback() {
    cp -p "$bak/ossec.conf" "$conf"
    if [ -f "$bak/rules.xml" ]; then cp -p "$bak/rules.xml" "$rules"; else rm -f "$rules"; fi
  }
  install -m 660 -o wazuh -g wazuh "$src/soclab-live.xml" "$rules"
  out=$(for p in 40001 40002 40003 40004 40005; do
    echo "$(date '+%b %e %H:%M:%S') alvo sshd[999]: Failed password for invalid user lab-teste1 from 203.0.113.9 port $p ssh2"
  done | /var/ossec/bin/wazuh-logtest 2>&1) || true
  if ! printf '%s\n' "$out" | grep -q "100004"; then
    rollback
    printf '%s\n' "$out" | tail -40
    echo "rule 100004 did not fire in wazuh-logtest. Nothing was changed."; exit 1
  fi
  echo "wazuh-logtest: rule 100004 fires"
  sed -i -E 's#<rules_id>100002(,100004)?</rules_id>#<rules_id>100002,100004</rules_id>#' "$conf"
  if ! systemctl restart wazuh-manager; then
    rollback; systemctl restart wazuh-manager || true
    echo "wazuh-manager did not restart with the new config; rolled back."; exit 1
  fi
  rm -rf "$bak"
fi

id soclab >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin soclab
# Never in the wazuh group: that group can write ossec.conf. Alerts are read via soclab-alerts.
gpasswd -d soclab wazuh >/dev/null 2>&1 || true
install -d -m 755 /opt/soclab
install -m 644 "$src/server.py" "$src/index.html" /opt/soclab/
install -m 755 -o root -g root "$src/soclab-attack" "$src/soclab-firewall" "$src/soclab-authlog" "$src/soclab-alerts" /usr/local/sbin/

# The web process may run exactly these four root-owned scripts, nothing else.
tmp=$(mktemp)
echo 'soclab ALL=(root) NOPASSWD: /usr/local/sbin/soclab-attack, /usr/local/sbin/soclab-firewall, /usr/local/sbin/soclab-authlog, /usr/local/sbin/soclab-alerts' > "$tmp"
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
