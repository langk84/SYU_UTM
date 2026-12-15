#!/usr/bin/env bash
set -euo pipefail
umask 077
# Run from a staging directory containing the JAR and the two existing units.
test ! -e /var/lib/syu-utm/data/syu-utm.mv.db || { echo 'Existing database: use the update procedure.'; exit 1; }
id utm >/dev/null 2>&1 || useradd --system --home /var/lib/syu-utm --shell /usr/sbin/nologin utm
install -d -o utm -g utm /var/lib/syu-utm/data
install -d /opt/syu-utm /etc/syu-utm /var/www/acme
install -m 644 syu-utm.jar /opt/syu-utm/syu-utm.jar
install -m 644 firewall-agent.py /opt/syu-utm/firewall-agent.py
install -m 644 syu-utm.service syu-utm-firewall.service /etc/systemd/system/
python3 - <<'PY'
import secrets,pathlib
p=pathlib.Path('/etc/syu-utm/syu-utm.env')
if not p.exists():
    p.write_text('UTM_DB_PASSWORD='+secrets.token_hex(32)+'\nUTM_FIREWALL_AGENT_TOKEN='+secrets.token_hex(32)+'\nUTM_DATA_DIR=/var/lib/syu-utm/data\nUTM_DEVICE_NAME=UTM-CLOUDV-SERVER\nUTM_DEVICE_IP=115.68.195.250\nUTM_FIREWALL_DEVICE_NAME=UTM-CLOUDV-SERVER\nUTM_FIREWALL_DEVICE_IP=115.68.195.250\nUTM_FIREWALL_HOOK=INPUT\nUTM_FIREWALL_POLL_SECONDS=10\nUTM_FIREWALL_NORMAL_LOGS_PER_SECOND=1\nUTM_FIREWALL_NORMAL_LOG_BURST=5\nUTM_EDR_RECOVERY_SECONDS=30\nUTM_EDR_CONTROL_PORT=8443\n')
    p.chmod(0o600)
PY
systemctl daemon-reload
systemctl enable --now syu-utm
ready=0
for n in $(seq 1 60); do
    if curl -fsS http://127.0.0.1:8080/login -o /dev/null; then ready=1; break; fi
    sleep 2
done
test "$ready" = 1
systemctl stop syu-utm
# Replace factory passwords before exposing the reverse proxy.
python3 harden-bootstrap.py
chown -R utm:utm /var/lib/syu-utm
systemctl start syu-utm
systemctl enable --now syu-utm-firewall
