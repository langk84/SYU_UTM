#!/bin/sh
set -eu

EXPECTED_SHA256=${1:-}
ARTIFACT=${2:-/tmp/syu-utm-deploy.jar}
STAMP=$(date +%Y%m%d-%H%M%S)
BACKUP_DIR=/var/lib/syu-utm/backups
PREVIOUS_JAR=/opt/syu-utm/syu-utm.jar.previous-$STAMP

if [ "$(id -u)" -ne 0 ]; then
  echo "ERROR: root 권한으로 실행해야 합니다." >&2
  exit 2
fi

case "$EXPECTED_SHA256" in
  [0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F]*) ;;
  *) echo "ERROR: 첫 번째 인자에 SHA-256을 입력해야 합니다." >&2; exit 2 ;;
esac

if [ "${#EXPECTED_SHA256}" -ne 64 ] || [ ! -f "$ARTIFACT" ]; then
  echo "ERROR: SHA-256 또는 JAR 경로가 올바르지 않습니다." >&2
  exit 2
fi

echo "$EXPECTED_SHA256  $ARTIFACT" | sha256sum -c -

systemctl stop syu-utm-firewall syu-utm

install -d -m 700 "$BACKUP_DIR"
cp --preserve=mode,timestamps \
  /var/lib/syu-utm/data/syu-utm.mv.db \
  "$BACKUP_DIR/syu-utm-$STAMP.mv.db"
cp --preserve=mode,timestamps \
  /opt/syu-utm/syu-utm.jar \
  "$PREVIOUS_JAR"

install -o root -g root -m 0644 \
  "$ARTIFACT" \
  /opt/syu-utm/syu-utm.jar

READY=0
if systemctl start syu-utm; then
  for attempt in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15; do
    if curl -fsS -o /dev/null http://127.0.0.1:8080/login; then
      READY=1
      break
    fi
    sleep 2
  done
fi

if [ "$READY" -ne 1 ]; then
  journalctl -u syu-utm -n 80 --no-pager || true
  systemctl stop syu-utm || true
  cp --preserve=mode,timestamps \
    "$PREVIOUS_JAR" \
    /opt/syu-utm/syu-utm.jar
  systemctl start syu-utm
  systemctl start syu-utm-firewall
  echo "DEPLOYMENT_FAILED_ROLLED_BACK"
  exit 1
fi

systemctl start syu-utm-firewall
systemctl is-active syu-utm syu-utm-firewall nginx

HTTP_CODE=$(curl -fsS -o /dev/null -w '%{http_code}' \
  http://127.0.0.1:8080/login)
echo "LOCAL_HTTP=$HTTP_CODE"
sha256sum /opt/syu-utm/syu-utm.jar
echo "DB_BACKUP=$BACKUP_DIR/syu-utm-$STAMP.mv.db"
echo "PREVIOUS_JAR=$PREVIOUS_JAR"
echo "DEPLOYMENT_SUCCESS"
