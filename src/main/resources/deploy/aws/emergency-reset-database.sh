#!/bin/sh
set -eu

CONFIRMATION=${1:-}
REQUIRED_CONFIRMATION=RESET-SYU-UTM-DATABASE
STAMP=$(date +%Y%m%d-%H%M%S)
DATA_DIR=/var/lib/syu-utm/data
BACKUP_DIR=/var/lib/syu-utm/backups
RESET_BACKUP=$BACKUP_DIR/data-before-reset-$STAMP
FAILED_RESET=$BACKUP_DIR/data-failed-reset-$STAMP

if [ "$(id -u)" -ne 0 ]; then
  echo "ERROR: root 권한으로 실행해야 합니다." >&2
  exit 2
fi

if [ "$CONFIRMATION" != "$REQUIRED_CONFIRMATION" ]; then
  echo "ERROR: DB 초기화 확인 문자열이 일치하지 않습니다." >&2
  echo "사용법: $0 $REQUIRED_CONFIRMATION" >&2
  exit 2
fi

if [ ! -f "$DATA_DIR/syu-utm.mv.db" ]; then
  echo "ERROR: 초기화할 운영 DB 파일을 찾을 수 없습니다." >&2
  exit 2
fi

systemctl stop syu-utm-firewall syu-utm
install -d -m 700 "$BACKUP_DIR"
mv "$DATA_DIR" "$RESET_BACKUP"
install -d -o utm -g utm -m 0750 "$DATA_DIR"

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
  journalctl -u syu-utm -n 100 --no-pager || true
  systemctl stop syu-utm || true
  mv "$DATA_DIR" "$FAILED_RESET"
  mv "$RESET_BACKUP" "$DATA_DIR"
  systemctl start syu-utm
  systemctl start syu-utm-firewall
  echo "DATABASE_RESET_FAILED_ORIGINAL_RESTORED"
  exit 1
fi

systemctl start syu-utm-firewall
systemctl is-active syu-utm syu-utm-firewall nginx
HTTP_CODE=$(curl -fsS -o /dev/null -w '%{http_code}' \
  http://127.0.0.1:8080/login)
echo "LOCAL_HTTP=$HTTP_CODE"
echo "ORIGINAL_DATABASE=$RESET_BACKUP"
echo "DATABASE_RESET_SUCCESS"
