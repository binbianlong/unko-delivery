#!/usr/bin/env bash
# サーバー本体と systemd ユニットを VM に配置して起動する（再デプロイにも使える）
# 起動から OBSERVE_HOURS 時間後に💩サーバーを自動停止するタイマーも仕掛ける
set -euo pipefail
cd "$(dirname "$0")/.."
source deploy/config.sh

SSH=("${GCLOUD[@]}" compute ssh "${VM_NAME}" --zone="${ZONE}")

"${GCLOUD[@]}" compute scp --zone="${ZONE}" \
  server/unko_server.py deploy/unko.service deploy/unko-stop.service "${VM_NAME}:/tmp/"

"${SSH[@]}" --command="
set -e
sudo install -D -m 0755 /tmp/unko_server.py /opt/unko/unko_server.py
sudo install -m 0644 /tmp/unko.service /tmp/unko-stop.service /etc/systemd/system/
sudo timedatectl set-timezone UTC

# SSH のログイン試行ログを VM 停止・再起動後も残すため、journal を永続化する
sudo mkdir -p /var/log/journal
sudo systemd-tmpfiles --create --prefix /var/log/journal
sudo systemctl restart systemd-journald

# 絶対時刻で停止タイマーを作る（Persistent=true なので再起動を挟んでも期限を過ぎていれば即停止）
DEADLINE=\$(date -u -d '+${OBSERVE_HOURS} hours' '+%Y-%m-%d %H:%M:%S UTC')
printf '[Unit]\nDescription=Stop unko delivery at %s\n\n[Timer]\nOnCalendar=%s\nPersistent=true\n\n[Install]\nWantedBy=timers.target\n' \"\$DEADLINE\" \"\$DEADLINE\" \
  | sudo tee /etc/systemd/system/unko-stop.timer >/dev/null

sudo systemctl daemon-reload
sudo systemctl enable --now unko.service
sudo systemctl restart unko.service
sudo systemctl enable unko-stop.timer
sudo systemctl restart unko-stop.timer
sleep 1
systemctl --no-pager status unko.service | head -n 3
systemctl --no-pager list-timers unko-stop.timer | head -n 2
curl -s http://127.0.0.1:8080/ && echo
"
