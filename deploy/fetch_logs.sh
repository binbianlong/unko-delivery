#!/usr/bin/env bash
# VM からアクセスログを手元の data/ に取得する
# VM が自動停止済みなら一時的に起動して取得し、また停止する
# （💩サーバーは停止タイマーで disable 済みなので、起動しても待ち受けない）
set -euo pipefail
cd "$(dirname "$0")/.."
source deploy/config.sh

STATUS=$("${GCLOUD[@]}" compute instances describe "${VM_NAME}" --zone="${ZONE}" --format='get(status)')
STARTED=false
if [[ "${STATUS}" != "RUNNING" ]]; then
  echo "==> VM は ${STATUS}。ログ取得のため一時的に起動します"
  "${GCLOUD[@]}" compute instances start "${VM_NAME}" --zone="${ZONE}"
  STARTED=true
  for _ in $(seq 1 30); do
    if "${GCLOUD[@]}" compute ssh "${VM_NAME}" --zone="${ZONE}" --command=true >/dev/null 2>&1; then
      break
    fi
    sleep 5
  done
fi

mkdir -p data
# DynamicUser のログは root しか読めない場所 (/var/log/private) にあるので sudo で読む
"${GCLOUD[@]}" compute ssh "${VM_NAME}" --zone="${ZONE}" \
  --command='sudo cat /var/log/unko/access.jsonl' > data/access.jsonl

# SSH (22番) へのログイン試行ログ
"${GCLOUD[@]}" compute ssh "${VM_NAME}" --zone="${ZONE}" \
  --command='sudo journalctl -u ssh.service -o json --no-pager' > data/ssh.jsonl

wc -l data/access.jsonl data/ssh.jsonl

if [[ "${STARTED}" == true ]]; then
  "${GCLOUD[@]}" compute instances stop "${VM_NAME}" --zone="${ZONE}"
fi
