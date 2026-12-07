#!/usr/bin/env bash
# 実験の途中経過を表示する（SSH で VM 内のログを読むだけ。💩サーバーには触れない）
#   PROJECT_ID=... ./deploy/status.sh
set -euo pipefail
cd "$(dirname "$0")/.."
source deploy/config.sh

STATUS=$("${GCLOUD[@]}" compute instances describe "${VM_NAME}" --zone="${ZONE}" --format='get(status)')
echo "VM: ${STATUS}"
if [[ "${STATUS}" != "RUNNING" ]]; then
  echo "VM は停止しています。ログは ./deploy/fetch_logs.sh で回収できます"
  exit 0
fi

"${GCLOUD[@]}" compute ssh "${VM_NAME}" --zone="${ZONE}" --command='
systemctl is-active unko.service | sed "s/^/server: /"
systemctl list-timers unko-stop.timer --no-pager | sed -n 2p | sed "s/^/auto-stop: /"
' 2>/dev/null

# 集計スクリプトは標準入力で渡す（VM にファイルを残さない）
"${GCLOUD[@]}" compute ssh "${VM_NAME}" --zone="${ZONE}" \
  --command='sudo python3 -I -' < deploy/status_remote.py 2>/dev/null
