#!/usr/bin/env bash
# 実験終了: VM とファイアウォールルールを削除する（先に fetch_logs.sh を実行すること）
set -euo pipefail
cd "$(dirname "$0")/.."
source deploy/config.sh

if [[ ! -s data/access.jsonl ]]; then
  echo "data/access.jsonl がありません。先に ./deploy/fetch_logs.sh を実行してください" >&2
  exit 1
fi

"${GCLOUD[@]}" compute instances delete "${VM_NAME}" --zone="${ZONE}" --quiet
"${GCLOUD[@]}" compute firewall-rules delete "${FIREWALL_RULE}" "${EGRESS_RULE}" --quiet
echo "🧻 後片付け完了"
