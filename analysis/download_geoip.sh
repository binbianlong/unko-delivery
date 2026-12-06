#!/usr/bin/env bash
# DB-IP の無料国別データベース (CC BY 4.0) を data/ にダウンロードする
# 帰属表示が必要です: "IP Geolocation by DB-IP" (https://db-ip.com)
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p data

# 当月分が未公開の場合は前月分を試す
for ym in "$(date -u +%Y-%m)" "$(date -u -v-1m +%Y-%m 2>/dev/null || date -u -d '1 month ago' +%Y-%m)"; do
  url="https://download.db-ip.com/free/dbip-country-lite-${ym}.mmdb.gz"
  echo "==> ${url}"
  if curl -fsSL "${url}" | gunzip > data/dbip-country-lite.mmdb.tmp; then
    mv data/dbip-country-lite.mmdb.tmp data/dbip-country-lite.mmdb
    ls -lh data/dbip-country-lite.mmdb
    exit 0
  fi
done
rm -f data/dbip-country-lite.mmdb.tmp
echo "ダウンロードに失敗しました" >&2
exit 1
