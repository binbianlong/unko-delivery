#!/usr/bin/env bash
# 実験用 VM とファイアウォールルールを作成し、💩サーバーを起動する
set -euo pipefail
cd "$(dirname "$0")/.."
source deploy/config.sh

echo "==> firewall: ${FIREWALL_RULE} (tcp:80,8080 -> tag ${NETWORK_TAG})"
if ! "${GCLOUD[@]}" compute firewall-rules describe "${FIREWALL_RULE}" >/dev/null 2>&1; then
  "${GCLOUD[@]}" compute firewall-rules create "${FIREWALL_RULE}" \
    --direction=INGRESS --action=ALLOW --rules=tcp:80,tcp:8080 \
    --source-ranges=0.0.0.0/0 --target-tags="${NETWORK_TAG}"
fi

# VM から外部への通信をすべて遮断する（万一乗っ取られても踏み台にさせない）。
# 受けた接続への応答はステートフルに許可されるので、HTTP/SSH は通常どおり動く。
# メタデータサーバー (169.254.169.254) への通信は VPC ファイアウォールの対象外。
echo "==> firewall: ${EGRESS_RULE} (deny all egress from tag ${NETWORK_TAG})"
if ! "${GCLOUD[@]}" compute firewall-rules describe "${EGRESS_RULE}" >/dev/null 2>&1; then
  "${GCLOUD[@]}" compute firewall-rules create "${EGRESS_RULE}" \
    --direction=EGRESS --action=DENY --rules=all \
    --destination-ranges=0.0.0.0/0 --target-tags="${NETWORK_TAG}" --priority=100
fi

echo "==> VM: ${VM_NAME} (${MACHINE_TYPE}, ${IMAGE_FAMILY}, ${ZONE})"
"${GCLOUD[@]}" compute instances create "${VM_NAME}" \
  --zone="${ZONE}" \
  --machine-type="${MACHINE_TYPE}" \
  --image-family="${IMAGE_FAMILY}" --image-project="${IMAGE_PROJECT}" \
  --boot-disk-type=pd-standard --boot-disk-size=10GB \
  --tags="${NETWORK_TAG}" \
  --no-service-account --no-scopes \
  --metadata=block-project-ssh-keys=TRUE \
  --shielded-secure-boot \
  --max-run-duration="${MAX_RUN_DURATION}" \
  --instance-termination-action=STOP

echo "==> SSH が通るまで待機"
for _ in $(seq 1 30); do
  if "${GCLOUD[@]}" compute ssh "${VM_NAME}" --zone="${ZONE}" --command=true >/dev/null 2>&1; then
    break
  fi
  sleep 5
done

./deploy/install.sh

IP=$("${GCLOUD[@]}" compute instances describe "${VM_NAME}" --zone="${ZONE}" \
  --format='get(networkInterfaces[0].accessConfigs[0].natIP)')
echo
echo "💩 ready: http://${IP}/  http://${IP}:8080/"
echo "   ${OBSERVE_HOURS}時間後に💩サーバーが自動停止、${MAX_RUN_DURATION}後に VM も自動停止します"
echo "   終わったら ./deploy/fetch_logs.sh → ./deploy/teardown.sh"
