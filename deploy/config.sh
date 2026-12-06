# 共通設定。環境変数で上書きできます。
#   例: PROJECT_ID=my-project ZONE=us-west1-b ./deploy/create_vm.sh

: "${PROJECT_ID:=$(gcloud config get-value project 2>/dev/null)}"
# e2-micro の無料枠対象リージョン: us-west1 / us-central1 / us-east1
: "${ZONE:=us-west1-b}"
: "${VM_NAME:=unko-honeypot}"
: "${MACHINE_TYPE:=e2-micro}"
: "${IMAGE_FAMILY:=debian-12}"
: "${IMAGE_PROJECT:=debian-cloud}"
: "${NETWORK_TAG:=unko-honeypot}"
: "${FIREWALL_RULE:=allow-unko-http}"
: "${EGRESS_RULE:=deny-unko-egress}"
# 観測時間: この時間が経つと VM 内で💩サーバーが自動停止する
: "${OBSERVE_HOURS:=24}"
# 保険: VM 自体もこの時間で自動停止する（ディスクとログは残る）
: "${MAX_RUN_DURATION:=25h}"

if [[ -z "${PROJECT_ID}" ]]; then
  echo "PROJECT_ID が未設定です。gcloud config set project <id> するか PROJECT_ID を指定してください" >&2
  exit 1
fi

GCLOUD=(gcloud --project "${PROJECT_ID}")
