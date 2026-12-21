#!/usr/bin/env bash
set -uo pipefail

LOG_MARKER="VER01_LIVE_PREP"
exec > >(tee /dev/ttyS0) 2>&1
trap 'rc=$?; if [[ "$rc" -ne 0 ]]; then echo "===GP0067_RESULT:${LOG_MARKER}:FAIL:${rc}==="; fi' EXIT
set -e

MNT=/mnt/gp0067_proto
APP_DIR=/opt/gp0067/app
ETC_DIR=/etc/gp0067
DROPIN_DIR=/etc/systemd/system/gp0067-ver.service.d
DROPIN_PATH="${DROPIN_DIR}/live5vm.conf"
DB_PATH="/var/lib/gp0067-ver/live5vm_demo.db"

mkdir -p "${MNT}"
if ! mountpoint -q "${MNT}"; then
  mount -o ro /dev/sr0 "${MNT}"
fi

echo "[VER-01] Syncing prototype code from ISO..."
cp -r "${MNT}/contracts" "${MNT}/gateway" "${MNT}/verifier" "${MNT}/deploy" "${APP_DIR}/"
chmod -R a+rX "${APP_DIR}"

rm -f "${DB_PATH}" "${DB_PATH}-wal" "${DB_PATH}-shm"
mkdir -p "${DROPIN_DIR}"
cat <<EOF > "${DROPIN_PATH}"
[Service]
Environment=GP0067_VER_DB_PATH=${DB_PATH}
Environment=GP0067_VER_BUSINESS_CHECK_URL=http://10.67.30.10:8081/health
Environment=GP0067_VER_AUTO_RUN_JOBS=true
EOF
systemctl daemon-reload
systemctl restart gp0067-ver.service

READY=0
for _ in $(seq 1 20); do
  if curl -sf --max-time 3 -H "X-GP0067-Caller-Role: monitoring_readonly" http://10.67.60.10:8444/api/v1/verifier/health >/dev/null 2>&1; then
    READY=1
    break
  fi
  sleep 1
done
if [[ "${READY}" -ne 1 ]]; then
  journalctl -u gp0067-ver.service -n 25 --no-pager || true
  exit 3
fi

echo "===PUBKEY_VER01_START==="
cat "${ETC_DIR}/ver01_source_pub.json"
echo "===PUBKEY_VER01_END==="
echo "===GP0067_RESULT:VER01_LIVE_PREP:PASS==="
