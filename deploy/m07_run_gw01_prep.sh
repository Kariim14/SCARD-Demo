#!/usr/bin/env bash
set -uo pipefail

LOG_MARKER="GW01_PREP"
exec > >(tee /dev/ttyS0) 2>&1
trap 'rc=$?; if [[ "$rc" -ne 0 ]]; then echo "===GP0067_RESULT:${LOG_MARKER}:FAIL:${rc}==="; fi' EXIT
set -e

MNT=/mnt/gp0067_proto
APP_DIR=/opt/gp0067/app
VENV_PY=/opt/gp0067/venv/bin/python

mkdir -p "${MNT}"
if ! mountpoint -q "${MNT}"; then
  mount -o ro /dev/sr0 "${MNT}"
fi

echo "[GW-01] Syncing updated prototype code (incl. real C07 governor + config) from ISO..."
cp -r "${MNT}/contracts" "${MNT}/gateway" "${MNT}/verifier" "${MNT}/governor" "${MNT}/config" "${MNT}/deploy" "${APP_DIR}/"
chmod -R a+rX "${APP_DIR}"

echo "[GW-01] Adding temporary scoped M07 baseline forward rules (AFTER ct state established,related accept)..."
if ! nft list chain inet filter forward | grep -q "m07-baseline-ws-app-8080"; then
  nft add rule inet filter forward iifname "if-client" ip saddr 10.67.20.20 ip daddr 10.67.30.10 tcp dport 8080 accept comment '"m07-baseline-ws-app-8080"'
fi
if ! nft list chain inet filter forward | grep -q "m07-baseline-ver-app-8081"; then
  nft add rule inet filter forward iifname "if-verification" ip saddr 10.67.60.10 ip daddr 10.67.30.10 tcp dport 8081 accept comment '"m07-baseline-ver-app-8081"'
fi

echo "[GW-01] Running M07 driver prep (real C07 signed policy bundle + local-demo trust bundle + revocation seq=1)..."
PYTHONPATH="${APP_DIR}" "${VENV_PY}" "${APP_DIR}/deploy/m07_gw01_driver.py" prep

echo "===GP0067_RESULT:GW01_PREP:PASS==="
