#!/usr/bin/env bash
set -uo pipefail

PHASE="${1:-prep}"
if [[ "${PHASE}" == "prep" ]]; then
  LOG_MARKER="VER01_PREP"
else
  LOG_MARKER="VER01_VERIFY"
fi
exec > >(tee /dev/ttyS0) 2>&1
trap 'rc=$?; if [[ "$rc" -ne 0 ]]; then echo "===GP0067_RESULT:${LOG_MARKER}:FAIL:${rc}==="; fi' EXIT
set -e

MNT=/mnt/gp0067_proto
APP_DIR=/opt/gp0067/app
VENV_PY=/opt/gp0067/venv/bin/python
DROPIN_DIR=/etc/systemd/system/gp0067-ver.service.d
DROPIN_PATH="${DROPIN_DIR}/m07-local-demo.conf"

if [[ "${PHASE}" == "prep" ]]; then
  mkdir -p "${MNT}"
  if ! mountpoint -q "${MNT}"; then
    mount -o ro /dev/sr0 "${MNT}"
  fi
  echo "[VER-01] Syncing updated prototype code (auto_run_jobs + /cycles) from ISO..."
  cp -r "${MNT}/contracts" "${MNT}/gateway" "${MNT}/verifier" "${MNT}/deploy" "${APP_DIR}/"
  chmod -R a+rX "${APP_DIR}"

  rm -f /var/lib/gp0067-ver/m07_demo.db /var/lib/gp0067-ver/m07_demo.db-wal /var/lib/gp0067-ver/m07_demo.db-shm
  mkdir -p "${DROPIN_DIR}"
  cat <<'EOF' > "${DROPIN_PATH}"
[Service]
Environment=GP0067_VER_DB_PATH=/var/lib/gp0067-ver/m07_demo.db
Environment=GP0067_VER_BUSINESS_CHECK_URL=http://10.67.30.10:8081/health
Environment=GP0067_VER_AUTO_RUN_JOBS=true
EOF
  systemctl daemon-reload
  systemctl restart gp0067-ver.service

  READY=0
  for _ in $(seq 1 20); do
    if curl -sf --max-time 3 -H "X-GP0067-Caller-Role: monitoring_readonly" http://10.67.60.10:8444/api/v1/verifier/health; then
      echo ""
      READY=1
      break
    fi
    sleep 1
  done
  if [[ "${READY}" -ne 1 ]]; then
    journalctl -u gp0067-ver.service -n 20 --no-pager || true
    exit 3
  fi
  echo "===GP0067_RESULT:VER01_PREP:PASS==="
elif [[ "${PHASE}" == "verify" ]]; then
  EXEC_ID="${2:-exec-m07-discovered}"
  PYTHONPATH="${APP_DIR}" "${VENV_PY}" "${APP_DIR}/deploy/m07_ver01_driver.py" "${EXEC_ID}"
  echo "===GP0067_RESULT:VER01_VERIFY:PASS==="
else
  echo "Usage: $0 <prep|verify> [execution_id]"
  exit 1
fi
