#!/usr/bin/env bash
set -euo pipefail

# Offline install of GP-0067 C09 Independent Verifier on VER-01.
# Expects gp0067_prototype.iso attached on /dev/sr0 and offline wheels at /opt/gp0067_prep/wheelhouse.

if [[ "${EUID}" -ne 0 ]]; then
  echo "ERROR: Run with sudo: sudo bash $0" >&2
  exit 1
fi

MNT=/mnt/gp0067_proto
APP_DIR=/opt/gp0067/app
VENV_DIR=/opt/gp0067/venv
if [[ -d /opt/gp0067_prep/wheelhouse/wheels ]]; then
  WHL_DIR=/opt/gp0067_prep/wheelhouse/wheels
elif ls /opt/gp0067_prep/wheelhouse/*.whl >/dev/null 2>&1; then
  WHL_DIR=/opt/gp0067_prep/wheelhouse
else
  WHL_MATCH="$(find /opt/gp0067_prep -name 'fastapi-*.whl' -print -quit 2>/dev/null || true)"
  if [[ -z "${WHL_MATCH}" ]]; then
    echo "ERROR: Could not locate offline wheelhouse under /opt/gp0067_prep" >&2
    exit 1
  fi
  WHL_DIR="$(dirname "${WHL_MATCH}")"
fi
DATA_DIR=/var/lib/gp0067-ver
ETC_DIR=/etc/gp0067
KEY_DIR=/etc/gp0067/keys

if ! ip -4 addr show | grep -q "10\.67\.60\.10/" || [[ "$(cat /proc/sys/net/ipv6/conf/all/disable_ipv6 2>/dev/null || echo 0)" != "1" ]]; then
  echo "[0/6] Baseline VER-01 static IP/IPv6-off missing; applying /opt/gp0067_prep/05_guest_set_static_ip.sh..."
  bash /opt/gp0067_prep/05_guest_set_static_ip.sh VER-01 10.67.60.10/24 10.67.60.1
fi

echo "[1/6] Mounting read-only prototype ISO from /dev/sr0..."
mkdir -p "${MNT}"
if ! mountpoint -q "${MNT}"; then
  mount -o ro /dev/sr0 "${MNT}"
fi

echo "[2/6] Copying application code into ${APP_DIR}..."
rm -rf "${APP_DIR}"
mkdir -p "${APP_DIR}" "${DATA_DIR}" "${KEY_DIR}"
chmod 700 "${KEY_DIR}"
cp -r "${MNT}/contracts" "${MNT}/gateway" "${MNT}/verifier" "${MNT}/deploy" "${MNT}/pyproject.toml" "${APP_DIR}/"
chown -R root:root "${APP_DIR}"
chmod -R a+rX "${APP_DIR}"

echo "[3/6] Creating offline Python venv from ${WHL_DIR}..."
if [[ ! -d "${VENV_DIR}" ]]; then
  python3 -m venv "${VENV_DIR}"
fi
"${VENV_DIR}/bin/pip" install --no-index --only-binary=:all: --no-input --disable-pip-version-check --find-links="${WHL_DIR}" \
  fastapi==0.168.3 uvicorn==0.58.0 pydantic==2.14.4 pydantic-settings==2.16.4 \
  httpx==0.29.0 cryptography==51.0.1 PyYAML==6.0.5

echo "[4/6] Generating isolated VER-01 Ed25519 source key (separate from GW-01)..."
"${VENV_DIR}/bin/python" "${APP_DIR}/deploy/generate_local_lab_keys.py" \
  --key-id ver01-source-key-01 \
  --issuer VER-01 \
  --purpose source_evidence \
  --trust-domain gp0067-enforcement \
  --priv-out "${KEY_DIR}/ver01_source_ed25519.pem" \
  --pub-out "${ETC_DIR}/ver01_source_pub.json"

echo "[5/6] Installing systemd unit gp0067-ver.service..."
cat <<'EOF' > /etc/systemd/system/gp0067-ver.service
[Unit]
Description=GP-0067 C09 Independent Verifier (VER-01)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=/opt/gp0067/app
Environment=PYTHONPATH=/opt/gp0067/app
Environment=GP0067_VER_DB_PATH=/var/lib/gp0067-ver/verifier.db
Environment=GP0067_VER_SOURCE_KEY_PATH=/etc/gp0067/keys/ver01_source_ed25519.pem
Environment=GP0067_VER_SOURCE_KEY_ID=ver01-source-key-01
Environment=GP0067_VER_GW_READBACK_URL=http://10.67.60.1:8443
Environment=GP0067_VER_ALLOW_ISOLATED_LOCAL_CLOCK=true
Environment=GP0067_VER_HOST=10.67.60.10
Environment=GP0067_VER_PORT=8444
ExecStart=/opt/gp0067/venv/bin/python -m verifier.main
Restart=on-failure
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now gp0067-ver.service

echo "Waiting up to 20s for gp0067-ver.service on 10.67.60.10:8444..."
VER_READY=0
for _ in $(seq 1 20); do
  if curl -sf --max-time 2 -H "X-GP0067-Caller-Role: monitoring_readonly" http://10.67.60.10:8444/api/v1/verifier/health >/dev/null 2>&1; then
    VER_READY=1
    break
  fi
  sleep 1
done
if [[ "${VER_READY}" -ne 1 ]]; then
  echo "WARNING: gp0067-ver.service did not respond on 10.67.60.10:8444 within 20s"
  journalctl -u gp0067-ver.service -n 30 --no-pager || true
fi

echo "[6/6] Unmounting ISO..."
umount "${MNT}" || true
systemctl --no-pager -n 10 status gp0067-ver.service || true
echo "DONE: VER-01 C09 deployed offline. Run: sudo bash ${APP_DIR}/deploy/preflight_ev01_2.sh --role ver01"
