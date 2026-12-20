#!/usr/bin/env bash
set -euo pipefail

# Offline install of GP-0067 C08 Trusted Gateway Adapter on GW-01.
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
DATA_DIR=/var/lib/gp0067-gw
ETC_DIR=/etc/gp0067
KEY_DIR=/etc/gp0067/keys

if ! ip -4 addr show | grep -q "10\.67\.60\.1/" || ! ip link show if-verification >/dev/null 2>&1 || ! nft list table inet filter >/dev/null 2>&1 || [[ "$(cat /proc/sys/net/ipv6/conf/all/disable_ipv6 2>/dev/null || echo 0)" != "1" ]]; then
  echo "[0/6] Baseline GW-01 network/nftables missing; applying /opt/gp0067_prep/04_gw01_configure_network_and_nft.sh..."
  bash /opt/gp0067_prep/04_gw01_configure_network_and_nft.sh
  if ! ip link show if-verification >/dev/null 2>&1; then
    echo "[0/6] Forcing udev net rename for enp* -> if-*..."
    for nic in /sys/class/net/enp*; do
      [[ -e "$nic" ]] && ip link set "$(basename "$nic")" down || true
    done
    udevadm trigger --subsystem-match=net --action=add || true
    udevadm settle || true
    netplan apply
    nft -f /etc/nftables.conf
  fi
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
cp -r "${MNT}/contracts" "${MNT}/gateway" "${MNT}/verifier" "${MNT}/governor" "${MNT}/config" "${MNT}/deploy" "${MNT}/pyproject.toml" "${APP_DIR}/"
chown -R root:root "${APP_DIR}"
chmod -R a+rX "${APP_DIR}"

echo "[3/6] Creating offline Python venv from ${WHL_DIR}..."
if [[ ! -d "${VENV_DIR}" ]]; then
  python3 -m venv "${VENV_DIR}"
fi
"${VENV_DIR}/bin/pip" install --no-index --only-binary=:all: --no-input --disable-pip-version-check --find-links="${WHL_DIR}" \
  fastapi==0.168.3 uvicorn==0.58.0 pydantic==2.14.4 pydantic-settings==2.16.4 \
  httpx==0.29.0 cryptography==51.0.1 PyYAML==6.0.5

echo "[4/6] Generating isolated GW-01 Ed25519 source key (if absent)..."
"${VENV_DIR}/bin/python" "${APP_DIR}/deploy/generate_local_lab_keys.py" \
  --key-id gw01-source-key-01 \
  --issuer GW-01 \
  --purpose source_evidence \
  --trust-domain gp0067-enforcement \
  --priv-out "${KEY_DIR}/gw01_source_ed25519.pem" \
  --pub-out "${ETC_DIR}/gw01_source_pub.json"

if [[ ! -f "${ETC_DIR}/trust_bundle.json" ]]; then
  # Provision empty bundle until Kareem's real C07 public bundle is loaded.
  # C08 fails closed on any execute/rollback request when bundle has no C07 key.
  echo '{}' > "${ETC_DIR}/trust_bundle.json"
  chmod 644 "${ETC_DIR}/trust_bundle.json"
fi

echo "[5/6] Installing systemd unit gp0067-gw.service..."
cat <<'EOF' > /etc/systemd/system/gp0067-gw.service
[Unit]
Description=GP-0067 C08 Trusted Gateway Adapter (GW-01)
After=network-online.target nftables.service
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=/opt/gp0067/app
Environment=PYTHONPATH=/opt/gp0067/app
Environment=GP0067_GW_DB_PATH=/var/lib/gp0067-gw/gateway.db
Environment=GP0067_GW_TRUST_BUNDLE_PATH=/etc/gp0067/trust_bundle.json
Environment=GP0067_GW_TRUST_DOMAIN=gp0067-enforcement
Environment=GP0067_GW_SOURCE_KEY_PATH=/etc/gp0067/keys/gw01_source_ed25519.pem
Environment=GP0067_GW_SOURCE_KEY_ID=gw01-source-key-01
Environment=GP0067_GW_EXECUTOR_MODE=nftables
Environment=GP0067_GW_NFT_POLICY_VERSION=v1.3
Environment=GP0067_GW_ALLOW_ISOLATED_LOCAL_CLOCK=true
Environment=GP0067_GW_HOST=0.0.0.0
Environment=GP0067_GW_PORT=8443
ExecStart=/opt/gp0067/venv/bin/python -m gateway.main
Restart=on-failure
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now gp0067-gw.service

echo "Waiting up to 20s for gp0067-gw.service on 127.0.0.1:8443..."
GW_READY=0
for _ in $(seq 1 20); do
  if curl -sf --max-time 2 -H "X-GP0067-Caller-Role: verifier_readonly" http://127.0.0.1:8443/api/v1/gateway/ruleset/readback >/dev/null 2>&1; then
    GW_READY=1
    break
  fi
  sleep 1
done
if [[ "${GW_READY}" -ne 1 ]]; then
  echo "WARNING: gp0067-gw.service did not respond on 127.0.0.1:8443 within 20s"
  journalctl -u gp0067-gw.service -n 30 --no-pager || true
fi

echo "[6/6] Unmounting ISO..."
umount "${MNT}" || true
systemctl --no-pager -n 10 status gp0067-gw.service || true
echo "DONE: GW-01 C08 deployed offline. Run: sudo bash ${APP_DIR}/deploy/preflight_ev01_2.sh --role gw01"
