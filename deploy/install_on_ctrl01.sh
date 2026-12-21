#!/usr/bin/env bash
set -uo pipefail

MODE="${1:-setup}"
if [[ "${MODE}" == "setup" ]]; then
  LOG_MARKER="CTRL01_SETUP"
else
  LOG_MARKER="CTRL01_START"
fi
exec > >(tee /dev/ttyS0) 2>&1
trap 'rc=$?; if [[ "$rc" -ne 0 ]]; then echo "===GP0067_RESULT:${LOG_MARKER}:FAIL:${rc}==="; fi' EXIT
set -e

MNT=/mnt/gp0067_ctrl
APP_DIR=/opt/gp0067/app
VENV_DIR=/opt/gp0067/venv
PG_DIR=/opt/gp0067/pg17
KEY_DIR=/etc/gp0067/c07_keys
ETC_DIR=/etc/gp0067
DATA_DIR=/var/lib/gp0067-ctrl

if [[ -d /opt/gp0067_prep/wheelhouse/wheels ]]; then
  WHL_BASE=/opt/gp0067_prep/wheelhouse/wheels
else
  WHL_BASE=/opt/gp0067_prep/wheelhouse
fi

ensure_ctrl01_network() {
  echo "[CTRL-01] Ensuring sysctl isolation (ip_forward=0, IPv6 disabled)..."
  cat <<'EOF' > /etc/sysctl.d/99-gp0067-ctrl01.conf
net.ipv4.ip_forward = 0
net.ipv6.conf.all.forwarding = 0
net.ipv6.conf.all.disable_ipv6 = 1
net.ipv6.conf.default.disable_ipv6 = 1
EOF
  sysctl --system >/dev/null || true

  MGMT_IF=""
  for path in /sys/class/net/*; do
    if [[ "$(cat "${path}/address" 2>/dev/null || true)" == "02:67:00:00:05:10" ]]; then
      MGMT_IF="$(basename "${path}")"
      break
    fi
  done
  if [[ -z "${MGMT_IF}" ]]; then
    echo "ERROR: Could not find management intnet interface with MAC 02:67:00:00:05:10" >&2
    ip link show >&2
    exit 1
  fi
  echo "[CTRL-01] Ensuring management intnet (${MGMT_IF}): 10.67.50.10/24 + route 10.67.0.0/16 via 10.67.50.1..."
  ip link set "${MGMT_IF}" up
  ip addr replace 10.67.50.10/24 dev "${MGMT_IF}"
  ip route replace 10.67.0.0/16 via 10.67.50.1 dev "${MGMT_IF}"
  ip -4 addr show "${MGMT_IF}" | grep "10.67.50.10"
  ip -4 route show 10.67.0.0/16 | grep "10.67.50.1"

  HOSTONLY_IF=""
  for path in /sys/class/net/*; do
    if [[ "$(cat "${path}/address" 2>/dev/null || true)" == "02:67:00:00:50:90" ]]; then
      HOSTONLY_IF="$(basename "${path}")"
      break
    fi
  done
  if [[ -z "${HOSTONLY_IF}" ]]; then
    echo "ERROR: Could not find Host-Only interface with MAC 02:67:00:00:50:90" >&2
    ip link show >&2
    exit 1
  fi
  echo "[CTRL-01] Ensuring Host-Only UI interface (${HOSTONLY_IF}): 10.10.90.50/24 (zero default route)..."
  rm -f /etc/netplan/60-gp0067-ctrl01-hostonly.yaml
  ip link set "${HOSTONLY_IF}" up
  ip addr replace 10.10.90.50/24 dev "${HOSTONLY_IF}"
  ip -4 addr show "${HOSTONLY_IF}" | grep "10.10.90.50"
}

if [[ "${MODE}" == "setup" ]]; then
  ensure_ctrl01_network

  echo "[CTRL-01] Mounting bundle ISO from /dev/sr0..."
  mkdir -p "${MNT}"
  if ! mountpoint -q "${MNT}"; then
    mount -o ro /dev/sr0 "${MNT}"
  fi

  echo "[CTRL-01] Extracting portable Linux PostgreSQL 17.12..."
  rm -rf "${PG_DIR}"
  mkdir -p "${PG_DIR}"
  tar -xzf "${MNT}/pg17_linux_amd64.tar.gz" -C "${PG_DIR}"
  chown -R gp0067:gp0067 "${PG_DIR}"
  "${PG_DIR}/bin/postgres" --version

  echo "[CTRL-01] Copying application code to ${APP_DIR}..."
  rm -rf "${APP_DIR}"
  mkdir -p "${APP_DIR}" "${DATA_DIR}" "${KEY_DIR}"
  for d in contracts governor gateway verifier scard_cs config tests scripts deploy; do
    cp -r "${MNT}/${d}" "${APP_DIR}/"
  done
  cp "${MNT}/pyproject.toml" "${APP_DIR}/"
  chown -R gp0067:gp0067 "${APP_DIR}" "${DATA_DIR}" "${KEY_DIR}"
  chmod 700 "${KEY_DIR}"

  echo "[CTRL-01] Creating offline Python venv..."
  if [[ ! -d "${VENV_DIR}" ]]; then
    python3 -m venv "${VENV_DIR}"
  fi
  "${VENV_DIR}/bin/pip" install --no-index --only-binary=:all: --no-input --disable-pip-version-check \
    --find-links="${WHL_BASE}" --find-links="${MNT}/wheels" \
    fastapi==0.168.3 uvicorn==0.58.0 pydantic==2.14.4 pydantic-settings==2.16.4 \
    httpx==0.29.0 httpx2==2.18.1 cryptography==51.0.1 PyYAML==6.0.5 \
    psycopg==3.3.10 psycopg-binary==3.3.10 rfc8785==0.1.4
  chown -R gp0067:gp0067 "${VENV_DIR}"

  echo "[CTRL-01] Generating isolated C07 Ed25519 keys (private keys stay on CTRL-01 ONLY)..."
  "${VENV_DIR}/bin/python" - <<'PYEOF'
import base64, json, os
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, PublicFormat

key_dir = Path("/etc/gp0067/c07_keys")
trust_domain = "gp0067-test-enforcement"
specs = [
    ("policy", "test-policy-key-01", "policy-admin", "policy_bundle"),
    ("grant", "test-c07-grant-key-01", "C07", "execution_authorization"),
    ("release", "test-c07-release-key-01", "C07", "restriction_release"),
    ("revocation", "test-c07-revocation-key-01", "C07", "authorization_revocation"),
    ("cs_approval", "test-cs-approval-key-01", "CS", "human_approval"),
    ("audit", "test-c07-audit-key-01", "C07", "source_evidence"),
    ("checkpoint", "test-c07-checkpoint-key-01", "C07", "source_checkpoint"),
]
bundle = {}
for fname, kid, issuer, purpose in specs:
    priv = Ed25519PrivateKey.generate()
    p = key_dir / f"{fname}.pem"
    p.write_bytes(priv.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()))
    os.chmod(p, 0o600)
    raw_pub = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    bundle[kid] = {
        "issuer": issuer,
        "purpose": purpose,
        "algorithm": "Ed25519",
        "trust_domain": trust_domain,
        "public_key_b64url": base64.urlsafe_b64encode(raw_pub).rstrip(b"=").decode("ascii"),
    }
Path("/etc/gp0067/c07_public_trust_bundle.json").write_text(json.dumps(bundle, indent=2) + "\n", encoding="utf-8")
PYEOF
  chown -R gp0067:gp0067 "${KEY_DIR}"
  chmod 644 "${ETC_DIR}/c07_public_trust_bundle.json"

  echo "===PUBKEY_C07_START==="
  cat "${ETC_DIR}/c07_public_trust_bundle.json"
  echo "===PUBKEY_C07_END==="
  echo "===GP0067_RESULT:CTRL01_SETUP:PASS==="

elif [[ "${MODE}" == "start" ]]; then
  B64_GW="${2:-}"
  B64_VER="${3:-}"
  if [[ -z "${B64_GW}" || -z "${B64_VER}" ]]; then
    echo "ERROR: Usage: $0 start <b64_gw_pub> <b64_ver_pub>" >&2
    exit 2
  fi
  echo "${B64_GW}" | base64 -d > "${ETC_DIR}/gw01_source_pub.json"
  echo "${B64_VER}" | base64 -d > "${ETC_DIR}/ver01_source_pub.json"
  chmod 644 "${ETC_DIR}/gw01_source_pub.json" "${ETC_DIR}/ver01_source_pub.json"
  python3 -m json.tool "${ETC_DIR}/gw01_source_pub.json" >/dev/null
  python3 -m json.tool "${ETC_DIR}/ver01_source_pub.json" >/dev/null

  ensure_ctrl01_network

  mkdir -p "${DATA_DIR}"
  chown -R gp0067:gp0067 "${DATA_DIR}" "${KEY_DIR}"

  cat <<'EOF' > /etc/systemd/system/gp0067-cs-live5vm.service
[Unit]
Description=GP-0067 CTRL-01 Live 5-VM Control Server (CS + C07 + PG 17.12)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=gp0067
Group=gp0067
WorkingDirectory=/opt/gp0067/app
Environment=PYTHONPATH=/opt/gp0067/app
Environment=GP0067_CTRL_PG_BIN=/opt/gp0067/pg17/bin
Environment=GP0067_CTRL_PG_LIB=/opt/gp0067/pg17/lib
Environment=GP0067_CTRL_PG_DATA=/var/lib/gp0067-ctrl/pgdata
Environment=GP0067_CTRL_C07_KEY_DIR=/etc/gp0067/c07_keys
Environment=GP0067_CTRL_GW_PUB=/etc/gp0067/gw01_source_pub.json
Environment=GP0067_CTRL_VER_PUB=/etc/gp0067/ver01_source_pub.json
Environment=GP0067_CTRL_GW_URL=http://10.67.50.1:8443
Environment=GP0067_CTRL_VER_URL=http://10.67.60.10:8444
Environment=GP0067_CTRL_WS_PROBE_URL=http://10.67.20.20:8090
Environment=GP0067_CTRL_HOSTONLY_IP=10.10.90.50
Environment=GP0067_CTRL_HTTPS_PORT=8440
Environment=GP0067_CTRL_INTERNAL_PORT=8441
ExecStart=/opt/gp0067/venv/bin/python /opt/gp0067/app/scripts/run_ctrl01_live_lab.py
Restart=on-failure
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF

  systemctl daemon-reload
  systemctl enable gp0067-cs-live5vm.service
  systemctl restart gp0067-cs-live5vm.service

  READY=0
  for _ in $(seq 1 40); do
    if curl -sf --max-time 2 http://127.0.0.1:8441/demo/api/state >/dev/null 2>&1; then
      READY=1
      break
    fi
    sleep 1
  done
  if [[ "${READY}" -ne 1 ]]; then
    journalctl -u gp0067-cs-live5vm.service -n 40 --no-pager || true
    cat "${DATA_DIR}/postgres.log" 2>/dev/null || true
    exit 3
  fi

  ss -tln | grep 8440 || true
  echo "===GP0067_RESULT:CTRL01_START:PASS==="
else
  echo "Usage: $0 <setup|start b64_gw_pub b64_ver_pub>" >&2
  exit 1
fi
