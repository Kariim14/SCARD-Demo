#!/usr/bin/env bash
set -uo pipefail

MODE="${1:-prep}"
if [[ "${MODE}" == "prep" ]]; then
  LOG_MARKER="GW01_LIVE_PREP"
else
  LOG_MARKER="GW01_LIVE_TRUST"
fi
exec > >(tee /dev/ttyS0) 2>&1
trap 'rc=$?; if [[ "$rc" -ne 0 ]]; then echo "===GP0067_RESULT:${LOG_MARKER}:FAIL:${rc}==="; fi' EXIT
set -e

MNT=/mnt/gp0067_proto
APP_DIR=/opt/gp0067/app
ETC_DIR=/etc/gp0067
DROPIN_DIR=/etc/systemd/system/gp0067-gw.service.d
DROPIN_PATH="${DROPIN_DIR}/live5vm.conf"
TRUST_PATH="${ETC_DIR}/trust_bundle_live5vm.json"
DB_PATH="/var/lib/gp0067-gw/live5vm_demo.db"

if [[ "${MODE}" == "prep" ]]; then
  mkdir -p "${MNT}"
  if ! mountpoint -q "${MNT}"; then
    mount -o ro /dev/sr0 "${MNT}"
  fi
  echo "[GW-01] Syncing prototype code from ISO..."
  cp -r "${MNT}/contracts" "${MNT}/gateway" "${MNT}/verifier" "${MNT}/deploy" "${APP_DIR}/"
  chmod -R a+rX "${APP_DIR}"

  echo "[GW-01] Adding scoped live 5-VM baseline forward rules (AFTER ct state established,related accept)..."
  add_rule_if_missing() {
    local tag="$1"
    shift
    if ! nft list chain inet filter forward | grep -q "${tag}"; then
      nft add rule inet filter forward "$@" comment "\"${tag}\""
    fi
  }
  add_rule_if_missing "live5vm-baseline-ws-app-22" iifname "if-client" ip saddr 10.67.20.20 ip daddr 10.67.30.10 tcp dport 22 accept
  add_rule_if_missing "live5vm-baseline-ws-app-8080" iifname "if-client" ip saddr 10.67.20.20 ip daddr 10.67.30.10 tcp dport 8080 accept
  add_rule_if_missing "live5vm-ctrl-to-ver" iifname "if-management" ip saddr 10.67.50.10 ip daddr 10.67.60.10 tcp dport 8444 accept
  add_rule_if_missing "live5vm-ver-to-app-health" iifname "if-verification" ip saddr 10.67.60.10 ip daddr 10.67.30.10 tcp dport 8081 accept
  add_rule_if_missing "live5vm-ctrl-to-ws-probe" iifname "if-management" ip saddr 10.67.50.10 ip daddr 10.67.20.20 tcp dport 8090 accept

  echo "===PUBKEY_GW01_START==="
  cat "${ETC_DIR}/gw01_source_pub.json"
  echo "===PUBKEY_GW01_END==="
  echo "===GP0067_RESULT:GW01_LIVE_PREP:PASS==="

elif [[ "${MODE}" == "apply_trust" ]]; then
  B64_BUNDLE="${2:-}"
  if [[ -z "${B64_BUNDLE}" ]]; then
    echo "ERROR: Missing base64 C07 public trust bundle argument" >&2
    exit 2
  fi
  echo "${B64_BUNDLE}" | base64 -d > "${TRUST_PATH}"
  chmod 644 "${TRUST_PATH}"
  python3 -m json.tool "${TRUST_PATH}" >/dev/null

  echo "[GW-01] Flushing containment chain and resetting live5vm SQLite ledger..."
  nft flush chain inet filter gp0067_containment
  rm -f "${DB_PATH}" "${DB_PATH}-wal" "${DB_PATH}-shm"

  mkdir -p "${DROPIN_DIR}"
  cat <<EOF > "${DROPIN_PATH}"
[Service]
Environment=GP0067_GW_TRUST_DOMAIN=gp0067-test-enforcement
Environment=GP0067_GW_TRUST_BUNDLE_PATH=${TRUST_PATH}
Environment=GP0067_GW_DB_PATH=${DB_PATH}
EOF
  systemctl daemon-reload
  systemctl restart gp0067-gw.service

  READY=0
  for _ in $(seq 1 20); do
    if curl -sf --max-time 2 -H "X-GP0067-Caller-Role: verifier_readonly" http://10.67.50.1:8443/api/v1/gateway/ruleset/readback >/dev/null 2>&1; then
      READY=1
      break
    fi
    sleep 1
  done
  if [[ "${READY}" -ne 1 ]]; then
    journalctl -u gp0067-gw.service -n 25 --no-pager || true
    exit 3
  fi
  echo "[GW-01] C08 healthy on 10.67.50.1:8443 with trust_domain=gp0067-test-enforcement"
  echo "===GP0067_RESULT:GW01_LIVE_TRUST:PASS==="
else
  echo "Usage: $0 <prep|apply_trust b64_json>" >&2
  exit 1
fi
