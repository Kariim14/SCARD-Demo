#!/usr/bin/env bash
set -uo pipefail

PHASE="${1:-pre}"
if [[ "${PHASE}" == "pre" ]]; then
  LOG_MARKER="WS01_PRE"
else
  LOG_MARKER="WS01_POST"
fi
exec > >(tee /dev/ttyS0) 2>&1
trap 'rc=$?; if [[ "$rc" -ne 0 ]]; then echo "===GP0067_RESULT:${LOG_MARKER}:FAIL:${rc}==="; fi' EXIT
set -e

if [[ "${PHASE}" == "pre" ]]; then
  if ! ip -4 addr show | grep -q "10\.67\.20\.20/" || [[ "$(cat /proc/sys/net/ipv6/conf/all/disable_ipv6 2>/dev/null || echo 0)" != "1" ]]; then
    echo "[WS-01] Self-healing static IP 10.67.20.20/24 via 10.67.20.1..."
    bash /opt/gp0067_prep/05_guest_set_static_ip.sh WS-01 10.67.20.20/24 10.67.20.1
    sysctl -w net.ipv6.conf.all.disable_ipv6=1 net.ipv6.conf.default.disable_ipv6=1 >/dev/null || true
  fi
  test -z "$(ip route show default)"
  test "$(cat /proc/sys/net/ipv6/conf/all/disable_ipv6)" = "1"
  if ping -c 1 -W 1 8.8.8.8 >/dev/null 2>&1; then
    echo "ERROR: 8.8.8.8 reachable (NFR-01 violation)"
    exit 2
  fi
  echo "[WS-01 PRE] Probing http://10.67.30.10:8080/ BEFORE A2_block_flow..."
  OUT="$(curl -sf --max-time 3 http://10.67.30.10:8080/)"
  echo "[WS-01 PRE] RESPONSE: ${OUT}"
  echo "===GP0067_RESULT:WS01_PRE:PASS==="
elif [[ "${PHASE}" == "post" ]]; then
  echo "[WS-01 POST] Probing http://10.67.30.10:8080/ AFTER A2_block_flow (expect timeout/drop)..."
  set +e
  curl -sS --max-time 3 http://10.67.30.10:8080/
  RC=$?
  set -e
  echo "[WS-01 POST] curl exit code: ${RC}"
  if [[ "${RC}" -eq 0 ]]; then
    echo "ERROR: Traffic still reached APP-01:8080 after A2_block_flow!"
    exit 4
  fi
  echo "===GP0067_RESULT:WS01_POST:PASS==="
else
  echo "Usage: $0 <pre|post>"
  exit 1
fi
