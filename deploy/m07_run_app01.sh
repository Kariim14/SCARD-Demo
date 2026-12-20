#!/usr/bin/env bash
set -uo pipefail

LOG_MARKER="APP01"
exec > >(tee /dev/ttyS0) 2>&1
trap 'rc=$?; if [[ "$rc" -ne 0 ]]; then echo "===GP0067_RESULT:${LOG_MARKER}:FAIL:${rc}==="; fi' EXIT
set -e

MNT=/mnt/gp0067_proto
APP_DIR=/opt/gp0067/m07

if ! ip -4 addr show | grep -q "10\.67\.30\.10/" || [[ "$(cat /proc/sys/net/ipv6/conf/all/disable_ipv6 2>/dev/null || echo 0)" != "1" ]]; then
  echo "[APP-01] Self-healing static IP 10.67.30.10/24 via 10.67.30.1..."
  bash /opt/gp0067_prep/05_guest_set_static_ip.sh APP-01 10.67.30.10/24 10.67.30.1
  sysctl -w net.ipv6.conf.all.disable_ipv6=1 net.ipv6.conf.default.disable_ipv6=1 >/dev/null || true
fi

echo "[APP-01] Verifying NFR-01 isolation..."
DEF_RT="$(ip route show default)"
if [[ -n "${DEF_RT}" ]]; then
  echo "ERROR: Unexpected default route: ${DEF_RT}"
  exit 2
fi
IPV6_OFF="$(cat /proc/sys/net/ipv6/conf/all/disable_ipv6)"
if [[ "${IPV6_OFF}" != "1" ]]; then
  echo "ERROR: IPv6 not disabled (disable_ipv6=${IPV6_OFF})"
  exit 2
fi
if ping -c 1 -W 1 8.8.8.8 >/dev/null 2>&1; then
  echo "ERROR: 8.8.8.8 reachable (NFR-01 violation)"
  exit 2
fi
echo "[APP-01] Checking GW-01 (10.67.30.1) reachability..."
ping -c 2 -W 2 10.67.30.1

mkdir -p "${MNT}" "${APP_DIR}"
if ! mountpoint -q "${MNT}"; then
  mount -o ro /dev/sr0 "${MNT}"
fi
cp "${MNT}/deploy/m07_app01_server.py" "${APP_DIR}/m07_app01_server.py"

pkill -f m07_app01_server.py || true
nohup python3 "${APP_DIR}/m07_app01_server.py" >/tmp/m07_app01.log 2>&1 </dev/null &

for _ in $(seq 1 15); do
  if curl -sf --max-time 2 http://127.0.0.1:8080/ >/dev/null && curl -sf --max-time 2 http://127.0.0.1:8081/health >/dev/null; then
    echo "[APP-01] Listeners :8080 (target) and :8081 (health) ready."
    echo "===GP0067_RESULT:APP01:PASS==="
    exit 0
  fi
  sleep 1
done

cat /tmp/m07_app01.log || true
exit 3
