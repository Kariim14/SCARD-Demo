#!/usr/bin/env bash
set -uo pipefail

LOG_MARKER="WS01_LIVE"
exec > >(tee /dev/ttyS0) 2>&1
trap 'rc=$?; if [[ "$rc" -ne 0 ]]; then echo "===GP0067_RESULT:${LOG_MARKER}:FAIL:${rc}==="; fi' EXIT
set -e

MNT=/mnt/gp0067_proto

if ! ip -4 addr show | grep -q "10\.67\.20\.20/" || ! ip -4 route show 10.67.0.0/16 | grep -q "10\.67\.20\.1" || [[ "$(cat /proc/sys/net/ipv6/conf/all/disable_ipv6 2>/dev/null || echo 0)" != "1" ]]; then
  echo "[WS-01] Self-healing static IP 10.67.20.20/24 via 10.67.20.1..."
  if [[ -f /opt/gp0067_prep/05_guest_set_static_ip.sh ]]; then
    bash /opt/gp0067_prep/05_guest_set_static_ip.sh WS-01 10.67.20.20/24 10.67.20.1
  else
    NIC="$(ip -o link show | awk -F': ' '$2 != "lo" {print $2; exit}')"
    if [[ -z "${NIC}" ]]; then
      echo "ERROR: Could not detect non-loopback NIC on WS-01" >&2
      exit 2
    fi
    ip link set "${NIC}" up
    ip addr replace 10.67.20.20/24 dev "${NIC}"
    ip route replace 10.67.0.0/16 via 10.67.20.1 dev "${NIC}"
  fi
  sysctl -w net.ipv6.conf.all.disable_ipv6=1 net.ipv6.conf.default.disable_ipv6=1 >/dev/null || true
fi

echo "[WS-01] Checking GW-01 (10.67.20.1) reachability..."
ping -c 2 -W 2 10.67.20.1

mkdir -p "${MNT}"
if ! mountpoint -q "${MNT}"; then
  mount -o ro /dev/sr0 "${MNT}"
fi

cp "${MNT}/deploy/live5vm_ws01_probe.py" /tmp/live5vm_ws01_probe.py
pkill -f live5vm_ws01_probe.py || true
sleep 0.5
nohup python3 /tmp/live5vm_ws01_probe.py >/tmp/ws01_probe.log 2>&1 < /dev/null &
sleep 1

READY=0
for _ in $(seq 1 15); do
  if curl -sf --max-time 2 http://10.67.20.20:8090/health >/dev/null 2>&1; then
    READY=1
    break
  fi
  sleep 1
done
if [[ "${READY}" -ne 1 ]]; then
  cat /tmp/ws01_probe.log || true
  exit 3
fi

echo "[WS-01] Probe agent healthy on 10.67.20.20:8090"
echo "===GP0067_RESULT:WS01_LIVE:PASS==="
