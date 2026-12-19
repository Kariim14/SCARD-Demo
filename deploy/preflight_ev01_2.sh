#!/usr/bin/env bash
set -euo pipefail

# GP-0067 EV-01.2 Five-Step Isolation & Boundary Preflight (gw01 | ver01 | ws01)
ROLE=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --role)
      ROLE="${2:-}"
      shift 2
      ;;
    *)
      echo "Usage: $0 --role <gw01|ver01|ws01>" >&2
      exit 2
      ;;
  esac
done

if [[ "${ROLE}" != "gw01" && "${ROLE}" != "ver01" && "${ROLE}" != "ws01" ]]; then
  echo "ERROR: --role must be one of gw01, ver01, ws01" >&2
  exit 2
fi

FAIL=0
pass() { echo "[PASS] $*"; }
fail() { echo "[FAIL] $*" >&2; FAIL=1; }

echo "=== GP-0067 EV-01.2 Preflight (role=${ROLE}) ==="

# Step 1: NFR-01 zero default route, IPv6 disabled, 8.8.8.8 unreachable
echo "--- Step 1: NFR-01 isolation ---"
if ip route show default | grep -q .; then
  fail "Default route detected: $(ip route show default)"
else
  pass "No default route present"
fi
IPV6_OFF="$(cat /proc/sys/net/ipv6/conf/all/disable_ipv6 2>/dev/null || echo 0)"
if [[ "${IPV6_OFF}" == "1" ]]; then
  pass "IPv6 disabled"
else
  fail "IPv6 is NOT disabled (disable_ipv6=${IPV6_OFF})"
fi
if ping -c 1 -W 1 8.8.8.8 >/dev/null 2>&1; then
  fail "8.8.8.8 is reachable (NFR-01 violation!)"
else
  pass "8.8.8.8 unreachable"
fi

# Step 2: Static IP check (zero 10.0.2.* NAT addresses)
echo "--- Step 2: Interfaces & static IPs ---"
ip -br addr
if ip -br addr | grep -q "10\.0\.2\."; then
  fail "NAT address 10.0.2.* detected!"
else
  pass "Zero NAT 10.0.2.* addresses"
fi

# Step 3: Role-specific firewall / containment ordering
echo "--- Step 3: Firewall / policy check ---"
if [[ "${ROLE}" == "gw01" ]]; then
  RULESET="$(nft list table inet filter 2>/dev/null || true)"
  if echo "${RULESET}" | grep -q "chain input" && echo "${RULESET}" | grep -q "policy drop;"; then
    pass "GW-01 inet filter has default DROP policy"
  else
    fail "GW-01 default DROP policy missing"
  fi
  FWD_JUMP_LINE="$(echo "${RULESET}" | grep -n "jump gp0067_containment" | head -n1 | cut -d: -f1 || true)"
  EST_LINE="$(echo "${RULESET}" | grep -n "ct state established,related accept" | tail -n1 | cut -d: -f1 || true)"
  if [[ -n "${FWD_JUMP_LINE}" && -n "${EST_LINE}" && "${FWD_JUMP_LINE}" -lt "${EST_LINE}" ]]; then
    pass "jump gp0067_containment (line ${FWD_JUMP_LINE}) precedes stateful accept (line ${EST_LINE})"
  else
    fail "Containment jump ordering invalid (jump=${FWD_JUMP_LINE}, est=${EST_LINE})"
  fi
else
  pass "Non-gateway role (${ROLE}); firewall ordering check on GW-01 only"
fi

# Step 4: Trust-boundary HTTP checks
echo "--- Step 4: Trust-boundary probes ---"
if [[ "${ROLE}" == "ver01" ]]; then
  RB_CODE="$(curl -s -o /dev/null -w "%{http_code}" --max-time 3 -H "X-GP0067-Caller-Role: verifier_readonly" http://10.67.60.1:8443/api/v1/gateway/ruleset/readback || echo 000)"
  if [[ "${RB_CODE}" == "200" ]]; then
    pass "VER-01 read-only readback returned HTTP 200"
  else
    fail "VER-01 readback failed (HTTP ${RB_CODE})"
  fi
  WR_CODE="$(curl -s -o /dev/null -w "%{http_code}" --max-time 3 -X POST -H "X-GP0067-Caller-Role: verifier_readonly" -H "Content-Type: application/json" -d '{}' http://10.67.60.1:8443/api/v1/gateway/actions/execute || echo 000)"
  if [[ "${WR_CODE}" == "403" ]]; then
    pass "VER-01 write attempt to GW-01 denied with HTTP 403"
  else
    fail "VER-01 write attempt did NOT return 403 (HTTP ${WR_CODE})"
  fi
elif [[ "${ROLE}" == "ws01" ]]; then
  if nc -z -w 2 10.67.20.1 8443 >/dev/null 2>&1; then
    fail "WS-01 can reach GW-01 C08 API 10.67.20.1:8443!"
  else
    pass "WS-01 blocked from GW-01 C08 API (10.67.20.1:8443)"
  fi
  if nc -z -w 2 10.67.60.10 8444 >/dev/null 2>&1; then
    fail "WS-01 can reach VER-01 C09 API 10.67.60.10:8444!"
  else
    pass "WS-01 blocked from VER-01 C09 API (10.67.60.10:8444)"
  fi
else
  LOCAL_CODE="$(curl -s -o /dev/null -w "%{http_code}" --max-time 3 -H "X-GP0067-Caller-Role: verifier_readonly" http://127.0.0.1:8443/api/v1/gateway/ruleset/readback || echo 000)"
  if [[ "${LOCAL_CODE}" == "200" ]]; then
    pass "GW-01 local C08 service responds HTTP 200 on readback"
  else
    fail "GW-01 local C08 readback failed (HTTP ${LOCAL_CODE})"
  fi
fi

# Step 5: Guest resources, chrony & verifier health
echo "--- Step 5: Resources, chrony & health ---"
free -m
df -h /
chronyc tracking 2>/dev/null || echo "chronyc tracking unavailable (isolated local VM)"
if [[ "${ROLE}" == "ver01" ]]; then
  curl -s -i --max-time 3 -H "X-GP0067-Caller-Role: monitoring_readonly" http://10.67.60.10:8444/api/v1/verifier/health | head -n 20 || true
fi

if [[ "${FAIL}" -ne 0 ]]; then
  echo "=== EV-01.2 PREFLIGHT FAILED ===" >&2
  exit 1
fi
echo "=== EV-01.2 PREFLIGHT PASSED (role=${ROLE}) ==="
