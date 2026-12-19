#!/usr/bin/env bash
set -uo pipefail

# Automated M06 wrapper executed inside VER-01.
# Streams output to both console and /dev/ttyS0 (host VirtualBox serial log file).

if [[ -c /dev/ttyS0 ]]; then
  exec > >(tee -a /dev/ttyS0) 2>&1
fi

echo "=== GP-0067 M06 AUTO-DEPLOY START (VER-01) ==="
if [[ "${EUID}" -ne 0 ]]; then
  echo "ERROR: Must run as root (sudo bash $0)"
  echo "===GP0067_RESULT:VER01:FAIL:1==="
  sync
  exit 1
fi

cp /mnt/deploy/install_on_ver01.sh /tmp/install_on_ver01.sh
chmod +x /tmp/install_on_ver01.sh
umount /mnt || true

bash /tmp/install_on_ver01.sh
RC_INST=$?
if [[ "${RC_INST}" -ne 0 ]]; then
  echo "install_on_ver01.sh FAILED with rc=${RC_INST}"
  echo "===GP0067_RESULT:VER01:FAIL:${RC_INST}==="
  sync
  exit "${RC_INST}"
fi

bash /opt/gp0067/app/deploy/preflight_ev01_2.sh --role ver01
RC_PRE=$?
if [[ "${RC_PRE}" -ne 0 ]]; then
  echo "preflight_ev01_2.sh (ver01) FAILED with rc=${RC_PRE}"
  echo "===GP0067_RESULT:VER01:FAIL:${RC_PRE}==="
  sync
  exit "${RC_PRE}"
fi

echo "===GP0067_RESULT:VER01:PASS==="
sync
exit 0
