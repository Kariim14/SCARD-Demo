#!/usr/bin/env bash
set -uo pipefail

LOG_MARKER="GW01_POST"
exec > >(tee /dev/ttyS0) 2>&1
trap 'rc=$?; if [[ "$rc" -ne 0 ]]; then echo "===GP0067_RESULT:${LOG_MARKER}:FAIL:${rc}==="; fi' EXIT
set -e

APP_DIR=/opt/gp0067/app
VENV_PY=/opt/gp0067/venv/bin/python

PYTHONPATH="${APP_DIR}" "${VENV_PY}" "${APP_DIR}/deploy/m07_gw01_driver.py" postcheck
echo "===GP0067_RESULT:GW01_POST:PASS==="
