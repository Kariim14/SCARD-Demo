"""Local M07 VER-01 driver (runs INSIDE VER-01 via /opt/gp0067/venv/bin/python).

Discovers the applied GW-01 A2 rule via read-only GET /api/v1/gateway/ruleset/readback,
submits a C09 verification job (sustained_window_seconds=10, poll_interval_seconds=1),
waits for finalization, verifies VER-01 Ed25519 source_attestation over all cycles and
the final result, and prints sanitized JSON between ===M07_VER_JSON_START=== / END.
"""

from __future__ import annotations

import base64
from datetime import datetime, timezone
import json
from pathlib import Path
import sys
import time
import urllib.error
import urllib.request

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from contracts.canonical import format_utc_ms, verify_ed25519_jcs_envelope

GW_URL = "http://10.67.60.1:8443"
VER_URL = "http://10.67.60.10:8444"
RUN_ID = "run-m07-local-001"
ACTION_ID = "act-m07-allow-a2"
ATTEMPT_ID = "att-001"
TAG = f"gp0067:{RUN_ID}:{ACTION_ID}:{ATTEMPT_ID}"
VER_SOURCE_PUB_PATH = Path("/etc/gp0067/ver01_source_pub.json")


def _http_req(
    method: str,
    url: str,
    *,
    body: bytes | None = None,
    role: str = "cs_integration_layer",
) -> tuple[int, dict]:
    req = urllib.request.Request(url, data=body, method=method)
    req.add_header("X-GP0067-Caller-Role", role)
    if body is not None:
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as err:
        raw = err.read().decode("utf-8", errors="replace")
        try:
            return err.code, json.loads(raw)
        except ValueError:
            return err.code, {"raw": raw}
    except (urllib.error.URLError, TimeoutError, OSError) as err:
        return 0, {"error": str(err)}


def _load_ver_source_pub() -> Ed25519PublicKey:
    pub_info = json.loads(VER_SOURCE_PUB_PATH.read_text(encoding="utf-8"))
    b64 = pub_info["public_key_b64url"] if "public_key_b64url" in pub_info else next(iter(pub_info.values()))["public_key_b64url"]
    padded = b64 + ("=" * ((4 - len(b64) % 4) % 4))
    return Ed25519PublicKey.from_public_bytes(base64.urlsafe_b64decode(padded.encode("ascii")))


def main() -> None:
    exec_id = sys.argv[1] if len(sys.argv) > 1 and sys.argv[1] else "exec-m07-discovered"

    # 1. Read-only GW-01 readback (independent of any write privilege)
    rb_code, rb_body = _http_req("GET", f"{GW_URL}/api/v1/gateway/ruleset/readback", role="verifier_readonly")
    if rb_code != 200:
        raise RuntimeError(f"GW-01 readback failed: HTTP {rb_code} {rb_body}")
    matched = next((r for r in rb_body.get("active_rules", []) if r.get("comment_tag") == TAG), None)
    if matched is None:
        raise RuntimeError(f"Expected rule tag {TAG!r} missing from GW-01 readback: {rb_body}")

    # 2. Check verifier health (200 required)
    h_code, h_body = _http_req("GET", f"{VER_URL}/api/v1/verifier/health", role="monitoring_readonly")
    if h_code != 200:
        raise RuntimeError(f"VER-01 health not healthy: HTTP {h_code} {h_body}")

    # 3. Submit independent verification job
    # Note: In local M07, VER-01's TCP probe originates from 10.67.60.10 (if-verification),
    # which is also dropped by GW-01 default-DROP policy on 10.67.30.10:8080; the true
    # WS-01 -> APP-01:8080 pre/post data-plane drop is proven separately by WS-01 + nft counter.
    trigger = {
        "schema_version": "1.0",
        "job_id": "vjob-m07-local-001",
        "run_id": RUN_ID,
        "action_id": ACTION_ID,
        "attempt_id": ATTEMPT_ID,
        "action_type": "A2_block_flow",
        "target_asset_id": "WS-01",
        "triggered_by": "m07-local-demo-driver",
        "triggered_at_utc": format_utc_ms(datetime.now(timezone.utc)),
        "execution_reference": {
            "execution_id": exec_id,
            "actuator_status": "accepted_applied",
            "nft_table_and_chain": matched["nft_table_and_chain"],
            "nft_interface": matched["nft_interface"],
            "nft_rule_handle": str(matched["nft_rule_handle"]),
            "nft_policy_version": rb_body.get("nft_policy_version", "v1.3"),
        },
        "expected_scope": {
            "source_ip": "10.67.20.20",
            "dest_ip": "10.67.30.10",
            "protocol": "tcp",
            "dest_port": 8080,
            "expected_verdict": "drop",
        },
        "applicable_checks": {
            "control_plane_readback": True,
            "data_plane_negative_probe": True,
            "application_positive_check": True,
        },
        "sustained_window_seconds": 10,
        "poll_interval_seconds": 1,
        "verification_timeout_seconds": 60,
        "freshness_max_age_ms": 5000,
    }
    sub_code, sub_body = _http_req(
        "POST",
        f"{VER_URL}/api/v1/verifier/jobs",
        body=json.dumps(trigger).encode("utf-8"),
        role="cs_integration_layer",
    )
    if sub_code != 202:
        raise RuntimeError(f"VER-01 job submit failed: HTTP {sub_code} {sub_body}")

    # 4. Poll until finalized
    deadline = time.monotonic() + 55.0
    final_status: dict | None = None
    while time.monotonic() < deadline:
        st_code, st_body = _http_req(
            "GET",
            f"{VER_URL}/api/v1/verifier/jobs/{RUN_ID}/{ACTION_ID}/{ATTEMPT_ID}",
            role="cs_integration_layer",
        )
        if st_code == 0:
            time.sleep(1.0)
            continue
        if st_code != 200:
            raise RuntimeError(f"VER-01 status poll failed: HTTP {st_code} {st_body}")
        if st_body.get("status") == "finalized":
            final_status = st_body
            break
        time.sleep(1.0)
    if final_status is None:
        raise RuntimeError("VER-01 job did not finalize within 55s")

    # 5. Fetch cycles & verify VER-01 Ed25519 source_attestation chain
    c_code, c_body = _http_req(
        "GET",
        f"{VER_URL}/api/v1/verifier/jobs/{RUN_ID}/{ACTION_ID}/{ATTEMPT_ID}/cycles",
        role="cs_integration_layer",
    )
    if c_code != 200:
        raise RuntimeError(f"VER-01 cycles fetch failed: HTTP {c_code} {c_body}")

    ver_pub = _load_ver_source_pub()
    cycles = c_body["cycles"]
    for cyc in cycles:
        verify_ed25519_jcs_envelope(cyc, ver_pub, "source_attestation")
    final_res = c_body["final_result"]
    if final_res is None:
        raise RuntimeError("VER-01 final_result is null after finalization")
    verify_ed25519_jcs_envelope(final_res, ver_pub, "source_attestation")

    out = {
        "classification": "local_laptop_f2_prototype_not_formal_d09",
        "health": h_body,
        "gw_readback_handle": str(matched["nft_rule_handle"]),
        "cycles_count": len(cycles),
        "first_cycle_id": cycles[0]["cycle_id"] if cycles else None,
        "last_cycle_id": cycles[-1]["cycle_id"] if cycles else None,
        "all_cycle_signatures_verified": True,
        "final_result_signature_verified": True,
        "verification_id": final_res["verification_id"],
        "final_classification": final_res["final_classification"],
        "verdict_reason_code": final_res["verdict_reason_code"],
        "sustained_window_passed": final_res["sustained_window_passed"],
        "sustained_window_required_seconds": final_res["sustained_window_required_seconds"],
        "sustained_window_elapsed_seconds": final_status.get("current_streak_elapsed_seconds"),
        "cycles_evaluated": final_res["cycles_evaluated"],
        "first_pass_timestamp_utc": final_res["first_pass_timestamp_utc"],
        "sustained_window_completed_at_utc": final_res["sustained_window_completed_at_utc"],
        "verified_at": final_res["verified_at"],
        "control_plane_readback_status": final_res["postcondition_status"]["control_plane_readback"],
        "data_plane_negative_probe_status": final_res["postcondition_status"]["data_plane_negative_probe"],
        "application_positive_check_status": final_res["postcondition_status"]["application_positive_check"],
        "verifier_sensor_health_status": final_res["postcondition_status"]["verifier_sensor_health"],
        "ver01_source_key_id": final_res["source_attestation"]["source_key_id"],
        "probe_source_scope_limitation": (
            "VER-01 data-plane TCP probe originates from 10.67.60.10 (if-verification), "
            "blocked by GW-01 default-DROP on :8080. True WS-01 (10.67.20.20) -> APP-01:8080 "
            "pre/post drop is proven separately by WS-01 curl probes and GW-01 nftables drop counter."
        ),
    }
    print("===M07_VER_JSON_START===", flush=True)
    print(json.dumps(out, separators=(",", ":")), flush=True)
    print("===M07_VER_JSON_END===", flush=True)


if __name__ == "__main__":
    main()
