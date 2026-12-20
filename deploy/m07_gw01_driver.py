"""Local M07 GW-01 driver (runs INSIDE GW-01 via /opt/gp0067/venv/bin/python).

Modes:
  prep      - Generate ephemeral local-demo C07 keys (in /tmp/m07_ephemeral_keys),
              configure temporary systemd drop-in for gp0067-gw.service using
              trust_domain='gp0067-local-demo' and /var/lib/gp0067-gw/m07_demo.db,
              restart service, and push a fresh signed RevocationSnapshot.
  execute   - Exercise EV-08.2 rejected branch (tampered sig -> HTTP 403, zero rows)
              and ONE authorized A2_block_flow grant (HTTP 201, accepted_applied,
              proof_of_containment=False, real nft_rule_handle, verified GW-01 sig).
  postcheck - Read live nftables drop counter + SQLite ledger summary, print sanitized
              JSON between ===M07_GW_JSON_START=== and ===M07_GW_JSON_END===, and
              wipe ephemeral private keys from /tmp/m07_ephemeral_keys.

Zero private keys, passwords, or raw DB files are emitted or exported.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import re
import shutil
import sqlite3
import subprocess
import sys
import time
import urllib.error
import urllib.request

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
    load_pem_private_key,
)

from contracts.canonical import (
    b64url_encode_unpadded,
    format_utc_ms,
    jcs_bytes,
    sha256_prefixed,
    sign_ed25519_jcs_envelope,
    verify_ed25519_jcs_envelope,
)
from contracts.models import GW_EXECUTE_TRANSPORT_FIELDS

TRUST_DOMAIN = "gp0067-local-demo"
RUN_ID = "run-m07-local-001"
REJECT_ACTION_ID = "act-m07-reject-001"
ALLOW_ACTION_ID = "act-m07-allow-a2"
ATTEMPT_ID = "att-001"
AUTHZ_ID = "00000000-0000-4000-8000-000000000701"
REJECT_AUTHZ_ID = "00000000-0000-4000-8000-000000000702"

KEY_DIR = Path("/tmp/m07_ephemeral_keys")
GRANT_KEY_PEM = KEY_DIR / "c07_grant_ed25519.pem"
REV_KEY_PEM = KEY_DIR / "c07_rev_ed25519.pem"
GRANT_KEY_ID = "c07-local-demo-grant-01"
REV_KEY_ID = "c07-local-demo-rev-01"
DEMO_BUNDLE_PATH = Path("/etc/gp0067/trust_bundle_m07_demo.json")
DEMO_DB_PATH = Path("/var/lib/gp0067-gw/m07_demo.db")
GW_SOURCE_PUB_PATH = Path("/etc/gp0067/gw01_source_pub.json")
RESULT_PATH = Path("/tmp/m07_gw_result.json")
DROPIN_DIR = Path("/etc/systemd/system/gp0067-gw.service.d")
DROPIN_PATH = DROPIN_DIR / "m07-local-demo.conf"
GW_BASE = "http://127.0.0.1:8443"


def _save_priv(path: Path, key: Ed25519PrivateKey) -> None:
    path.write_bytes(
        key.private_bytes(
            encoding=Encoding.PEM,
            format=PrivateFormat.PKCS8,
            encryption_algorithm=NoEncryption(),
        )
    )
    os.chmod(path, 0o600)


def _load_priv(path: Path) -> Ed25519PrivateKey:
    obj = load_pem_private_key(path.read_bytes(), password=None)
    assert isinstance(obj, Ed25519PrivateKey)
    return obj


def _http_req(
    method: str,
    url: str,
    *,
    body: bytes | None = None,
    role: str = "cs_integration_executor",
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


def _make_signed_revocation(rev_priv: Ed25519PrivateKey, sequence: int = 1) -> bytes:
    now_str = format_utc_ms(datetime.now(timezone.utc))
    payload = {
        "schema_version": "1.0",
        "record_type": "RevocationSnapshot",
        "purpose": "authorization_revocation",
        "issuer": "C07",
        "key_id": REV_KEY_ID,
        "algorithm": "Ed25519",
        "trust_domain": TRUST_DOMAIN,
        "sequence": sequence,
        "issued_at": now_str,
        "revoked_authorization_ids": [],
        "revoked_key_ids": [],
    }
    signed = sign_ed25519_jcs_envelope(payload, rev_priv, "")
    return jcs_bytes(signed)


def _make_a2_execute_request(
    grant_priv: Ed25519PrivateKey,
    *,
    action_id: str,
    authorization_id: str,
    tamper_signature: bool = False,
) -> bytes:
    now = datetime.now(timezone.utc)
    issued = format_utc_ms(now)
    expires = format_utc_ms(now + timedelta(seconds=120))
    params = {
        "source_asset_id": "WS-01",
        "dest_asset_id": "APP-01",
        "source_ip": "10.67.20.20",
        "dest_ip": "10.67.30.10",
        "protocol": "tcp",
        "dest_port": 8080,
        "match_ephemeral_source_port": False,
        "traffic_states": ["new", "established"],
        "insert_before_stateful_accept": True,
        "interface": "if-client",
        "direction": "forward",
        "rule_action": "drop",
    }
    envelope = {
        "schema_version": "1.0",
        "run_id": RUN_ID,
        "action_id": action_id,
        "attempt_id": ATTEMPT_ID,
        "authorization_id": authorization_id,
        "governor_decision_id": f"gov-{action_id}",
        "intended_executor": "gw01-nftables-adapter",
        "action_type": "A2_block_flow",
        "target_asset_id": "WS-01",
        "inventory_reference": "inv-ws01-m07-local",
        "catalog_version": "v1.3",
        "state_id": "state-m07-local-001",
        "expected_enforcement_generation": 0,
        "policy_version": "v1.3",
        "policy_hash": sha256_prefixed(b"gp0067-local-demo-policy-v1.3"),
        "action_hash": sha256_prefixed(jcs_bytes(params)),
        "reviewed_context_hash": sha256_prefixed(b"gp0067-local-demo-reviewed-ctx"),
        "evidence_references": [
            {"record_type": "StateSnapshot", "record_id": "state-m07-local-001"}
        ],
        "approval_required": False,
        "approval_reference": None,
        "issued_at": issued,
        "authorization_expires_at_utc": expires,
        "restriction_ttl_seconds": 300,
        "parameters": params,
        "compensation_policy": {
            "rollback_supported": True,
            "on_ttl_expiry": "retain_and_trigger_reassessment",
        },
        "signed_authorization": {
            "record_type": "SignedAuthorization",
            "purpose": "execution_authorization",
            "issuer": "C07",
            "key_id": GRANT_KEY_ID,
            "algorithm": "Ed25519",
            "approval_binding_hash": None,
        },
        "dispatched_by": "m07-local-demo-driver",
        "dispatched_at_utc": issued,
    }
    signed = sign_ed25519_jcs_envelope(
        envelope,
        grant_priv,
        "signed_authorization",
        transport_fields=GW_EXECUTE_TRANSPORT_FIELDS,
    )
    if tamper_signature:
        sig = signed["signed_authorization"]["signature"]
        flipped = ("A" if sig[0] != "A" else "B") + sig[1:]
        signed["signed_authorization"]["signature"] = flipped
    return jcs_bytes(signed)


def _sqlite_summary() -> dict:
    if not DEMO_DB_PATH.is_file():
        return {"exists": False, "executions_total": 0, "reject_rows": 0, "allow_rows": 0}
    conn = sqlite3.connect(str(DEMO_DB_PATH))
    conn.row_factory = sqlite3.Row
    try:
        tables = {
            r["name"]
            for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        }
        exec_table = "execution_attempts" if "execution_attempts" in tables else ("executions" if "executions" in tables else None)
        meta_gen = None
        if "gateway_meta" in tables:
            mrow = conn.execute("SELECT enforcement_generation FROM gateway_meta WHERE id = 1").fetchone()
            meta_gen = int(mrow["enforcement_generation"]) if mrow else None
        if exec_table is None:
            return {"exists": True, "table": None, "enforcement_generation": meta_gen, "executions_total": 0, "reject_rows": 0, "allow_rows": 0}
        total = int(conn.execute(f"SELECT COUNT(*) AS c FROM {exec_table}").fetchone()["c"])
        rej = int(
            conn.execute(f"SELECT COUNT(*) AS c FROM {exec_table} WHERE action_id = ?", (REJECT_ACTION_ID,)).fetchone()["c"]
        )
        allw = int(
            conn.execute(f"SELECT COUNT(*) AS c FROM {exec_table} WHERE action_id = ?", (ALLOW_ACTION_ID,)).fetchone()["c"]
        )
        return {
            "exists": True,
            "table": exec_table,
            "enforcement_generation": meta_gen,
            "executions_total": total,
            "reject_rows": rej,
            "allow_rows": allw,
        }
    finally:
        conn.close()


def _verify_gw_source_sig(receipt: dict) -> bool:
    pub_info = json.loads(GW_SOURCE_PUB_PATH.read_text(encoding="utf-8"))
    if isinstance(pub_info, dict) and "public_key_b64url" in pub_info:
        b64 = pub_info["public_key_b64url"]
    elif isinstance(pub_info, dict):
        first = next(iter(pub_info.values()))
        b64 = first["public_key_b64url"]
    else:
        return False
    padded = b64 + ("=" * ((4 - len(b64) % 4) % 4))
    import base64
    raw_pub = base64.urlsafe_b64decode(padded.encode("ascii"))
    pub = Ed25519PublicKey.from_public_bytes(raw_pub)
    verify_ed25519_jcs_envelope(receipt, pub, "source_attestation")
    return True


def _nft_drop_info() -> dict:
    proc = subprocess.run(
        ["nft", "-a", "list", "chain", "inet", "filter", "gp0067_containment"],
        shell=False,
        capture_output=True,
        text=True,
        check=True,
    )
    text = proc.stdout
    packets = 0
    bytes_dropped = 0
    m = re.search(r"counter packets (\d+) bytes (\d+)", text)
    if m:
        packets = int(m.group(1))
        bytes_dropped = int(m.group(2))
    return {"packets_dropped": packets, "bytes_dropped": bytes_dropped, "chain_output": text.strip()}


def cmd_prep() -> None:
    if KEY_DIR.exists():
        shutil.rmtree(KEY_DIR)
    KEY_DIR.mkdir(parents=True, exist_ok=True)
    os.chmod(KEY_DIR, 0o700)

    grant_priv = Ed25519PrivateKey.generate()
    rev_priv = Ed25519PrivateKey.generate()
    _save_priv(GRANT_KEY_PEM, grant_priv)
    _save_priv(REV_KEY_PEM, rev_priv)

    bundle = {
        GRANT_KEY_ID: {
            "issuer": "C07",
            "purpose": "execution_authorization",
            "algorithm": "Ed25519",
            "trust_domain": TRUST_DOMAIN,
            "public_key_b64url": b64url_encode_unpadded(
                grant_priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
            ),
        },
        REV_KEY_ID: {
            "issuer": "C07",
            "purpose": "authorization_revocation",
            "algorithm": "Ed25519",
            "trust_domain": TRUST_DOMAIN,
            "public_key_b64url": b64url_encode_unpadded(
                rev_priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
            ),
        },
    }
    DEMO_BUNDLE_PATH.write_text(json.dumps(bundle, indent=2), encoding="utf-8")
    os.chmod(DEMO_BUNDLE_PATH, 0o644)

    for suffix in ("", "-wal", "-shm"):
        p = Path(str(DEMO_DB_PATH) + suffix)
        if p.exists():
            p.unlink()

    DROPIN_DIR.mkdir(parents=True, exist_ok=True)
    DROPIN_PATH.write_text(
        "\n".join(
            [
                "[Service]",
                f"Environment=GP0067_GW_TRUST_DOMAIN={TRUST_DOMAIN}",
                f"Environment=GP0067_GW_TRUST_BUNDLE_PATH={DEMO_BUNDLE_PATH}",
                f"Environment=GP0067_GW_DB_PATH={DEMO_DB_PATH}",
                "",
            ]
        ),
        encoding="utf-8",
    )
    subprocess.run(["systemctl", "daemon-reload"], check=True)
    subprocess.run(["systemctl", "restart", "gp0067-gw.service"], check=True)

    ready = False
    for _ in range(30):
        code, _ = _http_req("GET", f"{GW_BASE}/api/v1/gateway/ruleset/readback", role="verifier_readonly")
        if code == 200:
            ready = True
            break
        time.sleep(1.0)
    if not ready:
        diag = subprocess.run(
            ["journalctl", "-u", "gp0067-gw.service", "-n", "25", "--no-pager"],
            shell=False,
            capture_output=True,
            text=True,
            check=False,
        )
        print(diag.stdout, flush=True)
        print(diag.stderr, flush=True)
        raise RuntimeError("gp0067-gw.service did not become ready after M07 drop-in restart")

    rev_bytes = _make_signed_revocation(rev_priv, sequence=1)
    code, body = _http_req("POST", f"{GW_BASE}/api/v1/gateway/revocations", body=rev_bytes)
    if code != 200:
        raise RuntimeError(f"Revocation snapshot push failed: HTTP {code} {body}")
    print(f"M07 GW-01 prep OK: trust_domain={TRUST_DOMAIN}, revocation_seq=1, http={code}")


def cmd_execute() -> None:
    grant_priv = _load_priv(GRANT_KEY_PEM)
    rev_priv = _load_priv(REV_KEY_PEM)

    # Refresh revocation snapshot right before execute so cache is guaranteed fresh
    rev_bytes = _make_signed_revocation(rev_priv, sequence=2)
    r_code, r_body = _http_req("POST", f"{GW_BASE}/api/v1/gateway/revocations", body=rev_bytes)
    if r_code != 200:
        raise RuntimeError(f"Revocation refresh failed: HTTP {r_code} {r_body}")

    # 1. Rejected / unauthorized branch (EV-08.2)
    bad_req = _make_a2_execute_request(
        grant_priv,
        action_id=REJECT_ACTION_ID,
        authorization_id=REJECT_AUTHZ_ID,
        tamper_signature=True,
    )
    rej_code, rej_body = _http_req("POST", f"{GW_BASE}/api/v1/gateway/actions/execute", body=bad_req)
    if rej_code != 403:
        raise RuntimeError(f"Expected HTTP 403 for tampered grant, got {rej_code}: {rej_body}")
    ledger_after_rej = _sqlite_summary()
    if ledger_after_rej["executions_total"] != 0 or ledger_after_rej["reject_rows"] != 0:
        raise RuntimeError(f"Expected 0 ledger rows after reject, got: {ledger_after_rej}")

    # 2. ONE authorized A2_block_flow grant (EV-09.2)
    good_req = _make_a2_execute_request(
        grant_priv,
        action_id=ALLOW_ACTION_ID,
        authorization_id=AUTHZ_ID,
        tamper_signature=False,
    )
    ok_code, ok_body = _http_req("POST", f"{GW_BASE}/api/v1/gateway/actions/execute", body=good_req)
    if ok_code != 201:
        raise RuntimeError(f"Expected HTTP 201 for authorized A2 grant, got {ok_code}: {ok_body}")
    if ok_body.get("actuator_status") != "accepted_applied":
        raise RuntimeError(f"Unexpected actuator_status: {ok_body}")
    if ok_body.get("proof_of_containment") is not False:
        raise RuntimeError(f"proof_of_containment MUST be false: {ok_body}")
    if not _verify_gw_source_sig(ok_body):
        raise RuntimeError("GW-01 source_attestation Ed25519 signature verification failed")

    ledger_after_ok = _sqlite_summary()
    rb_ref = ok_body["configuration_readback_reference"]
    result = {
        "classification": "local_laptop_f2_prototype_not_formal_d09",
        "trust_domain": TRUST_DOMAIN,
        "run_id": RUN_ID,
        "reject_branch": {
            "action_id": REJECT_ACTION_ID,
            "http_status": rej_code,
            "error_code": rej_body.get("code"),
            "ledger_rows_after_reject": ledger_after_rej["reject_rows"],
            "total_rows_after_reject": ledger_after_rej["executions_total"],
        },
        "allow_branch": {
            "action_id": ALLOW_ACTION_ID,
            "attempt_id": ATTEMPT_ID,
            "authorization_id": AUTHZ_ID,
            "execution_id": ok_body["execution_id"],
            "http_status": ok_code,
            "actuator_status": ok_body["actuator_status"],
            "proof_of_containment": ok_body["proof_of_containment"],
            "enforcement_generation": ok_body["enforcement_generation"],
            "nft_table_and_chain": rb_ref["nft_table_and_chain"],
            "nft_interface": rb_ref["nft_interface"],
            "nft_rule_handle": rb_ref["nft_rule_handle"],
            "ruleset_digest": rb_ref["ruleset_digest"],
            "applied_at_utc": rb_ref["applied_at_utc"],
            "gw01_source_key_id": ok_body["source_attestation"]["source_key_id"],
            "gw01_source_signature_verified": True,
            "ledger_after_allow": ledger_after_ok,
        },
    }
    RESULT_PATH.write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(f"M07 GW-01 execute OK: reject={rej_code} (0 rows), allow={ok_code} handle={rb_ref['nft_rule_handle']} gen={ok_body['enforcement_generation']}")


def cmd_postcheck() -> None:
    result = json.loads(RESULT_PATH.read_text(encoding="utf-8"))
    drop_info = _nft_drop_info()
    ledger = _sqlite_summary()
    result["postcheck"] = {
        "checked_at_utc": format_utc_ms(datetime.now(timezone.utc)),
        "nft_drop": drop_info,
        "ledger": ledger,
    }
    if drop_info["packets_dropped"] < 1:
        raise RuntimeError(f"Expected >= 1 dropped packet in gp0067_containment, got: {drop_info}")
    if ledger["reject_rows"] != 0 or ledger["allow_rows"] != 1:
        raise RuntimeError(f"Unexpected SQLite ledger counts: {ledger}")

    # Wipe ephemeral private keys immediately after test
    if KEY_DIR.exists():
        shutil.rmtree(KEY_DIR)
    result["ephemeral_private_keys_wiped"] = not KEY_DIR.exists()

    print("===M07_GW_JSON_START===", flush=True)
    print(json.dumps(result, separators=(",", ":")), flush=True)
    print("===M07_GW_JSON_END===", flush=True)


def main() -> None:
    if len(sys.argv) != 2 or sys.argv[1] not in ("prep", "execute", "postcheck"):
        raise SystemExit("Usage: m07_gw01_driver.py <prep|execute|postcheck>")
    mode = sys.argv[1]
    if mode == "prep":
        cmd_prep()
    elif mode == "execute":
        cmd_execute()
    else:
        cmd_postcheck()


if __name__ == "__main__":
    main()
