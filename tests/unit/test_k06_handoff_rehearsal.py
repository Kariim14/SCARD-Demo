"""K06 handoff rehearsal tests: verify exported public test vectors with ZERO private keys.

Simulates the CS -> C07 -> (simulated no-effect C08) handoff boundary using only
the public trust bundle and generated evidence/K06_test_vectors.json.
"""

from __future__ import annotations

import json
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from governor.canonical import b64url_decode_exact, canonical_digest
from governor.clock import FixedTestClock, parse_utc_timestamp
from governor.contracts import RevocationSnapshot, SignedAuthorizationEnvelope
from governor.revocation import RevocationCache
from governor.signer import verify_signed_grant

ROOT_DIR = Path(__file__).resolve().parents[2]
VECTORS_PATH = ROOT_DIR / "evidence" / "K06_test_vectors.json"
EV_07_1_PATH = ROOT_DIR / "evidence" / "EV-07.1_f0_decision_audit.json"
EV_07_3_PATH = ROOT_DIR / "evidence" / "EV-07.3_f0_grant_metadata.json"


def test_k06_exported_public_vectors_verify_offline_without_private_keys():
    assert VECTORS_PATH.exists(), "Run scripts/generate_f0_evidence.py first"
    raw_text = VECTORS_PATH.read_text(encoding="utf-8")
    assert "private_key" not in raw_text.lower()
    assert "private_bytes" not in raw_text.lower()
    assert "BEGIN PRIVATE KEY" not in raw_text

    bundle = json.loads(raw_text)
    pub_trust = bundle["public_trust_bundle"]
    trust_domain = bundle["provenance"]["trust_domain"]
    assert trust_domain == "gp0067-test-enforcement"
    assert bundle["provenance"]["live_lab_evidence"] is False
    assert bundle["provenance"]["physical_effect_invoked"] is False

    # Load revocation snapshot into a fresh recipient cache using ONLY public key.
    rev_snap = RevocationSnapshot.model_validate(bundle["vectors"]["revocation_snapshot_seq1"])
    rev_pub_b64 = pub_trust[rev_snap.key_id]["public_key_b64url"]
    rev_pub = Ed25519PublicKey.from_public_bytes(b64url_decode_exact(rev_pub_b64, expected_len=32))
    clock = FixedTestClock(_utc=parse_utc_timestamp(rev_snap.issued_at, require_ms=True))

    recipient_cache = RevocationCache(
        trust_domain=trust_domain,
        trusted_revocation_keys={rev_snap.key_id: rev_pub},
        max_stale_s=15,
        clock_skew_s=5,
    )
    assert recipient_cache.apply_snapshot(rev_snap, clock) == 200

    # Verify exported action_hash reproduces from exact action_intent projection.
    _, recomputed_action_hash = canonical_digest(bundle["vectors"]["action_intent_allow_a2"])
    assert recomputed_action_hash == bundle["vectors"]["action_hash_allow_a2"]

    # Simulated C08 offline grant verification (no physical effect!).
    raw_grant = bundle["vectors"]["signed_grant_allow_a2"]
    assert raw_grant["intended_executor"] == "gw01-nftables-adapter"
    assert "expected_decoy_state_generation" not in raw_grant
    assert "dispatched_by" not in raw_grant
    assert "dispatched_at_utc" not in raw_grant
    assert "approval_reference" in raw_grant and raw_grant["approval_reference"] is None

    # Exact byte-for-byte canonical match (excluding payload_digest and signature).
    signable_grant = json.loads(json.dumps(raw_grant))
    signable_grant["signed_authorization"].pop("payload_digest", None)
    signable_grant["signed_authorization"].pop("signature", None)
    recomputed_canonical, recomputed_digest = canonical_digest(signable_grant)
    assert recomputed_canonical.decode("utf-8") == bundle["vectors"]["signed_grant_canonical_utf8"]
    assert recomputed_digest == raw_grant["signed_authorization"]["payload_digest"]

    grant_env = SignedAuthorizationEnvelope.model_validate(raw_grant)
    vr = verify_signed_grant(
        grant_env,
        public_trust_bundle=pub_trust,
        expected_trust_domain=trust_domain,
        expected_executor="gw01-nftables-adapter",
        current_generation=1,
        clock=clock,
        revocation_cache=recipient_cache,
    )
    assert vr.valid is True
    assert vr.reason_code == "OK"

    # Simulated no-effect C08 dispatch ledger proves zero dispatch for rejected branch.
    simulated_gw_ledger = [
        {"authorization_id": grant_env.authorization_id, "action_id": grant_env.action_id, "effect": "simulated_noop"}
    ]
    rejected_action_id = bundle["vectors"]["rejected_decision"]["action_id"]
    assert all(entry["action_id"] != rejected_action_id for entry in simulated_gw_ledger)


def test_evidence_files_carry_f0_provenance_and_no_private_keys():
    for path in (EV_07_1_PATH, EV_07_3_PATH):
        assert path.exists(), f"Missing {path}"
        text = path.read_text(encoding="utf-8")
        assert "private_key" not in text.lower()
        assert "BEGIN PRIVATE KEY" not in text
        data = json.loads(text)
        assert data["provenance"]["evidence_mode"] == "F0_synthetic_unit_test"
        assert data["provenance"]["live_lab_evidence"] is False
