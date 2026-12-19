"""11-field SourceAttestation Ed25519 hash-chain and SourceCheckpoint helpers.

Implements CS-03 v0.8 / §3.1.13.4 source evidence integrity:
  - Contiguous audit_seq starting at 1 (prev_record_hash=None at genesis).
  - prev_record_hash = sha256(JCS(complete previous signed record incl. signature)).
  - Signed projection excludes only payload_digest and signature inside source_attestation.
  - Transport replay projection (idempotency_replayed) never mutates stored signed bytes.
"""

from __future__ import annotations

import copy
from dataclasses import dataclass
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from contracts.canonical import (
    CryptoVerificationError,
    jcs_bytes,
    sha256_prefixed,
    sign_ed25519_jcs_envelope,
    verify_ed25519_jcs_envelope,
)


@dataclass
class SourceAttestationSigner:
    """Signs outgoing GW-01 / VER-01 source records and optional SourceCheckpoints."""

    source_key_id: str
    private_key: Ed25519PrivateKey
    issuer: str = "GW-01"
    stream_id: str = "gw01-source-stream"
    checkpoint_key_id: str | None = None
    checkpoint_private_key: Ed25519PrivateKey | None = None

    def sign_source_record(
        self,
        record_dict: dict[str, Any],
        *,
        record_type: str,
        stream_epoch: int,
        audit_seq: int,
        prev_record_hash: str | None,
    ) -> tuple[dict[str, Any], str]:
        """Attach 11-field source_attestation, sign over JCS bytes, return (signed_dict, record_hash)."""
        if stream_epoch < 1:
            raise ValueError("stream_epoch must be >= 1")
        if audit_seq < 1:
            raise ValueError("audit_seq must be >= 1")
        if audit_seq == 1 and prev_record_hash is not None:
            raise ValueError("Genesis record (audit_seq=1) must have prev_record_hash=None")
        if audit_seq > 1 and prev_record_hash is None:
            raise ValueError("Non-genesis record must carry prev_record_hash")

        env = copy.deepcopy(record_dict)
        env["source_attestation"] = {
            "record_type": record_type,
            "purpose": "source_evidence",
            "issuer": self.issuer,
            "stream_id": self.stream_id,
            "stream_epoch": stream_epoch,
            "source_key_id": self.source_key_id,
            "algorithm": "Ed25519",
            "audit_seq": audit_seq,
            "prev_record_hash": prev_record_hash,
            "payload_digest": "",
            "signature": "",
        }
        signed = sign_ed25519_jcs_envelope(
            env,
            self.private_key,
            attestation_field="source_attestation",
        )
        complete_record_hash = sha256_prefixed(jcs_bytes(signed))
        return signed, complete_record_hash

    def sign_checkpoint(
        self,
        *,
        stream_epoch: int,
        checkpoint_seq: int,
        checkpoint_hash: str,
        issued_at_utc: str,
        previous_checkpoint_hash: str | None,
    ) -> dict[str, Any]:
        """Build and sign a SourceCheckpoint under a dedicated checkpoint signing key."""
        ck_priv = self.checkpoint_private_key or self.private_key
        ck_id = self.checkpoint_key_id or self.source_key_id
        env: dict[str, Any] = {
            "schema_version": "1.0",
            "record_type": "SourceCheckpoint",
            "purpose": "source_checkpoint",
            "issuer": self.issuer,
            "stream_id": self.stream_id,
            "stream_epoch": stream_epoch,
            "checkpoint_seq": checkpoint_seq,
            "checkpoint_hash": checkpoint_hash,
            "issued_at": issued_at_utc,
            "previous_checkpoint_hash": previous_checkpoint_hash,
            "key_id": ck_id,
            "algorithm": "Ed25519",
            "payload_digest": "",
            "signature": "",
        }
        return sign_ed25519_jcs_envelope(env, ck_priv, attestation_field="")


def verify_source_chain(
    records: list[dict[str, Any]],
    public_key: Ed25519PublicKey,
    *,
    expected_issuer: str = "GW-01",
    expected_stream_id: str | None = None,
    expected_epoch: int = 1,
) -> str:
    """Verify contiguous Ed25519-signed source evidence chain.

    Returns the complete record hash of the last verified record.
    """
    if not records:
        raise CryptoVerificationError("Cannot verify an empty source chain")

    prev_hash: str | None = None
    for idx, rec in enumerate(records, start=1):
        att = rec.get("source_attestation")
        if not isinstance(att, dict):
            raise CryptoVerificationError(f"Record {idx} missing source_attestation")
        if att.get("purpose") != "source_evidence":
            raise CryptoVerificationError(f"Record {idx} has unexpected purpose {att.get('purpose')!r}")
        if att.get("issuer") != expected_issuer:
            raise CryptoVerificationError(f"Record {idx} issuer mismatch: {att.get('issuer')!r}")
        if expected_stream_id is not None and att.get("stream_id") != expected_stream_id:
            raise CryptoVerificationError(f"Record {idx} stream_id mismatch: {att.get('stream_id')!r}")
        if att.get("stream_epoch") != expected_epoch:
            raise CryptoVerificationError(f"Record {idx} stream_epoch mismatch: {att.get('stream_epoch')!r}")
        if att.get("algorithm") != "Ed25519":
            raise CryptoVerificationError(f"Record {idx} unsupported algorithm: {att.get('algorithm')!r}")
        if att.get("audit_seq") != idx:
            raise CryptoVerificationError(f"Record {idx} non-contiguous audit_seq: {att.get('audit_seq')!r}")
        if att.get("prev_record_hash") != prev_hash:
            raise CryptoVerificationError(
                f"Record {idx} prev_record_hash mismatch: expected {prev_hash!r}, got {att.get('prev_record_hash')!r}"
            )
        verify_ed25519_jcs_envelope(rec, public_key, attestation_field="source_attestation")
        prev_hash = sha256_prefixed(jcs_bytes(rec))

    assert prev_hash is not None
    return prev_hash


def verify_source_checkpoint(checkpoint: dict[str, Any], public_key: Ed25519PublicKey) -> None:
    """Verify a signed SourceCheckpoint envelope."""
    if checkpoint.get("record_type") != "SourceCheckpoint":
        raise CryptoVerificationError("Expected record_type='SourceCheckpoint'")
    if checkpoint.get("purpose") != "source_checkpoint":
        raise CryptoVerificationError("Expected purpose='source_checkpoint'")
    if checkpoint.get("algorithm") != "Ed25519":
        raise CryptoVerificationError("Expected algorithm='Ed25519'")
    verify_ed25519_jcs_envelope(checkpoint, public_key, attestation_field="")
