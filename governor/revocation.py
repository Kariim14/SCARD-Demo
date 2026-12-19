"""K04 — Signed RevocationSnapshot Producer & Anti-Rollback Recipient Cache.

Per CS-03 v0.8 §3.1.13.3 / §14.4:
- C07 signs monotonic RevocationSnapshots per trust_domain using a dedicated
  Ed25519 revocation key (purpose='authorization_revocation').
- CS relays snapshots unchanged asynchronously over existing management paths;
  C07 never calls C08 directly.
- Recipient cache tracks persistent highest sequence & hash; identical duplicate
  returns 200 WITHOUT refreshing signed issuance age; rollback or conflict
  returns 409; stale cache (>15 s) or untrusted clock fails closed (503).
- Revocation blocks new grant starts and signals reassessment; it NEVER
  automatically undoes already-applied protections.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from .canonical import (
    canonical_digest,
    ed25519_sign,
    ed25519_verify,
    sort_unique_strings,
    strict_json_loads,
)
from .clock import Clock, format_utc_ms, parse_utc_timestamp
from .contracts import RevocationSnapshot
from .errors import GovernorRequestError


def _revocation_signable_projection(snapshot: RevocationSnapshot | dict[str, Any]) -> dict[str, Any]:
    data = snapshot.model_dump() if hasattr(snapshot, "model_dump") else dict(snapshot)
    data.pop("payload_digest", None)
    data.pop("signature", None)
    return data


class RevocationManager:
    """C07-owned monotonic RevocationSnapshot signer (no direct C08 dispatch)."""

    def __init__(
        self,
        *,
        private_key: Ed25519PrivateKey,
        key_id: str,
        trust_domain: str,
        state_path: Path | None = None,
    ) -> None:
        self._private_key = private_key
        self._key_id = key_id
        self._trust_domain = trust_domain
        self._state_path = state_path
        self._sequence: int = 0
        self._revoked_auth_ids: set[str] = set()
        self._revoked_key_ids: set[str] = set()
        if self._state_path is not None and self._state_path.exists():
            self._load_state()

    @property
    def trust_domain(self) -> str:
        return self._trust_domain

    @property
    def key_id(self) -> str:
        return self._key_id

    @property
    def sequence(self) -> int:
        return self._sequence

    def public_key(self) -> Ed25519PublicKey:
        return self._private_key.public_key()

    def revoke_authorization(self, authorization_id: str) -> None:
        if not authorization_id or not authorization_id.strip():
            raise ValueError("authorization_id must be nonempty")
        self._revoked_auth_ids.add(authorization_id)

    def revoke_key(self, key_id: str) -> None:
        if not key_id or not key_id.strip():
            raise ValueError("key_id must be nonempty")
        self._revoked_key_ids.add(key_id)

    def issue_snapshot(self, clock: Clock) -> tuple[RevocationSnapshot, bytes]:
        """Sign and return (RevocationSnapshot, canonical_jcs_bytes) for CS relay."""
        if not clock.is_trusted():
            raise GovernorRequestError(
                503,
                "UNTRUSTED_CLOCK",
                "Cannot issue RevocationSnapshot while UTC clock is untrusted",
            )
        next_seq = self._sequence + 1
        signable: dict[str, Any] = {
            "schema_version": "1.0",
            "record_type": "RevocationSnapshot",
            "purpose": "authorization_revocation",
            "issuer": "C07",
            "key_id": self._key_id,
            "algorithm": "Ed25519",
            "trust_domain": self._trust_domain,
            "sequence": next_seq,
            "issued_at": format_utc_ms(clock.now_utc()),
            "revoked_authorization_ids": sort_unique_strings(
                list(self._revoked_auth_ids), reject_duplicates=False
            ),
            "revoked_key_ids": sort_unique_strings(
                list(self._revoked_key_ids), reject_duplicates=False
            ),
        }
        canonical, digest = canonical_digest(signable)
        signature = ed25519_sign(self._private_key, canonical)
        snapshot = RevocationSnapshot.model_validate(
            {**signable, "payload_digest": digest, "signature": signature}
        )
        self._sequence = next_seq
        if self._state_path is not None:
            self._save_state()
        return snapshot, canonical

    def _load_state(self) -> None:
        assert self._state_path is not None
        data = strict_json_loads(self._state_path.read_bytes())
        if data.get("trust_domain") != self._trust_domain:
            raise ValueError("Persisted revocation state trust_domain mismatch")
        self._sequence = int(data["sequence"])
        self._revoked_auth_ids = set(data.get("revoked_authorization_ids", []))
        self._revoked_key_ids = set(data.get("revoked_key_ids", []))

    def _save_state(self) -> None:
        assert self._state_path is not None
        self._state_path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "trust_domain": self._trust_domain,
            "sequence": self._sequence,
            "revoked_authorization_ids": sort_unique_strings(list(self._revoked_auth_ids)),
            "revoked_key_ids": sort_unique_strings(list(self._revoked_key_ids)),
        }
        self._state_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")


class RevocationCache:
    """Recipient-side anti-rollback cache verifying signed RevocationSnapshots."""

    def __init__(
        self,
        *,
        trust_domain: str,
        trusted_revocation_keys: dict[str, Ed25519PublicKey],
        max_stale_s: int = 15,
        clock_skew_s: int = 5,
        state_path: Path | None = None,
    ) -> None:
        self._trust_domain = trust_domain
        self._trusted_keys = dict(trusted_revocation_keys)
        self._max_stale_s = max_stale_s
        self._clock_skew_s = clock_skew_s
        self._state_path = state_path
        self._highest_sequence: int = 0
        self._highest_digest: str | None = None
        self._latest_snapshot: RevocationSnapshot | None = None
        if self._state_path is not None and self._state_path.exists():
            self._load_state()

    @property
    def highest_sequence(self) -> int:
        return self._highest_sequence

    @property
    def highest_digest(self) -> str | None:
        return self._highest_digest

    @property
    def latest_snapshot(self) -> RevocationSnapshot | None:
        return self._latest_snapshot

    def apply_snapshot(self, snapshot: RevocationSnapshot, clock: Clock) -> int:
        """Verify and accept a RevocationSnapshot; return HTTP-equivalent status (200).

        Raises GovernorRequestError:
        - 503 if clock is untrusted
        - 403 if trust_domain, issuer, purpose, key_id, digest, signature, or future timestamp invalid
        - 422 if arrays are unsorted/duplicate or payload schema is malformed
        - 409 on sequence rollback or conflicting payload for same sequence
        """
        if not clock.is_trusted():
            raise GovernorRequestError(503, "UNTRUSTED_CLOCK", "Clock untrusted; rejecting revocation update")

        if snapshot.trust_domain != self._trust_domain:
            raise GovernorRequestError(
                403,
                "REVOCATION_TRUST_DOMAIN_MISMATCH",
                f"Expected trust_domain {self._trust_domain!r}, got {snapshot.trust_domain!r}",
            )
        if snapshot.issuer != "C07" or snapshot.purpose != "authorization_revocation":
            raise GovernorRequestError(
                403,
                "REVOCATION_IDENTITY_INVALID",
                "RevocationSnapshot issuer/purpose mismatch",
            )
        pub = self._trusted_keys.get(snapshot.key_id)
        if pub is None:
            raise GovernorRequestError(
                403,
                "REVOCATION_KEY_UNTRUSTED",
                f"Unknown revocation signing key_id {snapshot.key_id!r}",
            )

        # Ensure deterministic unique sorted arrays
        expected_auths = sort_unique_strings(snapshot.revoked_authorization_ids, reject_duplicates=False)
        expected_keys = sort_unique_strings(snapshot.revoked_key_ids, reject_duplicates=False)
        if (
            snapshot.revoked_authorization_ids != expected_auths
            or snapshot.revoked_key_ids != expected_keys
        ):
            raise GovernorRequestError(
                422,
                "REVOCATION_UNSORTED_OR_DUPLICATE_IDS",
                "Revocation ID arrays must be unique and sorted by UTF-16 code units",
            )

        canonical, digest = canonical_digest(_revocation_signable_projection(snapshot))
        if digest != snapshot.payload_digest:
            raise GovernorRequestError(
                403,
                "REVOCATION_DIGEST_MISMATCH",
                "RevocationSnapshot payload_digest does not match canonical bytes",
            )
        if not ed25519_verify(pub, canonical, snapshot.signature):
            raise GovernorRequestError(
                403,
                "REVOCATION_SIGNATURE_INVALID",
                "RevocationSnapshot Ed25519 signature invalid",
            )

        # Reject future timestamps beyond allowed clock skew
        now = clock.now_utc()
        issued_at = parse_utc_timestamp(snapshot.issued_at, require_ms=True)
        if (issued_at - now).total_seconds() > self._clock_skew_s:
            raise GovernorRequestError(
                403,
                "REVOCATION_FUTURE_TIMESTAMP",
                "RevocationSnapshot issued_at exceeds allowed future clock skew",
            )

        # Anti-rollback & anti-refresh checks
        if snapshot.sequence < self._highest_sequence:
            raise GovernorRequestError(
                409,
                "REVOCATION_ROLLBACK",
                f"Revocation sequence {snapshot.sequence} < highest seen {self._highest_sequence}",
            )
        if snapshot.sequence == self._highest_sequence:
            if digest == self._highest_digest:
                # Identical duplicate: return 200 WITHOUT refreshing signed issuance age.
                return 200
            raise GovernorRequestError(
                409,
                "REVOCATION_CONFLICT",
                f"Conflicting payload for revocation sequence {snapshot.sequence}",
            )

        self._highest_sequence = snapshot.sequence
        self._highest_digest = digest
        self._latest_snapshot = snapshot
        if self._state_path is not None:
            self._save_state()
        return 200

    def check_freshness(self, clock: Clock) -> None:
        """Fail closed (503) if cache is empty, clock untrusted, or signed issuance age > max_stale_s."""
        if not clock.is_trusted():
            raise GovernorRequestError(503, "UNTRUSTED_CLOCK", "Clock untrusted; revocation freshness unknown")
        if self._latest_snapshot is None:
            raise GovernorRequestError(
                503,
                "REVOCATION_CACHE_EMPTY",
                "No signed RevocationSnapshot loaded in cache",
            )
        issued_at = parse_utc_timestamp(self._latest_snapshot.issued_at, require_ms=True)
        age_s = (clock.now_utc() - issued_at).total_seconds()
        if age_s < -self._clock_skew_s:
            raise GovernorRequestError(
                503,
                "REVOCATION_TIMESTAMP_SKEW",
                "Cached revocation snapshot is in the future beyond clock skew",
            )
        if age_s > self._max_stale_s:
            raise GovernorRequestError(
                503,
                "REVOCATION_CACHE_STALE",
                f"Revocation snapshot age {age_s:.1f}s exceeds max_stale_s={self._max_stale_s}s",
            )

    def is_revoked(self, authorization_id: str | None = None, key_id: str | None = None) -> bool:
        """Return True iff the given authorization_id or key_id is listed in the active snapshot."""
        if self._latest_snapshot is None:
            return False
        if authorization_id and authorization_id in self._latest_snapshot.revoked_authorization_ids:
            return True
        if key_id and key_id in self._latest_snapshot.revoked_key_ids:
            return True
        return False

    def _load_state(self) -> None:
        assert self._state_path is not None
        data = strict_json_loads(self._state_path.read_bytes())
        if data.get("trust_domain") != self._trust_domain:
            raise ValueError("Persisted revocation cache trust_domain mismatch")
        self._highest_sequence = int(data["highest_sequence"])
        self._highest_digest = data.get("highest_digest")
        if data.get("latest_snapshot") is not None:
            self._latest_snapshot = RevocationSnapshot.model_validate(data["latest_snapshot"])

    def _save_state(self) -> None:
        assert self._state_path is not None
        self._state_path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "trust_domain": self._trust_domain,
            "highest_sequence": self._highest_sequence,
            "highest_digest": self._highest_digest,
            "latest_snapshot": self._latest_snapshot.model_dump() if self._latest_snapshot else None,
        }
        self._state_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
