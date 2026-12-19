"""Clock abstraction, pinned Ed25519 trust bundle, and monotonic revocation cache."""

from __future__ import annotations

import base64
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
import re
import time
from typing import Protocol

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from contracts.canonical import parse_utc_ms, sha256_prefixed

_B64URL_PUB_REGEX = re.compile(r"^[A-Za-z0-9_-]+$")


def load_ed25519_public_key_b64url(b64u: str) -> Ed25519PublicKey:
    """Decode an unpadded base64url raw 32-byte Ed25519 public key."""
    if not isinstance(b64u, str) or not b64u or "=" in b64u or not _B64URL_PUB_REGEX.match(b64u):
        raise ValueError("Ed25519 public key must be unpadded base64url")
    if len(b64u) % 4 == 1:
        raise ValueError("Invalid base64url public key length")
    padded = b64u + ("=" * ((4 - len(b64u) % 4) % 4))
    raw = base64.urlsafe_b64decode(padded.encode("ascii"))
    if len(raw) != 32:
        raise ValueError(f"Ed25519 raw public key must be 32 bytes, got {len(raw)}")
    if base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii") != b64u:
        raise ValueError("Non-canonical base64url encoding in public key")
    return Ed25519PublicKey.from_public_bytes(raw)


class ClockProvider(Protocol):
    @property
    def clock_sync_ok(self) -> bool: ...

    def now_utc(self) -> datetime: ...

    def monotonic(self) -> float: ...


class SystemClock:
    """Host UTC + monotonic clock (caller supplies chrony sync status in F2)."""

    def __init__(self, clock_sync_ok: bool = True) -> None:
        self._clock_sync_ok = clock_sync_ok

    @property
    def clock_sync_ok(self) -> bool:
        return self._clock_sync_ok

    def now_utc(self) -> datetime:
        return datetime.now(timezone.utc)

    def monotonic(self) -> float:
        return time.monotonic()


class InjectableClock:
    """Deterministic clock for F0/F1 tests only."""

    def __init__(
        self,
        current_utc: datetime,
        monotonic_s: float = 100.0,
        clock_sync_ok: bool = True,
    ) -> None:
        if current_utc.tzinfo is None:
            raise ValueError("current_utc must be timezone-aware")
        self._current_utc = current_utc.astimezone(timezone.utc)
        self._monotonic_s = monotonic_s
        self.clock_sync_ok = clock_sync_ok

    def now_utc(self) -> datetime:
        return self._current_utc

    def monotonic(self) -> float:
        return self._monotonic_s

    def advance(self, seconds: float) -> None:
        self._current_utc += timedelta(seconds=seconds)
        self._monotonic_s += seconds

    def set_utc(self, value: datetime) -> None:
        if value.tzinfo is None:
            raise ValueError("value must be timezone-aware")
        self._current_utc = value.astimezone(timezone.utc)


@dataclass(frozen=True)
class PinnedKey:
    issuer: str
    purpose: str
    key_id: str
    public_key: Ed25519PublicKey


class TrustBundle:
    """Immutable recipient-local pinned verification keys (no private keys)."""

    def __init__(self, keys: list[PinnedKey]) -> None:
        self._keys: dict[tuple[str, str, str], Ed25519PublicKey] = {}
        for k in keys:
            slot = (k.issuer, k.purpose, k.key_id)
            if slot in self._keys:
                raise ValueError(f"Duplicate pinned key slot: {slot}")
            self._keys[slot] = k.public_key

    def resolve(self, issuer: str, purpose: str, key_id: str) -> Ed25519PublicKey | None:
        return self._keys.get((issuer, purpose, key_id))

    @classmethod
    def from_public_b64url_dict(
        cls,
        bundle: dict[str, dict[str, str]],
        *,
        expected_trust_domain: str,
    ) -> "TrustBundle":
        """Load public-only Ed25519 keys in C07 K06 public_trust_bundle format.

        Fails closed if any entry has a mismatched trust_domain or non-Ed25519
        algorithm so F0/F1 test keys can never enter live lab configuration.
        """
        pinned: list[PinnedKey] = []
        for key_id, meta in bundle.items():
            if meta.get("algorithm") != "Ed25519":
                raise ValueError(f"Key {key_id!r} uses unsupported algorithm {meta.get('algorithm')!r}")
            td = meta.get("trust_domain")
            if td != expected_trust_domain:
                raise ValueError(
                    f"Key {key_id!r} belongs to trust_domain {td!r}, expected {expected_trust_domain!r}"
                )
            pub = load_ed25519_public_key_b64url(meta["public_key_b64url"])
            pinned.append(PinnedKey(meta["issuer"], meta["purpose"], key_id, pub))
        return cls(pinned)


class RevocationError(Exception):
    def __init__(self, status_code: int, code: str, message: str) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.code = code
        self.message = message


@dataclass
class RevocationCacheState:
    sequence: int = 0
    snapshot_hash: str | None = None
    issued_at: datetime | None = None
    revoked_authorization_ids: set[str] = field(default_factory=set)
    revoked_key_ids: set[str] = field(default_factory=set)


class RevocationCache:
    """Monotonic anti-rollback cache for C07-signed RevocationSnapshot records.

    Enforces:
      - Identical (sequence, hash) replay returns idempotent=True WITHOUT
        refreshing issued_at.
      - Lower sequence or conflicting hash at equal sequence raises 409.
      - Future issued_at beyond max_future_skew_s raises 403.
      - Empty or stale cache (> max_stale_s) fails closed with 503.
    """

    def __init__(self, trust_domain: str = "gp0067-enforcement") -> None:
        self.trust_domain = trust_domain
        self._state = RevocationCacheState()

    @property
    def sequence(self) -> int:
        return self._state.sequence

    @property
    def issued_at(self) -> datetime | None:
        return self._state.issued_at

    def is_fresh(self, now_utc: datetime, max_stale_s: float = 15.0) -> bool:
        if self._state.issued_at is None:
            return False
        age_s = (now_utc - self._state.issued_at).total_seconds()
        return -5.0 <= age_s <= max_stale_s

    def apply_snapshot(
        self,
        *,
        sequence: int,
        issued_at_str: str,
        revoked_authorization_ids: list[str],
        revoked_key_ids: list[str],
        canonical_bytes: bytes,
        now_utc: datetime,
        max_future_skew_s: float = 5.0,
    ) -> bool:
        """Apply a signature-verified RevocationSnapshot.

        Returns True if identical replay, False if newly accepted.
        """
        issued_dt = parse_utc_ms(issued_at_str)
        if (issued_dt - now_utc).total_seconds() > max_future_skew_s:
            raise RevocationError(
                403,
                "revocation_future_timestamp",
                "RevocationSnapshot issued_at exceeds allowed future clock skew.",
            )

        snap_hash = sha256_prefixed(canonical_bytes)
        if sequence < self._state.sequence:
            raise RevocationError(
                409,
                "revocation_rollback_or_conflict",
                f"RevocationSnapshot sequence {sequence} is older than current {self._state.sequence}.",
            )
        if sequence == self._state.sequence and self._state.sequence > 0:
            if snap_hash == self._state.snapshot_hash:
                # CRITICAL: Do NOT refresh issued_at on identical replay.
                return True
            raise RevocationError(
                409,
                "revocation_rollback_or_conflict",
                f"Conflicting RevocationSnapshot payload for sequence {sequence}.",
            )

        # Monotonic advance; accumulate revoked entries through retirement window
        self._state = RevocationCacheState(
            sequence=sequence,
            snapshot_hash=snap_hash,
            issued_at=issued_dt,
            revoked_authorization_ids=set(self._state.revoked_authorization_ids) | set(revoked_authorization_ids),
            revoked_key_ids=set(self._state.revoked_key_ids) | set(revoked_key_ids),
        )
        return False

    def check_fresh_and_not_revoked(
        self,
        *,
        authorization_id: str,
        key_id: str,
        now_utc: datetime,
        max_stale_s: float = 15.0,
    ) -> None:
        if self._state.issued_at is None:
            raise RevocationError(
                503,
                "stale_revocation_cache",
                "Revocation cache is empty; failing closed.",
            )
        age_s = (now_utc - self._state.issued_at).total_seconds()
        if age_s > max_stale_s:
            raise RevocationError(
                503,
                "stale_revocation_cache",
                f"Revocation cache age {age_s:.3f}s exceeds max {max_stale_s:.1f}s.",
            )
        if age_s < -5.0:
            raise RevocationError(
                503,
                "stale_revocation_cache",
                "Revocation cache timestamp is unexpectedly in the future.",
            )
        if key_id in self._state.revoked_key_ids:
            raise RevocationError(
                403,
                "authorization_revoked",
                f"Signing key {key_id!r} is revoked.",
            )
        if authorization_id in self._state.revoked_authorization_ids:
            raise RevocationError(
                403,
                "authorization_revoked",
                f"Authorization {authorization_id!r} is revoked.",
            )
