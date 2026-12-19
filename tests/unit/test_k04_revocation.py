"""K04 unit tests: signed RevocationSnapshot monotonic sequence, freshness, and anti-rollback."""

from __future__ import annotations

import pytest

from governor.errors import GovernorRequestError
from governor.revocation import RevocationCache, RevocationManager
from tests.fixtures.f0_fixtures import (
    EphemeralTestKeyring,
    TEST_TRUST_DOMAIN,
    make_test_clock,
)


def _setup_revocation():
    keyring = EphemeralTestKeyring.generate()
    clock = make_test_clock()
    mgr = RevocationManager(
        private_key=keyring.revocation_priv,
        key_id=keyring.revocation_key_id,
        trust_domain=TEST_TRUST_DOMAIN,
    )
    cache = RevocationCache(
        trust_domain=TEST_TRUST_DOMAIN,
        trusted_revocation_keys={keyring.revocation_key_id: keyring.revocation_priv.public_key()},
        max_stale_s=15,
        clock_skew_s=5,
    )
    return keyring, mgr, cache, clock


def test_monotonic_sequence_and_sorted_unique_ids():
    _, mgr, cache, clock = _setup_revocation()
    mgr.revoke_authorization("auth-z")
    mgr.revoke_authorization("auth-a")
    mgr.revoke_authorization("auth-a")  # duplicate ignored
    mgr.revoke_key("key-old")

    snap1, _ = mgr.issue_snapshot(clock)
    assert snap1.sequence == 1
    assert snap1.revoked_authorization_ids == ["auth-a", "auth-z"]
    assert snap1.revoked_key_ids == ["key-old"]
    assert cache.apply_snapshot(snap1, clock) == 200
    assert cache.is_revoked(authorization_id="auth-a") is True
    assert cache.is_revoked(key_id="key-old") is True
    assert cache.is_revoked(authorization_id="auth-clean") is False

    clock.advance(5.0)
    mgr.revoke_authorization("auth-b")
    snap2, _ = mgr.issue_snapshot(clock)
    assert snap2.sequence == 2
    assert snap2.revoked_authorization_ids == ["auth-a", "auth-b", "auth-z"]
    assert cache.apply_snapshot(snap2, clock) == 200
    assert cache.highest_sequence == 2


def test_duplicate_snapshot_does_not_refresh_signed_issuance_age():
    _, mgr, cache, clock = _setup_revocation()
    snap1, _ = mgr.issue_snapshot(clock)
    assert cache.apply_snapshot(snap1, clock) == 200

    # Advance 16s (> max_stale_s=15s) and replay the exact same snapshot.
    clock.advance(16.0)
    assert cache.apply_snapshot(snap1, clock) == 200
    with pytest.raises(GovernorRequestError) as exc:
        cache.check_freshness(clock)
    assert exc.value.status_code == 503
    assert exc.value.code == "REVOCATION_CACHE_STALE"


def test_rollback_and_same_sequence_conflict_rejected_409():
    _, mgr, cache, clock = _setup_revocation()
    snap1, _ = mgr.issue_snapshot(clock)
    clock.advance(1.0)
    mgr.revoke_authorization("auth-1")
    snap2, _ = mgr.issue_snapshot(clock)

    cache.apply_snapshot(snap2, clock)
    # Rollback to seq 1 -> 409
    with pytest.raises(GovernorRequestError) as exc1:
        cache.apply_snapshot(snap1, clock)
    assert exc1.value.status_code == 409
    assert exc1.value.code == "REVOCATION_ROLLBACK"

    # Conflicting snapshot with same seq 2 -> 409
    mgr2 = RevocationManager(
        private_key=mgr._private_key,  # same key simulating conflict
        key_id=mgr.key_id,
        trust_domain=TEST_TRUST_DOMAIN,
    )
    mgr2._sequence = 1
    mgr2.revoke_authorization("auth-different")
    conflict_snap, _ = mgr2.issue_snapshot(clock)
    assert conflict_snap.sequence == 2
    with pytest.raises(GovernorRequestError) as exc2:
        cache.apply_snapshot(conflict_snap, clock)
    assert exc2.value.status_code == 409
    assert exc2.value.code == "REVOCATION_CONFLICT"


def test_wrong_trust_domain_and_untrusted_key_rejected_403():
    keyring, mgr, cache, clock = _setup_revocation()
    other_mgr = RevocationManager(
        private_key=keyring.revocation_priv,
        key_id=keyring.revocation_key_id,
        trust_domain="gp0067-other-domain",
    )
    bad_domain_snap, _ = other_mgr.issue_snapshot(clock)
    with pytest.raises(GovernorRequestError) as exc1:
        cache.apply_snapshot(bad_domain_snap, clock)
    assert exc1.value.status_code == 403

    rogue_key = EphemeralTestKeyring.generate()
    rogue_mgr = RevocationManager(
        private_key=rogue_key.revocation_priv,
        key_id="rogue-key",
        trust_domain=TEST_TRUST_DOMAIN,
    )
    rogue_snap, _ = rogue_mgr.issue_snapshot(clock)
    with pytest.raises(GovernorRequestError) as exc2:
        cache.apply_snapshot(rogue_snap, clock)
    assert exc2.value.status_code == 403


def test_persistence_prevents_rollback_across_restart(tmp_path):
    keyring = EphemeralTestKeyring.generate()
    clock = make_test_clock()
    mgr_state = tmp_path / "rev_mgr.json"
    cache_state = tmp_path / "rev_cache.json"

    mgr1 = RevocationManager(
        private_key=keyring.revocation_priv,
        key_id=keyring.revocation_key_id,
        trust_domain=TEST_TRUST_DOMAIN,
        state_path=mgr_state,
    )
    cache1 = RevocationCache(
        trust_domain=TEST_TRUST_DOMAIN,
        trusted_revocation_keys={keyring.revocation_key_id: keyring.revocation_priv.public_key()},
        state_path=cache_state,
    )
    mgr1.revoke_authorization("auth-persist-1")
    snap1, _ = mgr1.issue_snapshot(clock)
    cache1.apply_snapshot(snap1, clock)

    # Simulate restart by reloading from persisted state.
    mgr2 = RevocationManager(
        private_key=keyring.revocation_priv,
        key_id=keyring.revocation_key_id,
        trust_domain=TEST_TRUST_DOMAIN,
        state_path=mgr_state,
    )
    cache2 = RevocationCache(
        trust_domain=TEST_TRUST_DOMAIN,
        trusted_revocation_keys={keyring.revocation_key_id: keyring.revocation_priv.public_key()},
        state_path=cache_state,
    )
    assert mgr2.sequence == 1
    assert cache2.highest_sequence == 1
    assert cache2.is_revoked(authorization_id="auth-persist-1") is True

    snap2, _ = mgr2.issue_snapshot(clock)
    assert snap2.sequence == 2
    assert cache2.apply_snapshot(snap2, clock) == 200


def test_future_issued_at_beyond_clock_skew_rejected_403():
    _, mgr, cache, clock = _setup_revocation()
    clock.advance(10.0)
    future_snap, _ = mgr.issue_snapshot(clock)
    # Rewind recipient clock so snapshot issued_at is 10s in the future (> 5s clock_skew_s).
    recipient_clock = make_test_clock()
    with pytest.raises(GovernorRequestError) as exc:
        cache.apply_snapshot(future_snap, recipient_clock)
    assert exc.value.status_code == 403
    assert exc.value.code == "REVOCATION_FUTURE_TIMESTAMP"
