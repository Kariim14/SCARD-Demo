"""Cross-platform integrity tests for Ali's EV-04 static Cowrie profile design bundle."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re

from governor.policy import build_default_lab9_catalogue

REPO_ROOT = Path(__file__).resolve().parents[1]
BUNDLE_DIR = REPO_ROOT / "deception" / "EV-04_Static_Cowrie_Profiles"
MANIFEST_PATH = BUNDLE_DIR / "bundle_manifest.json"
USERDB_PATH = BUNDLE_DIR / "shared" / "userdb_ops_probe.txt"
VERIFY_SCRIPT_PATH = BUNDLE_DIR / "tools" / "verify_bundle.sh"


def _load_manifest() -> dict:
    return json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def test_ev04_manifest_invariants_and_design_only_honesty() -> None:
    manifest = _load_manifest()
    assert manifest["artifact_id"] == "EV-04"
    assert "DESIGN ONLY" in manifest["status"]
    assert manifest["target_asset_id"] == "DEC-01"
    assert manifest["variants_supported"] is False
    assert manifest["allowed_strategies"] == ["select_profile"]

    inv = manifest["fixed_invariants"]
    assert inv["fixed_hostname"] == "order-staging-01"
    assert inv["new_session_only"] is True
    assert inv["preserve_existing_sessions"] is True
    assert inv["zero_real_lab_ips_or_credentials"] is True
    assert inv["telemetry_sink_ip"] == "10.67.50.20"
    assert inv["telemetry_sink_ports"] == [1514, 1515]
    assert inv["no_restart_verified"] is False
    assert any("OD-07" in item for item in manifest["open_items"])


def test_ev04_profile_parity_file_digests_and_bundle_hashes() -> None:
    manifest = _load_manifest()
    profiles = manifest["profiles"]
    assert {p["profile_id"] for p in profiles} == {
        "cowrie-prof-base-v1",
        "cowrie-prof-med-v1",
        "cowrie-prof-high-v1",
    }

    for prof in profiles:
        pid = prof["profile_id"]
        prof_dir = BUNDLE_DIR / "profiles" / pid
        prof_json = json.loads((prof_dir / "PROFILE.json").read_text(encoding="utf-8"))

        for key in (
            "profile_id",
            "profile_version",
            "honeypot_type",
            "lure_tier",
            "marker_id",
            "design_bundle_digest",
        ):
            assert prof_json[key] == prof[key], f"{pid}: mismatch on {key}"

        if pid == "cowrie-prof-base-v1":
            assert prof["honeyfs_root"] is None
            assert prof_json["honeyfs_root"] is None
        else:
            assert prof_json["honeyfs_root"] == "honeyfs"

        listed_files = prof["files"]
        assert len(listed_files) == prof["file_count"]
        listed_paths = set()
        for entry in listed_files:
            rel = entry["path"]
            listed_paths.add(rel)
            raw = (prof_dir / rel).read_bytes()
            assert len(raw) == entry["bytes"], f"{pid}/{rel}: byte size mismatch"
            assert _sha256_bytes(raw) == entry["sha256"], f"{pid}/{rel}: SHA-256 mismatch"

        honeyfs_dir = prof_dir / "honeyfs"
        actual_rel_paths = sorted(
            p.relative_to(prof_dir).as_posix()
            for p in honeyfs_dir.rglob("*")
            if p.is_file()
        ) if honeyfs_dir.exists() else []
        assert set(actual_rel_paths) == listed_paths, f"{pid}: unlisted or missing honeyfs files"

        canonical_stream = b"".join(
            f"{rel}\0{_sha256_bytes((prof_dir / rel).read_bytes())}\n".encode("utf-8")
            for rel in actual_rel_paths
        )
        recomputed = "sha256:" + _sha256_bytes(canonical_stream)
        assert recomputed == prof["design_bundle_digest"], f"{pid}: bundle digest mismatch"


def test_ev04_markers_headers_and_zero_real_lab_ips() -> None:
    base_dir = BUNDLE_DIR / "profiles" / "cowrie-prof-base-v1" / "honeyfs"
    med_dir = BUNDLE_DIR / "profiles" / "cowrie-prof-med-v1" / "honeyfs"
    high_dir = BUNDLE_DIR / "profiles" / "cowrie-prof-high-v1" / "honeyfs"

    assert not (base_dir / "opt" / "staging").exists()
    assert (med_dir / "opt" / "staging" / "README.txt").is_file()
    assert not (med_dir / "opt" / "staging" / "backups" / "manifest.txt").exists()
    assert (high_dir / "opt" / "staging" / "README.txt").is_file()
    assert (high_dir / "opt" / "staging" / "backups" / "manifest.txt").is_file()

    med_first_line = (med_dir / "opt" / "staging" / "README.txt").read_text(encoding="utf-8").splitlines()[0]
    assert med_first_line == "# order-staging-01 routine notes (rev 1.0)"
    high_first_line = (
        (high_dir / "opt" / "staging" / "backups" / "manifest.txt").read_text(encoding="utf-8").splitlines()[0]
    )
    assert high_first_line == "# order-staging-01 backup manifest (rev 1.0)"

    lab_ip_re = re.compile(r"\b10\.67\.\d{1,3}\.\d{1,3}\b")
    for path in BUNDLE_DIR.glob("profiles/*/honeyfs/**/*"):
        if path.is_file():
            text = path.read_text(encoding="utf-8")
            assert not lab_ip_re.search(text), f"Real lab IP leaked in {path}"


def test_ev04_userdb_format_lf_and_governor_id_alignment() -> None:
    raw_userdb = USERDB_PATH.read_bytes()
    assert b"\r\n" not in raw_userdb
    entries = [
        line.strip()
        for line in raw_userdb.decode("utf-8").splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]
    assert entries == ["ops-probe:x:probe-only-not-a-credential"]
    parts = entries[0].split(":")
    assert len(parts) == 3 and not entries[0].startswith("{")

    assert b"\r\n" not in VERIFY_SCRIPT_PATH.read_bytes()

    readme_text = (BUNDLE_DIR / "README.txt").read_text(encoding="utf-8")
    assert "see the spec, section 8" in readme_text
    spec_text = (BUNDLE_DIR / "EV-04_static_cowrie_profile_bundle_spec.md").read_text(encoding="utf-8")
    assert "Kariim14/SCARD-Demo" in spec_text
    assert "AdaptiveCyberDefense/SCARD-System" not in spec_text

    manifest = _load_manifest()
    gov_profiles = build_default_lab9_catalogue().decoy_profiles
    for prof in manifest["profiles"]:
        pid = prof["profile_id"]
        assert pid in gov_profiles
        gov_spec = gov_profiles[pid]
        assert gov_spec.profile_version == prof["profile_version"]
        assert gov_spec.expected_profile_marker_ref == prof["marker_id"]
