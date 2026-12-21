"""Sanitized CS/C07/C08/C09 evidence audit & correlation report (Work Order O02).

Reads actual sanitized artifacts in `evidence/` (never fabricates missing rows),
separates F0/F1 vs local laptop F2 prototype vs formal university D09, verifies
run/action/attempt/execution/verification correlation, confirms rejected non-dispatch
and ACK != containment, and produces an honest EV-01..EV-10 cross-reference matrix.
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime
from pathlib import Path
from typing import Any

from contracts.ai_contracts import TrialOutcome
from evaluation.metrics import compute_fsr, compute_tvc_summary, compute_vcr


def _sha256_file(path: Path) -> str:
    return "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()


def _parse_utc(ts: str) -> datetime:
    return datetime.fromisoformat(ts.replace("Z", "+00:00"))


def _audit_f0_c07(ev07_1_path: Path, ev07_3_path: Path) -> dict[str, Any]:
    if not ev07_1_path.exists() or not ev07_3_path.exists():
        return {"status": "MISSING", "checks": {}}

    ev07_1 = json.loads(ev07_1_path.read_text(encoding="utf-8-sig"))
    ev07_3 = json.loads(ev07_3_path.read_text(encoding="utf-8-sig"))

    prov1 = ev07_1.get("provenance", {})
    prov3 = ev07_3.get("provenance", {})
    pos_grant = ev07_3.get("positive_grant", {})
    rej_branch = ev07_3.get("rejected_branch_grant_absent", {})

    decisions = ev07_1.get("decisions", [])
    observed_verdicts = {d.get("branch"): d.get("observed") for d in decisions}

    checks = {
        "evidence_mode_is_f0_synthetic": (
            prov1.get("evidence_mode") == "F0_synthetic_unit_test"
            and prov3.get("evidence_mode") == "F0_synthetic_unit_test"
        ),
        "live_lab_evidence_false": (
            prov1.get("live_lab_evidence") is False and prov3.get("live_lab_evidence") is False
        ),
        "run_id_correlated": prov1.get("run_id") == prov3.get("run_id"),
        "admit_and_reject_present": (
            "ADMIT" in observed_verdicts.values() and "REJECT" in observed_verdicts.values()
        ),
        "positive_grant_offline_verified": pos_grant.get("offline_verification", {}).get("valid") is True,
        "rejected_branch_zero_grant": rej_branch.get("signed_grant_issued") is False,
    }

    return {
        "status": "VERIFIED_F0_SYNTHETIC" if all(checks.values()) else "CHECK_FAILED",
        "evidence_mode": prov1.get("evidence_mode"),
        "live_lab_evidence": prov1.get("live_lab_evidence"),
        "run_id": prov1.get("run_id"),
        "policy_version": prov1.get("policy_version"),
        "catalog_version": prov1.get("catalog_version"),
        "files": {
            ev07_1_path.name: _sha256_file(ev07_1_path),
            ev07_3_path.name: _sha256_file(ev07_3_path),
        },
        "checks": checks,
    }


def _audit_local_f2_m07(m07_path: Path) -> dict[str, Any]:
    if not m07_path.exists():
        return {"status": "NOT RUN", "checks": {}, "preliminary_metrics": {}}

    manifest = json.loads(m07_path.read_text(encoding="utf-8-sig"))
    gw = manifest.get("gw01_evidence", {})
    c07 = gw.get("c07_evidence", {})
    rej = gw.get("reject_branch", {})
    allow = gw.get("allow_branch", {})
    post = gw.get("postcheck", {})
    ver = manifest.get("ver01_evidence", {})

    run_id = gw.get("run_id")
    allow_action_id = allow.get("action_id")
    allow_attempt_id = allow.get("attempt_id")
    allow_auth_id = allow.get("authorization_id")
    allow_exec_id = allow.get("execution_id")
    ver_id = ver.get("verification_id")

    grant_meta = c07.get("grant_metadata", {})
    admit_dec = c07.get("admit_decision", {})
    reject_dec = c07.get("reject_decision", {})
    audit_chain = c07.get("audit_chain", {})
    ledger_after_allow = allow.get("ledger_after_allow", {})

    checks = {
        "classification_distinguished_from_formal_d09": (
            manifest.get("run_classification") == "local_laptop_f2_prototype_not_formal_d09"
        ),
        "real_c07_engine_recorded": c07.get("governor_engine") == "real_kareem_c07",
        "c07_audit_chain_verified": audit_chain.get("chain_verified") is True,
        "ephemeral_private_keys_wiped": gw.get("ephemeral_private_keys_wiped") is True,
        "rejected_branch_non_dispatch_zero_rows": (
            reject_dec.get("decision") == "REJECT"
            and reject_dec.get("dispatched_to_gw01") is False
            and reject_dec.get("gw01_ledger_rows_after_reject") == 0
            and rej.get("ledger_rows_after_reject") == 0
        ),
        "tamper_probe_rejected_403_zero_rows": (
            c07.get("tamper_probe", {}).get("http_status") == 403
            and c07.get("tamper_probe", {}).get("gw01_ledger_rows_after_tamper") == 0
        ),
        "exactly_one_permitted_gateway_action": (
            ledger_after_allow.get("executions_total") == 1
            and ledger_after_allow.get("allow_rows") == 1
            and ledger_after_allow.get("reject_rows") == 0
        ),
        "run_action_attempt_auth_correlated": (
            bool(run_id)
            and admit_dec.get("action_id") == allow_action_id
            and grant_meta.get("attempt_id") == allow_attempt_id
            and grant_meta.get("authorization_id") == allow_auth_id
            and bool(allow_exec_id)
            and bool(ver_id)
            and (allow_action_id in ver_id)
            and (allow_attempt_id in ver_id)
        ),
        "ack_explicitly_not_proof_of_containment": (
            allow.get("actuator_status") == "accepted_applied"
            and allow.get("proof_of_containment") is False
        ),
        "independent_verification_sustained_10s_verified": (
            ver.get("final_classification") == "verified_effective"
            and ver.get("sustained_window_passed") is True
            and (ver.get("sustained_window_elapsed_seconds") or 0)
            >= (ver.get("sustained_window_required_seconds") or 10)
            and ver.get("all_cycle_signatures_verified") is True
            and ver.get("final_result_signature_verified") is True
            and gw.get("allow_branch", {}).get("gw01_source_signature_verified") is True
        ),
        "ws01_paired_dataplane_drop_observed": (
            manifest.get("ws01_pre_probe_http_200") is True
            and manifest.get("ws01_post_probe_blocked") is True
            and (post.get("nft_drop", {}).get("packets_dropped") or 0) > 0
        ),
    }

    # Build preliminary TrialOutcome (strictly labeled local_laptop_f2_prototype_not_formal_d09)
    # Note: manifest does not carry a separate incident_alert_timestamp_utc, so TVC remains null
    # (never invented from started_at_utc or applied_at_utc!).
    completed_utc = ver.get("sustained_window_completed_at_utc") or ver.get("verified_at")
    finalized_utc = manifest.get("finished_at_utc") or completed_utc

    trial = TrialOutcome.model_validate(
        {
            "schema_version": "1.0",
            "run_id": run_id,
            "outcome_id": f"out-{run_id}",
            "objective_reference": "obj-d16-local-prototype-a2-ws01-app01",
            "applicability": "applicable",
            "validity": "valid",
            "classification": ver.get("final_classification"),
            "exclusion_reference": None,
            "objective_rule_version": "c12-o02-prelim-v0.1",
            "supporting_verification_references": [ver_id] if ver_id else [],
            "evidence_references": [
                {"record_type": "ExecutionResult", "record_id": allow_exec_id},
                {"record_type": "VerificationResult", "record_id": ver_id},
            ],
            "sustained_window_completed_at_utc": (
                completed_utc if ver.get("final_classification") == "verified_effective" else None
            ),
            "tvc_seconds": None,  # Incident alert timestamp not present in manifest; never fabricated
            "finalized_at": finalized_utc,
            "reason_code": ver.get("verdict_reason_code") or "unknown",
            "metric_config_reference": "c12-o02-prelim-v0.1",
            "evidence_mode": "local_laptop_f2_prototype_not_formal_d09",
        }
    )

    # Also compute elapsed enforcement->verification window (descriptive only, NOT TVC!)
    applied_utc = allow.get("applied_at_utc")
    apply_to_verified_s = (
        round((_parse_utc(completed_utc) - _parse_utc(applied_utc)).total_seconds(), 3)
        if applied_utc and completed_utc
        else None
    )

    preliminary_metrics = {
        "evidence_mode": "local_laptop_f2_prototype_not_formal_d09",
        "formal_d09_evaluation": False,
        "vcr": compute_vcr([trial]),
        "tvc": compute_tvc_summary([trial]),
        "tvc_note": (
            "tvc_seconds is intentionally null because m07_local_prototype_manifest.json does not "
            "record an authoritative incident_alert_timestamp_utc; apply_to_verified_seconds is "
            "reported separately as descriptive latency only."
        ),
        "apply_to_verified_seconds_descriptive": apply_to_verified_s,
        "fsr": compute_fsr(
            [
                {
                    "run_id": run_id,
                    "action_id": allow_action_id,
                    "attempt_id": allow_attempt_id,
                    "execution_id": allow_exec_id,
                    "actuator_status": allow.get("actuator_status"),
                    "final_classification": ver.get("final_classification"),
                }
            ]
        ),
    }

    return {
        "status": "VERIFIED_LOCAL_F2_PROTOTYPE" if all(checks.values()) else "CHECK_FAILED",
        "run_classification": manifest.get("run_classification"),
        "formal_d09_evidence": False,
        "file": {m07_path.name: _sha256_file(m07_path)},
        "correlation": {
            "run_id": run_id,
            "rejected_action_id": reject_dec.get("action_id"),
            "allowed_action_id": allow_action_id,
            "attempt_id": allow_attempt_id,
            "authorization_id": allow_auth_id,
            "execution_id": allow_exec_id,
            "verification_id": ver_id,
        },
        "checks": checks,
        "preliminary_metrics": preliminary_metrics,
        "trial_outcome": trial.model_dump(mode="json"),
    }


def audit_repo_evidence(repo_root: Path) -> dict[str, Any]:
    """Audit existing sanitized repository evidence and produce honest EV cross-references."""
    evidence_dir = repo_root / "evidence"
    f0_c07 = _audit_f0_c07(
        evidence_dir / "EV-07.1_f0_decision_audit.json",
        evidence_dir / "EV-07.3_f0_grant_metadata.json",
    )
    local_f2_m07 = _audit_local_f2_m07(evidence_dir / "m07_local_prototype_manifest.json")

    ev_matrix = {
        "EV-02": {
            "owner": "Youssef",
            "status": "NOT RUN",
            "evidence_mode": None,
            "note": "Awaiting Youssef simulator episode export; never fabricated.",
        },
        "EV-03": {
            "owner": "Youssef (C02) + Omar (C03)",
            "status": "PARTIAL_F0_C03_ONLY",
            "evidence_mode": "F0_synthetic_unit_test",
            "note": (
                "Omar C03 typed counterfactual estimator (O01) verified in F0; "
                "Youssef C02 prediction artifact still NOT RUN."
            ),
        },
        "EV-04": {
            "owner": "Ali / Mahmoud",
            "status": "NOT RUN",
            "evidence_mode": None,
            "note": "Static Cowrie DEC-01 artifact not yet captured in repo; never fabricated.",
        },
        "EV-05_EV-06": {
            "owner": "Husseini",
            "status": "REFERENCED_IN_H07_F0_F1",
            "evidence_mode": "F1_software_rehearsal",
            "note": "Reported in docs/H07_Integration_Handoff_Return_Report.md (PostgreSQL 17.12 F0/F1).",
        },
        "EV-07.1_EV-07.3": {
            "owner": "Kareem",
            "status": f0_c07["status"],
            "evidence_mode": f0_c07.get("evidence_mode"),
            "note": "Audited directly from evidence/EV-07.1_f0_decision_audit.json and EV-07.3_f0_grant_metadata.json.",
        },
        "EV-08.2_EV-09.2_EV-10.1_EV-10.2": {
            "owner": "Mahmoud + Kareem",
            "status": local_f2_m07["status"],
            "evidence_mode": local_f2_m07.get("run_classification"),
            "note": (
                "Audited directly from evidence/m07_local_prototype_manifest.json "
                "(local laptop F2 4-VM prototype; NOT formal university D09)."
            ),
        },
    }

    return {
        "schema_version": "1.0",
        "audit_scope": "project1_o02_preliminary_evidence_audit",
        "formal_d09_established": False,
        "f0_c07_audit": f0_c07,
        "local_f2_m07_audit": local_f2_m07,
        "evidence_slot_cross_reference": ev_matrix,
    }
