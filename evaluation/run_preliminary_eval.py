"""Replayable offline CLI for GP-0067 O02 Preliminary Evaluation & Evidence Audit.

Usage (Windows PowerShell):
    .\\.venv\\Scripts\\python.exe -m evaluation.run_preliminary_eval
    .\\.venv\\Scripts\\python.exe -m evaluation.run_preliminary_eval --predictions-json path\\to\\youssef_preds.json

Never fabricates missing peer artifacts; reports NOT RUN explicitly when
Youssef's prediction/simulator export is not yet supplied.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

from evaluation.evidence_audit import audit_repo_evidence
from evaluation.prediction_eval import (
    load_and_evaluate_predictions,
    load_and_evaluate_predictions_from_bytes,
)


def run_preliminary_evaluation(
    repo_root: Path,
    *,
    predictions_json: Path | None = None,
    predictions_bytes: bytes | None = None,
    predictions_source_label: str | None = None,
    predictions_source_commit: str | None = None,
) -> dict[str, Any]:
    if predictions_bytes is not None:
        pred_report = load_and_evaluate_predictions_from_bytes(
            predictions_bytes,
            source_label=predictions_source_label or "in_memory_predictions.json",
            source_commit=predictions_source_commit,
        )
    else:
        pred_report = load_and_evaluate_predictions(
            predictions_json,
            source_label=predictions_source_label,
            source_commit=predictions_source_commit,
        )
    evidence_report = audit_repo_evidence(repo_root)
    return {
        "schema_version": "1.0",
        "report_type": "GP0067_O02_Preliminary_Evaluation",
        "formal_d09_established": False,
        "prediction_comparison": pred_report,
        "existing_evidence_audit": evidence_report,
    }


def render_markdown_summary(report: dict[str, Any]) -> str:
    pred = report["prediction_comparison"]
    ev = report["existing_evidence_audit"]
    f0 = ev["f0_c07_audit"]
    m07 = ev["local_f2_m07_audit"]
    matrix = ev["evidence_slot_cross_reference"]

    lines = [
        "# GP-0067 O02 — Preliminary Evaluation & Evidence Audit Report",
        "",
        "> **Honesty Boundary:** `formal_d09_established = false`. Local F0/F1/F2 prototype artifacts only.",
        "",
        "## 1. One-Step Prediction vs Simulator Next Action (Youssef C02)",
        f"- **Status:** `{pred['status']}`",
        f"- **Accuracy claimed:** `{pred['accuracy_claimed']}`",
        f"- **Denominator (total cases):** `{pred['denominator_total_cases']}`",
        f"- **Counts:** `{pred['counts']}` | **Coverage:** `{pred['coverage_ratio']}`",
    ]
    if pred.get("source_file"):
        src_line = f"- **Source:** `{pred['source_file']}`"
        if pred.get("source_commit"):
            src_line += f" (commit `{pred['source_commit'][:12]}`)"
        if pred.get("source_sha256"):
            src_line += f", digest `{pred['source_sha256']}`"
        lines.append(src_line)
    if pred.get("reason"):
        lines.append(f"- **Note:** {pred['reason']}")

    lines.extend(
        [
            "",
            "## 2. Existing Sanitized Repository Evidence Audit",
            f"- **F0 C07 (`EV-07.1` / `EV-07.3`):** `{f0['status']}` (mode: `{f0.get('evidence_mode')}`, run: `{f0.get('run_id')}`)",
            f"- **Local F2 M07 (`m07_local_prototype_manifest.json`):** `{m07['status']}` (classification: `{m07.get('run_classification')}`)",
        ]
    )
    if m07.get("correlation"):
        corr = m07["correlation"]
        lines.append(
            f"  - Correlated IDs: `run={corr['run_id']}`, `allow_action={corr['allowed_action_id']}`, "
            f"`attempt={corr['attempt_id']}`, `exec={corr['execution_id']}`, `ver={corr['verification_id']}`"
        )
        pm = m07["preliminary_metrics"]
        lines.append(
            f"  - Preliminary local F2 metrics (NOT formal D09): "
            f"VCR=`{pm['vcr']['vcr_percent']}%` ({pm['vcr']['numerator_verified_effective']}/{pm['vcr']['denominator_valid_applicable']}), "
            f"FSR=`{pm['fsr']['fsr_percent']}%` ({pm['fsr']['numerator_failed_or_unverified']}/{pm['fsr']['denominator_controller_applied']}), "
            f"TVC=`{pm['tvc']['status']}` (alert timestamp absent; apply->verified={pm['apply_to_verified_seconds_descriptive']}s)"
        )

    lines.extend(
        [
            "",
            "## 3. Evidence Slot Cross-Reference (Never Filling Missing Rows)",
            "| Slot | Owner | Status | Mode | Notes |",
            "|---|---|---|---|---|",
        ]
    )
    for slot, info in matrix.items():
        lines.append(
            f"| `{slot}` | {info['owner']} | `{info['status']}` | `{info['evidence_mode']}` | {info['note']} |"
        )
    lines.append("")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run GP-0067 O02 offline preliminary evaluation report.")
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=Path(__file__).resolve().parents[1],
        help="Path to SCARD-Demo repository root.",
    )
    parser.add_argument(
        "--predictions-json",
        type=Path,
        default=None,
        help="Optional path to Youssef one-step prediction vs simulator export JSON.",
    )
    parser.add_argument(
        "--output-json",
        type=Path,
        default=None,
        help="Optional output path to write full JSON report.",
    )
    parser.add_argument(
        "--output-md",
        type=Path,
        default=None,
        help="Optional output path to write Markdown summary.",
    )
    args = parser.parse_args(argv)

    report = run_preliminary_evaluation(args.repo_root, predictions_json=args.predictions_json)
    md = render_markdown_summary(report)

    if args.output_json is not None:
        args.output_json.parent.mkdir(parents=True, exist_ok=True)
        args.output_json.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    if args.output_md is not None:
        args.output_md.parent.mkdir(parents=True, exist_ok=True)
        args.output_md.write_text(md, encoding="utf-8")

    print(md)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
