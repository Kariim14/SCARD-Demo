"""C02 Project I empirical next-decision baseline (not calibrated Gradient Boosting)."""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timezone
import math

from contracts.ai_contracts import PredictionResult
from contracts.state import StateSnapshot
from .cage_episode import LABEL_MAP, MODEL_VERSION, digest

VOCABULARY = tuple(sorted(set(LABEL_MAP.values())))
TARGET_AGENT = "red_agent_0"


def observation_key(ref):
    return ref.run_id, ref.source_id, ref.event_id


def validate_prediction(prediction: PredictionResult, state: StateSnapshot):
    if (prediction.run_id, prediction.state_id) != (state.run_id, state.state_id):
        raise ValueError("Prediction does not match the exact committed snapshot")
    if prediction.horizon_steps != 1:
        raise ValueError("Project I predicts one decision")
    rows = prediction.ranked_hypotheses
    labels = [row.action_label for row in rows]
    if len(set(labels)) != len(labels) or not set(labels) <= set(VOCABULARY):
        raise ValueError("Duplicate/unselected action labels")
    scores = [row.confidence for row in rows]
    if any(not math.isfinite(x) or not 0 <= x <= 1 for x in scores):
        raise ValueError("Invalid probability")
    if [r.rank for r in rows] != list(range(1, len(rows) + 1)) or scores != sorted(scores, reverse=True):
        raise ValueError("Invalid probability ordering")
    if not set(map(observation_key, prediction.supporting_observation_references)) <= set(map(observation_key, state.observation_references)):
        raise ValueError("Prediction references evidence outside snapshot cutoff")
    residual = prediction.residual_probability
    if prediction.status == "abstain":
        if rows or residual is not None:
            raise ValueError("Abstention must not assert probability")
    elif prediction.status == "ranked":
        if not rows or residual is None or not math.isclose(sum(scores) + residual, 1, abs_tol=1e-9):
            raise ValueError("Ranked distribution must sum to one")
    elif sum(scores) > 1 + 1e-9 or (residual is not None and
            not math.isclose(sum(scores) + residual, 1, abs_tol=1e-9)):
        raise ValueError("Invalid degraded distribution")
    return prediction


@dataclass(frozen=True)
class FrequencyModel:
    counts: tuple[tuple[str, int], ...]
    total: int
    fit_group: str
    config_reference: str

    @classmethod
    def fit(cls, manifest, labels, *, held_out_group):
        if manifest["split_group"] == held_out_group:
            raise ValueError("Train and evaluation group must differ")
        if digest(labels) != manifest["evaluation_labels_sha256"]:
            raise ValueError("Label digest mismatch")
        if not all(row["episode_id"] == manifest["episode_id"] for row in labels):
            raise ValueError("Cross-episode training labels")
        native = [d["native_action_label"] for row in labels for d in row["red_new_decisions"]
                  if d["agent_id"] == TARGET_AGENT and d["native_action_label"] is not None]
        counts = Counter(LABEL_MAP[a] for a in native if a in LABEL_MAP)
        config = {"version": MODEL_VERSION, "fit_group": manifest["split_group"],
                  "fit_labels_sha256": manifest["evaluation_labels_sha256"], "target_agent": TARGET_AGENT,
                  "counts": dict(counts), "total_known_native_decisions": len(native),
                  "vocabulary": VOCABULARY, "calibrated": False}
        return cls(tuple(sorted(counts.items())), len(native), manifest["split_group"],
                   "sha256:" + digest(config))

    def predict(self, state: StateSnapshot, *, run_id, state_id, prediction_id,
                resolved_paths=None, created_at=None):
        """Input is only the exact snapshot plus separately resolved defender-visible path hypotheses.

        Resolved paths must come from a trusted caller's graph projection at the same cutoff.
        An unresolved mapping, stale/noisy/pending evidence, or absent sensor/graph reference
        produces abstain. No evaluator labels are accepted here.
        """
        if (run_id, state_id) != (state.run_id, state.state_id):
            raise ValueError("Requested run/state differs from snapshot")
        now = created_at or datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
        bad = state.uncertainty
        missing = (not state.asset_context.reachability_reference or not state.attack_graph_reference
                   or not state.dependency_reference or not bad.sensor_health_reference
                   or not state.observation_references or not state.asset_context.inventory_reference
                   or not state.asset_context.trust_boundary_reference or bool(bad.conflicts)
                   or bool(bad.stale_observations or bad.delayed_observations or bad.noisy_observations
                           or bad.unknown_freshness_observations or bad.pending_observations))
        rows = []
        if not missing and self.total and resolved_paths:
            # Path resolver is explicitly scoped to this snapshot; no implicit mapping of CAGE hosts.
            if (resolved_paths["run_id"], resolved_paths["state_id"]) != (run_id, state_id):
                raise ValueError("Resolved path scope mismatch")
            for label, count in sorted(self.counts, key=lambda x: (-x[1], x[0])):
                path = resolved_paths["paths"].get(label)
                if path:
                    rows.append({"rank": len(rows) + 1, "action_label": label,
                                 "path_asset_ids": path, "confidence": count / self.total})
        status = "degraded" if rows else "abstain"
        rationale = ("Uncalibrated empirical frequency baseline from disjoint seed; paths resolved "
                     "from defender-visible snapshot. Not an authorization or calibrated forecast." if rows else
                     "Abstain: insufficient trustworthy evidence, unresolved graph/asset mapping, "
                     "or no supported prior observations. No probabilities invented.")
        prediction = PredictionResult.model_validate({
            "schema_version": "1.0", "run_id": run_id, "state_id": state_id,
            "prediction_id": prediction_id, "created_at": now, "model_version": MODEL_VERSION,
            "config_reference": self.config_reference, "status": status, "horizon_steps": 1,
            "ranked_hypotheses": rows,
            "residual_probability": None,
            "supporting_observation_references": [r.model_dump(mode="json") for r in state.observation_references],
            "rationale": rationale})
        return validate_prediction(prediction, state)
