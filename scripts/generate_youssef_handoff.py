"""Replay C02 evidence and C04/C03 F0 handoff without DB or enforcement."""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path

from ai.predictor.baseline import FrequencyModel, TARGET_AGENT
from ai.predictor.cage_episode import digest
from ai.planner.root import root_candidate, plan_record
from ai.estimator.service import OutcomeEstimatorService
from contracts.state import StateSnapshot
from evaluation.prediction_eval import PredictionComparisonCase, evaluate_one_step_predictions
from governor.policy import build_local_demo_catalogue


def read_episode(path):
    load = lambda name: json.loads((path / (name + ".json")).read_text(encoding="utf-8"))
    manifest, features, labels = load("manifest"), load("defender_features"), load("evaluation_labels")
    if digest(features) != manifest["features_sha256"] or digest(labels) != manifest["evaluation_labels_sha256"]:
        raise ValueError("Episode digest mismatch")
    if not manifest["same_seed_repeat_equal"]:
        raise ValueError("Reproducibility not established")
    if [r["cutoff_tick"] for r in features] != list(range(manifest["steps"])) or [
            r["cutoff_tick"] for r in labels] != list(range(manifest["steps"])):
        raise ValueError("Invalid cutoff sequence")
    if any(r["episode_id"] != manifest["episode_id"] for r in features + labels):
        raise ValueError("Episode identity drift")
    return manifest, features, labels


def snapshot(run_id, state_id, refs, timestamp, *, graph_refs=None, revision=1):
    graph_refs = graph_refs or {}
    assets = {
        "inventory_reference": graph_refs.get("inventory_reference"),
        "reachability_reference": graph_refs.get("reachability_reference"),
        "trust_boundary_reference": graph_refs.get("trust_boundary_reference"),
    }
    risk = {k: None for k in ("attacker_estimate_reference", "defensive_context_reference", "deception_context_reference")}
    fields = {k: graph_refs.get(k) for k in ("attack_graph_reference", "dependency_reference")}
    refs_to_check = {**fields, **{"asset_context."+k: v for k,v in assets.items()},
                     **{"risk_context."+k: v for k,v in risk.items()},
                     "uncertainty.sensor_health_reference": graph_refs.get("sensor_health_reference")}
    return StateSnapshot.model_validate({
        "schema_version":"1.0", "run_id":run_id, "state_id":state_id, "revision":revision,
        "created_at":timestamp, "asset_context":assets, **fields, "risk_context":risk,
        "uncertainty":{"missing":[k for k,v in refs_to_check.items() if v is None],
                       "stale_observations":[], "delayed_observations":[], "noisy_observations":[],
                       "unknown_freshness_observations":[], "pending_observations":[], "conflicts":[],
                       "sensor_health_reference": graph_refs.get("sensor_health_reference")},
        "observation_references":refs, "verification_references":[]})


def generate(fit_dir, eval_dir, output, *, timestamp=None):
    timestamp = timestamp or datetime.now(timezone.utc).isoformat().replace("+00:00","Z")
    fm, _, fl = read_episode(fit_dir)
    em, features, labels = read_episode(eval_dir)
    model = FrequencyModel.fit(fm, fl, held_out_group=em["split_group"])
    predictions = []
    states = []
    # Produce all predictions before joining evaluation labels; no future leakage.
    for row in features:
        tick = row["cutoff_tick"]
        run_id = em["episode_id"]
        refs = [{"run_id":run_id,"source_id":o["source_id"],"event_id":f"blue-cutoff-{tick}-{o['source_id']}"}
                for o in row["blue_observations"]]
        state = snapshot(run_id, f"offline-cutoff-{tick}", refs, timestamp, revision=tick+1)
        pred = model.predict(state, run_id=run_id, state_id=state.state_id,
                             prediction_id=f"pred-{tick}", created_at=timestamp)
        predictions.append(pred)
        states.append(state.model_dump(mode="json"))
    cases = []
    for prediction, row in zip(predictions, labels, strict=True):
        relevant = [d for d in row["red_new_decisions"] if d["agent_id"] == TARGET_AGENT]
        if not relevant:
            continue  # no new decision; not a prediction trial
        actual = relevant[0]["mapped_label"]
        cases.append(PredictionComparisonCase(case_id=f"{em['episode_id']}-{row['cutoff_tick']}",
                                              prediction=prediction, actual_next_action=actual,
                                              actual_next_asset=None, simulator_source="cyborg_cage4"))
    # Separate, clearly labelled F0 schema/interop exercise. This is NOT a CAGE->lab9 mapping.
    catalog = build_local_demo_catalogue()
    run_id = "youssef-f0-root-001"
    state = snapshot(run_id, "youssef-f0-state-001",
                     [{"run_id":run_id,"source_id":"MON-01","event_id":"fixture-evidence-001"}], timestamp,
                     graph_refs={"inventory_reference": catalog.inventory_reference,
                                 "dependency_reference": catalog.dependency_reference,
                                 "reachability_reference":"fixture-reachability",
                                 "trust_boundary_reference":"fixture-boundaries",
                                 "attack_graph_reference":"fixture-attack-graph",
                                 "sensor_health_reference":"fixture-sensor-health"})
    pred = model.predict(state, run_id=run_id, state_id=state.state_id,
                         prediction_id="youssef-f0-pred-001", created_at=timestamp,
                         resolved_paths={"run_id":run_id,"state_id":state.state_id,
                                         "paths":{"discover_service":["WS-01","APP-01"],
                                                  "attempt_remote_service_access":["WS-01","APP-01"]}})
    request = root_candidate(state, pred, catalog, "youssef-f0-candidate-001",
                             {"target_id":"WS-01","action_type":"A0_observe","ttl_seconds":300,
                              "parameters":{"evidence_objective":"collect additional bounded evidence",
                                            "approved_source_reference":"MON-01"}})
    estimate = OutcomeEstimatorService(catalog).estimate(request, state, pred,
                                                        estimate_id="youssef-f0-estimate-001")
    plan = plan_record(state,pred,request,estimate,"youssef-f0-plan-001")
    bundle = {"classification":"F0_synthetic_unit_test", "live_lab_evidence":False,
              "physical_effect_invoked":False, "formal_d09_evidence":False,
              "state":state.model_dump(mode="json"),"prediction":pred.model_dump(mode="json"),
              "candidate":request.model_dump(mode="json"), "estimate":estimate.model_dump(mode="json"),
              "plan":plan, "proposal":None,
              "reason":"No supported full ranking/automation; C03 unknowns are preserved; H08 pending."}
    output.mkdir(parents=True, exist_ok=True)
    exports = {"model_manifest":{"model_version":"c02-frequency-baseline-v1",
                                 "fit_group":model.fit_group,"evaluation_group":em["split_group"],
                                 "counts":dict(model.counts),"total":model.total,
                                 "config_reference":model.config_reference,"calibrated":False},
               "ev03_offline_states":states,
               "ev03_predictions":[p.model_dump(mode="json") for p in predictions],
               "predictions_for_omar":[c.model_dump(mode="json") for c in cases],
               "comparison_report":evaluate_one_step_predictions(cases),
               "f0_root_handoff":bundle}
    for name, data in exports.items():
        (output / (name+".json")).write_text(json.dumps(data,indent=2,sort_keys=True)+"\n",encoding="utf-8")
    (output / "digests.json").write_text(json.dumps({name: digest(data) for name,data in exports.items()},
                                                  indent=2,sort_keys=True)+"\n",encoding="utf-8")
    print("C02",len(predictions),"predictions; paired decisions",len(cases),"C04",plan["status"])
    return bundle


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--fit",type=Path,required=True)
    p.add_argument("--evaluate",type=Path,required=True)
    p.add_argument("--output",type=Path,required=True)
    a=p.parse_args()
    generate(a.fit,a.evaluate,a.output)
