"""F0 contract and no-effect rehearsal tests. No external targets or DB."""
import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from ai.predictor.baseline import FrequencyModel, validate_prediction
from ai.predictor.service import create_predictor_app
from ai.planner.root import evaluate_root, root_candidate, plan_record, build_observation_proposal
from ai.planner.service import create_planner_app
from contracts.ai_contracts import (CandidateActionRequest, OutcomeEstimate, PredictionResult,
                                    CS03_ALLOWED_DIMENSION_DETAIL_KEYS)
from contracts.state import StateSnapshot
from governor.policy import build_local_demo_catalogue
from scripts.generate_youssef_handoff import read_episode, generate

BASE = Path(__file__).resolve().parents[1]
FIT = BASE / "evidence/youssef_baseline_fit_seed41"
EVAL = BASE / "evidence/youssef_ev02_seed42"
HANDOFF = BASE / "evidence/youssef_handoff"
BUNDLE = json.loads((HANDOFF / "f0_root_handoff.json").read_text())
FIXED = "2026-12-21T13:00:00Z"


def objects():
    return (StateSnapshot.model_validate(BUNDLE["state"]), PredictionResult.model_validate(BUNDLE["prediction"]),
            CandidateActionRequest.model_validate(BUNDLE["candidate"]), OutcomeEstimate.model_validate(BUNDLE["estimate"]))


def model():
    fm, _, labels = read_episode(FIT)
    em, _, _ = read_episode(EVAL)
    return FrequencyModel.fit(fm, labels, held_out_group=em["split_group"])


def test_real_episode_reproducibility_and_feature_isolation():
    manifest, features, labels = read_episode(EVAL)
    assert manifest["same_seed_repeat_equal"]
    assert len(features) == len(labels) == 30
    assert sum(len(row["red_new_decisions"]) for row in labels) > 0
    for row in features:
        assert set(row) == {"episode_id", "cutoff_tick", "split_group", "blue_observations"}
        for obs in row["blue_observations"]:
            assert obs["source_id"].startswith("blue_agent_")
            assert set(obs) == {"source_id","visible_host_records","visible_process_records","missing"}


def test_fit_deterministic_and_group_isolation():
    assert model() == model()
    m, _, labels = read_episode(FIT)
    with pytest.raises(ValueError, match="group"):
        FrequencyModel.fit(m, labels, held_out_group=m["split_group"])


def test_exact_scope_and_abstain():
    state, _, _, _ = objects()
    result = model().predict(state, run_id=state.run_id, state_id=state.state_id,
                             prediction_id="p", created_at=FIXED)
    assert result.status == "abstain" and result.residual_probability is None
    assert not result.ranked_hypotheses
    with pytest.raises(ValueError, match="differs"):
        model().predict(state, run_id="other", state_id=state.state_id, prediction_id="p")
    with pytest.raises(ValueError, match="differs"):
        model().predict(state, run_id=state.run_id, state_id="other", prediction_id="p")


def test_partial_empirical_probabilities_and_order():
    state, pred, _, _ = objects()
    assert pred.status == "degraded" and pred.residual_probability is None
    assert len(pred.ranked_hypotheses) == 2
    assert pred.ranked_hypotheses[0].confidence == 7/13
    validate_prediction(pred, state)
    raw = pred.model_dump(mode="json")
    raw["status"]="ranked"
    raw["residual_probability"]=0
    with pytest.raises(ValueError, match="sum"):
        validate_prediction(PredictionResult.model_validate(raw),state)


def test_bad_rank_order_or_label_duplicate():
    state, pred, _, _ = objects()
    raw = pred.model_dump(mode="json")
    raw["ranked_hypotheses"][1]["action_label"] = raw["ranked_hypotheses"][0]["action_label"]
    with pytest.raises(ValueError,match="Duplicate"):
        validate_prediction(PredictionResult.model_validate(raw),state)
    raw = pred.model_dump(mode="json")
    raw["ranked_hypotheses"][0]["confidence"]=0.1
    with pytest.raises(ValueError,match="ordering"):
        validate_prediction(PredictionResult.model_validate(raw),state)


def test_no_future_references_and_stale_abstain():
    state,pred,_,_=objects()
    raw=pred.model_dump(mode="json")
    raw["supporting_observation_references"][0]["event_id"]="future"
    with pytest.raises(ValueError,match="cutoff"):
        validate_prediction(PredictionResult.model_validate(raw),state)
    raw=state.model_dump(mode="json")
    raw["uncertainty"]["stale_observations"]=raw["observation_references"]
    stale=StateSnapshot.model_validate(raw)
    result=model().predict(stale,run_id=stale.run_id,state_id=stale.state_id,prediction_id="stale",
                            resolved_paths={"run_id":stale.run_id,"state_id":stale.state_id,
                                            "paths":{"discover_service":["WS-01"]}})
    assert result.status=="abstain"


def test_root_candidate_uses_pinned_catalogue():
    state,pred,req,_=objects()
    c=root_candidate(state,pred,build_local_demo_catalogue(),req.candidate_action_id,
                     req.candidate.model_dump(mode="json"))
    assert c == req and c.hypothetical_context is None
    wrong=req.candidate.model_dump(mode="json")
    wrong["parameters"]["approved_source_reference"]="bad"
    with pytest.raises(ValueError,match="source"):
        root_candidate(state,pred,build_local_demo_catalogue(),"bad",wrong)


def test_a1_direct_c04_blocked():
    state,pred,_,_=objects()
    with pytest.raises(ValueError):
        root_candidate(state,pred,build_local_demo_catalogue(),"bad",
                       {"action_type":"A1_activate_decoy","target_id":"DEC-01","ttl_seconds":300,
                        "parameters":{"profile_reference":"base","profile_version":"v1","permitted_variant":None}})


def test_actual_omar_echo_schema_aligned_but_incomplete():
    state,pred,req,est=objects()
    assert set(est.dimension_details) <= CS03_ALLOWED_DIMENSION_DETAIL_KEYS
    p=plan_record(state,pred,req,est,"plan")
    assert p["status"]=="incomplete" and p["automatic_proposal"] is None
    assert not p.get("unselected_detail_keys")
    assert set(p["reasons"]) == {"service_impact_unknown", "resource_cost_unknown", "information_gain_unknown"}
    assert not p["ranked_plans"] and p["score"] is None
    with pytest.raises(ValueError,match="context"):
        build_observation_proposal(state,pred,req,est,plan_id="p",action_id="a",policy_reference="policy",
                                   created_at=FIXED,evidence_objective_confirmed=True)


def test_unselected_dimension_rejected_after_schema_alignment():
    _,_,req,est=objects()
    raw=est.model_dump(mode="json")
    raw["dimension_details"]["modeled_paths_after"] = {
        "status":"estimated","value":0,"unit":"count"}
    # The frozen shared model now rejects obsolete diagnostic fields before ranking.
    with pytest.raises(ValueError,match="unselected keys"):
        evaluate_root(req,raw)


def test_echo_mismatch_and_missing_estimate():
    _,_,req,est=objects()
    assert evaluate_root(req,None)["status"]=="blocked"
    for key in ("run_id","state_id","candidate_action_id"):
        raw=est.model_dump(mode="json")
        raw[key]="other"
        with pytest.raises(ValueError,match="echo"):
            evaluate_root(req,raw)
    raw=est.model_dump(mode="json")
    raw["candidate_fingerprint"]="wrong"
    with pytest.raises(ValueError,match="fingerprint"):
        evaluate_root(req,raw)


def test_unselected_score_and_unknown_not_zero():
    _,_,req,est=objects()
    raw=est.model_dump(mode="json")
    raw["dimension_details"]={}
    assert evaluate_root(req,raw)["status"]=="incomplete"
    result=evaluate_root(req,raw)
    assert result["raw_dimensions"]["service_impact"]["value"] is None
    assert result["score"] is None


def test_c02_route_auth_scope_replay_and_conflict():
    state,_,_,_=objects()
    auth=lambda token,r,scope: token=="Bearer fixture" and r==state.run_id
    client=TestClient(create_predictor_app(model(),lambda r,s:state,auth))
    url=f"/api/v1/runs/{state.run_id}/ai/predictions"
    body={"schema_version":"1.0","state_id":state.state_id,"prediction_id":"p"}
    assert client.post(url,json=body).status_code==403
    headers={"Authorization":"Bearer fixture"}
    first=client.post(url,json=body,headers=headers)
    assert first.status_code==201
    replay=client.post(url,json=body,headers=headers)
    assert replay.status_code==200 and replay.json()==first.json()
    assert client.post(url,json={**body,"state_id":"other"},headers=headers).status_code==409
    assert client.get(url+"/p",headers=headers).json()==first.json()


def test_c04_route_auth_replay_and_conflict():
    state,pred,req,est=objects()
    auth=lambda token,r,scope: token=="Bearer fixture" and r==state.run_id
    client=TestClient(create_planner_app(lambda r,s:state,lambda r,p:pred,
                                        lambda s,p:(req,est),auth))
    url=f"/api/v1/runs/{state.run_id}/ai/plans"
    body={"schema_version":"1.0","state_id":state.state_id,"prediction_id":pred.prediction_id,"plan_id":"p"}
    assert client.post(url,json=body).status_code==403
    headers={"Authorization":"Bearer fixture"}
    first=client.post(url,json=body,headers=headers)
    assert first.status_code==201 and first.json()["status"]=="incomplete"
    assert client.post(url,json=body,headers=headers).status_code==200
    assert client.post(url,json={**body,"prediction_id":"other"},headers=headers).status_code==409
    assert client.get(url+"/p",headers=headers).json()==first.json()


def test_handoff_regeneration_and_comparison(tmp_path):
    bundle=generate(FIT,EVAL,tmp_path,timestamp=FIXED)
    report=json.loads((tmp_path/"comparison_report.json").read_text())
    assert report["accuracy_claimed"] is False and report["counts"]["abstain"]==13
    assert report["denominator_total_cases"]==13
    assert bundle["proposal"] is None and bundle["plan"]["status"]=="incomplete"
    assert set(bundle["estimate"]["dimension_details"]) <= CS03_ALLOWED_DIMENSION_DETAIL_KEYS
    assert not bundle["plan"].get("unselected_detail_keys")
    assert bundle["plan"]["score"] is None
