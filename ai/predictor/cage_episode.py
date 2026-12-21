"""Pinned CAGE4 synthetic observation collection. No live connectivity or enforcement.

Only Blue observations form input rows. Evaluation labels are written separately.
The upstream controller's pending-action field is used only by the evaluator
to distinguish new decisions from continuation ticks, never as an input feature.
"""
from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import importlib.metadata
import json
from pathlib import Path
import random
import sys

COMMIT = "8c3c50ca54b176c2de199847944e8dcc035497e3"
SCENARIO = "EnterpriseScenarioGenerator"
MAPPING = "cage4-native-provisional-v1"
MODEL_VERSION = "c02-frequency-baseline-v1"
SOURCE_PY_SHA256 = "e9724b6b3f738f72f3714eb908974ae7b13d9b9aa740d6e5ce101fd1905f59b5"


def verify_source(package):
    root = Path(package.__file__).resolve().parent.parent
    h = hashlib.sha256()
    for f in sorted(root.joinpath("CybORG").rglob("*.py")):
        h.update(f.relative_to(root).as_posix().encode() + b"\0" +
                 f.read_bytes().replace(b"\r\n", b"\n") + b"\0")
    if h.hexdigest() != SOURCE_PY_SHA256:
        raise RuntimeError("CAGE source Python tree differs from selected commit")
    return h.hexdigest()
# Only labels shown in the SDD examples are used for the preliminary wire vocabulary.
# Other simulator-native classes remain evaluator-only / residual, not invented classes.
LABEL_MAP = {
    "DiscoverNetworkServices": "discover_service",
    "AggressiveServiceDiscovery": "discover_service",
    "StealthServiceDiscovery": "discover_service",
    "ExploitRemoteService": "attempt_remote_service_access",
}


def canonical(value):
    return json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":"), allow_nan=False)


def digest(value):
    return hashlib.sha256(canonical(value).encode()).hexdigest()


def summarize_blue(observations):
    """Aggregate only Blue-visible host/event records. No raw address, payload or Red data."""
    output = []
    for agent, observation in sorted(observations.items()):
        if not agent.startswith("blue_agent_"):
            continue
        hosts = [v for k, v in observation.items()
                 if k not in ("success", "action", "message") and isinstance(v, dict)]
        output.append({
            "source_id": agent,
            "visible_host_records": len(hosts),
            "visible_process_records": sum(len(v.get("Processes", [])) for v in hosts
                                           if isinstance(v.get("Processes"), (list, dict))),
            "missing": False,
        })
    return output


def _first_action(actions):
    return actions[0] if isinstance(actions, list) and len(actions) == 1 else None


def collect(seed, steps):
    if not 1 <= steps <= 100:
        raise ValueError("Project I runner is bounded to 1..100 ticks")
    # Import only at execution; C02/C04 contract tests do not require CAGE.
    import CybORG as cage_package
    from CybORG import CybORG, CYBORG_VERSION
    from CybORG.Agents import SleepAgent, EnterpriseGreenAgent, FiniteStateRedAgent
    from CybORG.Simulator.Scenarios import EnterpriseScenarioGenerator
    import numpy as np
    if CYBORG_VERSION != "4.0":
        raise RuntimeError(f"Expected CAGE 4.0, found {CYBORG_VERSION}")
    source_digest = verify_source(cage_package)
    random.seed(seed)
    np.random.seed(seed)
    generator = EnterpriseScenarioGenerator(blue_agent_class=SleepAgent,
                                            green_agent_class=EnterpriseGreenAgent,
                                            red_agent_class=FiniteStateRedAgent,
                                            steps=steps)
    env = CybORG(generator, seed=seed)
    env.reset(seed=seed)
    episode_id = f"cage4-native-seed-{seed}-ticks-{steps}"
    features, labels = [], []
    action_counts = Counter()
    for tick in range(steps):
        before = sorted(env.active_agents)
        # Snapshot only Blue observations before the decision cutoff.
        blue = {a: env.get_observation(a) for a in before if a.startswith("blue_agent_")}
        features.append({"episode_id": episode_id, "cutoff_tick": tick,
                         "split_group": f"{SCENARIO}:{seed}", "blue_observations": summarize_blue(blue)})
        # Evaluation-only pre-step bookkeeping to distinguish true decision starts.
        pending_before = env.environment_controller.actions_in_progress
        new_decision = {a for a in before if a.startswith("red_agent_") and pending_before.get(a) is None}
        env.parallel_step()
        pending_after = env.environment_controller.actions_in_progress
        decisions = []
        for agent in sorted(new_decision):
            pending = pending_after.get(agent)
            action = pending["action"] if pending is not None else _first_action(env.get_last_action(agent))
            native = type(action).__name__ if action is not None else None
            decisions.append({"agent_id": agent, "native_action_label": native,
                              "mapped_label": LABEL_MAP.get(native), "actual_next_asset": None})
        green_counts = Counter()
        for agent in before:
            if agent.startswith("green_agent_"):
                action = _first_action(env.get_last_action(agent))
                if action is not None:
                    green_counts[type(action).__name__] += 1
        action_counts.update(green_counts)
        labels.append({"episode_id": episode_id, "cutoff_tick": tick,
                       "red_new_decisions": decisions,
                       "green_action_counts": dict(sorted(green_counts.items())),
                       "outcome_metrics": {"reachability_change": None, "weighted_downtime_seconds": None,
                                           "action_cost_seconds": None, "information_gain_bits": None},
                       "outcome_reason": "No paired SCARD mapped intervention/metric definition; unknown."})
    manifest = {"source": "CybORG/CAGE4", "source_commit": COMMIT, "source_python_tree_sha256": source_digest, "cyborg_version": CYBORG_VERSION,
                "scenario": SCENARIO, "seed": seed, "steps": steps, "episode_id": episode_id,
                "mapping_version": MAPPING, "split_group": f"{SCENARIO}:{seed}",
                "blue_policy": "SleepAgent + automatic Monitor (A0 abstraction only)",
                "green_policy": "EnterpriseGreenAgent", "red_policy": "FiniteStateRedAgent",
                "evidence_class": "synthetic_simulation_only", "live_lab_evidence": False,
                "formal_d09_evidence": False, "physical_effect_invoked": False,
                "scard_asset_mapping_status": "OPEN: native generated topology; no verified lab9 asset mapping",
                "action_mapping": {"A0_observe": "abstracted: automatic Monitor",
                                   "A1_activate_decoy": "unsupported static-profile equivalence",
                                   "A2_block_flow": "unsupported exact per-flow semantics",
                                   "A3_allowlist": "unsupported approved dependency profile semantics",
                                   "A7_quarantine": "unsupported protected release semantics"},
                "features_sha256": digest(features), "evaluation_labels_sha256": digest(labels),
                "python": sys.version.split()[0],
                "dependencies": {p: importlib.metadata.version(p) for p in
                                 ("numpy", "gym", "pygame", "networkx", "PyYAML", "prettytable")}}
    return manifest, features, labels


def run(seed, steps, output):
    first = collect(seed, steps)
    second = collect(seed, steps)
    if first != second:
        raise RuntimeError("Same-seed reproducibility check failed; do not publish EV-02")
    manifest, features, labels = first
    manifest["same_seed_repeat_equal"] = True
    output.mkdir(parents=True, exist_ok=True)
    for name, data in (("manifest", manifest), ("defender_features", features), ("evaluation_labels", labels)):
        (output / f"{name}.json").write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"Episode {manifest['episode_id']}: {len(features)} ticks; same-seed repeat PASS")
    return manifest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seed", type=int, required=True)
    parser.add_argument("--steps", type=int, default=30)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    run(args.seed, args.steps, args.output)


if __name__ == "__main__":
    main()
