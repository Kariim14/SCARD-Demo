import json
import unittest

from pydantic import TypeAdapter, ValidationError

from contracts import (
    ActionProposal,
    EvidenceRef,
    IntakeReceipt,
    ObservationSubmission,
    StateSnapshot,
    resolve_evidence_scope,
    validate_proposal_state,
)
from tests.fixtures.shared_contracts import (
    RUN_ID,
    STATE_ID,
    committed_snapshot,
    monitoring_submission,
    observation_ref,
    proposal,
)

OBSERVATION = TypeAdapter(ObservationSubmission)
PROPOSAL = TypeAdapter(ActionProposal)
EVIDENCE = TypeAdapter(EvidenceRef)


class ObservationTests(unittest.TestCase):
    def test_monitoring_round_trip_and_optional_fields(self):
        payload = monitoring_submission()
        self.assertEqual(OBSERVATION.validate_json(json.dumps(payload)).model_dump(), payload)
        payload["confidence"] = 0
        self.assertEqual(OBSERVATION.validate_python(payload).model_dump()["confidence"], 0)

    def test_normalizes_source_timestamp_without_losing_precision(self):
        payload = monitoring_submission()
        payload["timestamp"] = "2026-12-20T12:00:00.123456789+02:00"
        self.assertEqual(OBSERVATION.validate_python(payload).timestamp, "2026-12-20T10:00:00.123456789Z")
        payload["timestamp"] = "2026-02-30T10:00:00Z"
        with self.assertRaises(ValidationError):
            OBSERVATION.validate_python(payload)

    def test_requires_g24_fields(self):
        for field in ("origin", "sensor_engine", "rule_id", "relay"):
            with self.subTest(field=field):
                payload = monitoring_submission()
                del payload["provenance"][field]
                with self.assertRaises(ValidationError):
                    OBSERVATION.validate_python(payload)

    def test_rejects_invalid_monitoring_provenance(self):
        for fields in (
            {"sensor_engine": "unknown"}, {"relay": "OTHER"}, {"dest_port": "22"},
            {"dest_port": True}, {"dest_port": None}, {"protocol": "icmp"},
            {"target_asset_id": None}, {"extra": "field"},
        ):
            with self.subTest(fields=fields):
                payload = monitoring_submission()
                payload["provenance"].update(fields)
                with self.assertRaises(ValidationError):
                    OBSERVATION.validate_python(payload)

    def test_validates_optional_monitoring_flow_fields(self):
        payload = monitoring_submission()
        del payload["provenance"]["protocol"]
        with self.assertRaises(ValidationError):
            OBSERVATION.validate_python(payload)
        payload["provenance"].update(protocol="icmp", dest_port=None)
        self.assertIsNone(OBSERVATION.validate_python(payload).provenance.dest_port)
        payload["provenance"]["protocol"] = "udp"
        del payload["provenance"]["dest_port"]
        self.assertNotIn("dest_port", OBSERVATION.validate_python(payload).provenance.model_dump())

    def test_strict_input_and_no_derived_freshness(self):
        for fields in (
            {"schema_version": "2.0"}, {"schema_version": 1.0}, {"run_id": 10},
            {"run_id": "\t "}, {"freshness": "fresh"}, {"confidence": None},
            {"confidence": True}, {"confidence": "0.5"}, {"confidence": float("nan")},
            {"event_type": "decoy_session_started"}, {"source_type": "simulation"},
        ):
            with self.subTest(fields=fields), self.assertRaises(ValidationError):
                OBSERVATION.validate_python(monitoring_submission() | fields)

    def test_decoy_provenance_is_closed_and_requires_trust_label(self):
        payload = monitoring_submission() | {
            "source_type": "decoy",
            "event_type": "decoy_session_started",
            "provenance": {
                "origin": "fixture-decoy",
                "relay": "MON-01",
                "trust_label": "untrusted_attacker_input",
                "session_id": "fixture-session",
                "profile_id": "fixture-profile",
                "profile_version": "fixture-profile-v1",
            },
        }
        self.assertEqual(OBSERVATION.validate_python(payload).model_dump(), payload)
        del payload["provenance"]["trust_label"]
        with self.assertRaises(ValidationError):
            OBSERVATION.validate_python(payload)

    def test_receipt_identity_and_status(self):
        payload = {**observation_ref(), "schema_version": "1.0", "status": "accepted"}
        self.assertEqual(IntakeReceipt.model_validate(payload).model_dump(), payload)
        with self.assertRaises(ValidationError):
            IntakeReceipt.model_validate(payload | {"status": "committed"})


class ReferenceAndProposalTests(unittest.TestCase):
    def test_composite_and_record_evidence_resolve_within_run(self):
        obs = EVIDENCE.validate_python({**observation_ref(), "record_type": "IncidentObservation"})
        state = EVIDENCE.validate_python({"record_type": "StateSnapshot", "record_id": STATE_ID})
        index = {
            (obs.record_type, obs.run_id, obs.source_id, obs.event_id): RUN_ID,
            (state.record_type, state.record_id): RUN_ID,
        }
        for ref in (obs, state):
            resolve_evidence_scope(ref, RUN_ID, index.get)
            with self.assertRaisesRegex(ValueError, "different run"):
                resolve_evidence_scope(ref, "fixture-run-002", index.get)
            with self.assertRaisesRegex(ValueError, "could not be resolved"):
                resolve_evidence_scope(ref, RUN_ID, {}.get)

    def test_evidence_rejects_wrong_reference_shape(self):
        for fields in (
            {"record_type": "IncidentObservation", "record_id": "fixture-event-001"},
            {"record_type": "UnknownRecord", "record_id": STATE_ID},
            {"record_type": "StateSnapshot", "record_id": STATE_ID, "run_id": RUN_ID},
        ):
            with self.subTest(fields=fields), self.assertRaises(ValidationError):
                EVIDENCE.validate_python(fields)

    def test_snapshot_requires_same_run_and_explicit_unknowns(self):
        payload = committed_snapshot()
        self.assertEqual(StateSnapshot.model_validate(payload).model_dump(), payload)
        for field in ("observation_references", "pending_observations"):
            with self.subTest(field=field):
                payload = committed_snapshot()
                owner = payload if field == "observation_references" else payload["uncertainty"]
                owner[field] = [observation_ref() | {"run_id": "fixture-run-002"}]
                with self.assertRaisesRegex(ValidationError, "snapshot run"):
                    StateSnapshot.model_validate(payload)
        payload = committed_snapshot()
        payload["uncertainty"]["missing"].remove("dependency_reference")
        with self.assertRaisesRegex(ValidationError, "dependency_reference"):
            StateSnapshot.model_validate(payload)

    def test_snapshot_rejects_duplicate_conflict_evidence(self):
        payload = committed_snapshot()
        reference = {**observation_ref(), "record_type": "IncidentObservation"}
        payload["uncertainty"]["conflicts"] = [
            {"fact_reference": "fixture-fact", "evidence_references": [reference, reference]}
        ]
        with self.assertRaisesRegex(ValidationError, "must be distinct"):
            StateSnapshot.model_validate(payload)

    def test_both_fixture_proposals_bind_to_same_state(self):
        state = StateSnapshot.model_validate(committed_snapshot())
        for action_id, dest in (("fixture-action-allow", "fixture-asset-002"),
                                ("fixture-action-deny", "fixture-asset-003")):
            with self.subTest(action_id=action_id):
                payload = proposal(action_id, dest)
                record = PROPOSAL.validate_json(json.dumps(payload))
                self.assertEqual(record.model_dump(), payload)
                validate_proposal_state(record, state)
                for fields in ({"run_id": "fixture-run-002"}, {"state_id": "fixture-state-002"}):
                    with self.assertRaisesRegex(ValueError, "same run"):
                        validate_proposal_state(PROPOSAL.validate_python(payload | fields), state)

    def test_discriminates_selected_action_and_protocols(self):
        payload = proposal("fixture-action-allow", "fixture-asset-002")
        for action_type, parameters in (
            ("A0_observe", {"evidence_objective": "fixture-objective", "approved_source_reference": "fixture-source"}),
            ("A3_allowlist", {"target_scope_type": "host", "allowlist_profile_reference": "fixture-profile",
                              "selected_optional_dependencies": []}),
            ("A7_quarantine", {"quarantine_mode": "managed"}),
        ):
            with self.subTest(action_type=action_type):
                record = PROPOSAL.validate_python(payload | {"action_type": action_type, "parameters": parameters})
                self.assertEqual(record.parameters.model_dump(), parameters)
        payload["parameters"].update(protocol="icmp", dest_port=None)
        self.assertIsNone(PROPOSAL.validate_python(payload).parameters.dest_port)
        del payload["parameters"]["dest_port"]
        with self.assertRaises(ValidationError):
            PROPOSAL.validate_python(payload)

    def test_rejects_noncanonical_proposal_fields(self):
        payload = proposal("fixture-action-allow", "fixture-asset-002")
        for fields in (
            {"schema_version": "2.0"}, {"ttl_seconds": True}, {"ttl_seconds": 0},
            {"action_type": "A1_activate_decoy"}, {"expected_postconditions": []},
            {"created_at": "2026-12-20T12:00:00+02:00"}, {"fixture_source": "fixed"},
            {"parameters": payload["parameters"] | {"dest_port": "22"}},
            {"compensation": payload["compensation"] | {"fresh_authorization_required_for_weakening": 1}},
            {"compensation": payload["compensation"] | {"fresh_authorization_required_for_weakening": False}},
        ):
            with self.subTest(fields=fields), self.assertRaises(ValidationError):
                PROPOSAL.validate_python(payload | fields)

    def test_schema_exports_have_closed_discriminated_variants(self):
        for adapter, field in ((OBSERVATION, "source_type"), (PROPOSAL, "action_type"), (EVIDENCE, "record_type")):
            with self.subTest(field=field):
                schema = adapter.json_schema()
                self.assertEqual(schema["discriminator"]["propertyName"], field)
                for variant in schema["oneOf"]:
                    name = variant["$ref"].rsplit("/", 1)[-1]
                    self.assertIs(schema["$defs"][name]["additionalProperties"], False)
        provenance = OBSERVATION.json_schema()["$defs"]["MonitoringProvenance"]
        self.assertEqual(len(provenance["allOf"]), 3)
