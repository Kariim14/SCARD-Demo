"""Strict JSON parsing, RFC 8785 JCS canonicalization, SHA-256, Ed25519, and CS-03 §14.2 projections.

All purpose-domain hashes bind exact canonical UTF-8 JCS bytes.
Ed25519 signatures sign exact canonical JCS bytes (never hex digest text).
"""

from __future__ import annotations

import base64
import hashlib
import json
import math
import re
from typing import Any, Sequence

try:
    import rfc8785  # type: ignore[import-untyped]
except ImportError:  # pragma: no cover - exercised via monkeypatch and offline VMs
    rfc8785 = None
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from .contracts import (
    ApprovalDecision,
    ApprovalRequest,
    EvidenceRef,
    IncidentObservationRef,
)

_B64URL_RE = re.compile(r"^[A-Za-z0-9_-]+$")


def utf16_sort_key(value: str) -> bytes:
    """Sort key ordering strings by ascending UTF-16 code units (RFC 8785 / CS-03)."""
    return value.encode("utf-16-be")


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"Duplicate JSON key rejected: {key!r}")
        result[key] = value
    return result


def _reject_nonfinite(token: str) -> Any:
    raise ValueError(f"Non-finite JSON number rejected: {token!r}")


def _validate_json_values(obj: Any) -> None:
    """Recursively reject lone surrogates, non-finite floats, and unsupported types."""
    if obj is None or isinstance(obj, (bool, int)):
        if isinstance(obj, int) and not isinstance(obj, bool):
            if obj < -((1 << 53) - 1) or obj > ((1 << 53) - 1):
                raise ValueError(f"Integer outside safe IEEE-754 precision: {obj}")
        return
    if isinstance(obj, float):
        if not math.isfinite(obj):
            raise ValueError(f"Non-finite float rejected: {obj!r}")
        return
    if isinstance(obj, str):
        try:
            obj.encode("utf-8", errors="strict")
        except UnicodeEncodeError as exc:
            raise ValueError(f"Invalid Unicode / lone surrogate rejected: {exc}") from exc
        return
    if isinstance(obj, list):
        for item in obj:
            _validate_json_values(item)
        return
    if isinstance(obj, dict):
        for k, v in obj.items():
            if not isinstance(k, str):
                raise ValueError(f"Non-string JSON object key rejected: {k!r}")
            _validate_json_values(k)
            _validate_json_values(v)
        return
    raise ValueError(f"Unsupported type for strict canonical JSON: {type(obj).__name__}")


def strict_json_loads(raw: str | bytes) -> Any:
    """Parse strict UTF-8 JSON rejecting duplicates, non-finite numbers, and bad UTF-8."""
    if isinstance(raw, bytes):
        text = raw.decode("utf-8", errors="strict")
    elif isinstance(raw, str):
        text = raw
        text.encode("utf-8", errors="strict")
    else:
        raise ValueError("strict_json_loads requires str or bytes")
    data = json.loads(
        text,
        object_pairs_hook=_reject_duplicate_keys,
        parse_constant=_reject_nonfinite,
    )
    _validate_json_values(data)
    return data


def _jcs_format_number(value: int | float) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if not math.isfinite(value):
        raise ValueError("Non-finite float rejected in JCS serialization")
    if value == 0.0:
        return "0"
    if value.is_integer() and abs(value) < 1e21:
        return str(int(value))
    # Python repr produces shortest IEEE-754 round-trip representation.
    text = repr(value)
    if "e" in text or "E" in text:
        mantissa, exp_str = text.lower().split("e")
        exp = int(exp_str)
        if mantissa.endswith(".0"):
            mantissa = mantissa[:-2]
        return f"{mantissa}e{exp:+d}" if exp < 0 else f"{mantissa}e+{exp}"
    return text


def _jcs_dumps_str(obj: Any) -> str:
    if obj is None:
        return "null"
    if isinstance(obj, bool):
        return "true" if obj else "false"
    if isinstance(obj, (int, float)):
        return _jcs_format_number(obj)
    if isinstance(obj, str):
        return json.dumps(obj, ensure_ascii=False, allow_nan=False)
    if isinstance(obj, list):
        return "[" + ",".join(_jcs_dumps_str(item) for item in obj) + "]"
    if isinstance(obj, dict):
        keys = sorted(obj.keys(), key=utf16_sort_key)
        parts = [
            f"{json.dumps(k, ensure_ascii=False, allow_nan=False)}:{_jcs_dumps_str(obj[k])}"
            for k in keys
        ]
        return "{" + ",".join(parts) + "}"
    raise ValueError(f"Unsupported type for strict canonical JSON: {type(obj).__name__}")


def _jcs_dumps_pure(obj: Any) -> bytes:
    """Pure-Python RFC 8785 JCS fallback for offline VMs without the rfc8785 wheel."""
    return _jcs_dumps_str(obj).encode("utf-8", errors="strict")


def canonicalize_jcs(obj: Any) -> bytes:
    """Return RFC 8785 JCS canonical UTF-8 bytes after strict validation."""
    _validate_json_values(obj)
    if rfc8785 is not None:
        return rfc8785.dumps(obj)
    return _jcs_dumps_pure(obj)


def sha256_digest(data: bytes) -> str:
    """Return SHA-256 digest encoded as 'sha256:<64 lowercase hex>'."""
    return f"sha256:{hashlib.sha256(data).hexdigest()}"


def canonical_digest(obj: Any) -> tuple[bytes, str]:
    """Return (canonical_jcs_bytes, 'sha256:<hex>')."""
    canonical = canonicalize_jcs(obj)
    return canonical, sha256_digest(canonical)


def b64url_encode(data: bytes) -> str:
    """Encode bytes as unpadded base64url (RFC 4648 §5)."""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode_exact(encoded: str, expected_len: int = 64) -> bytes:
    """Decode unpadded base64url strictly, enforcing exact canonical length."""
    if not isinstance(encoded, str) or "=" in encoded or not _B64URL_RE.match(encoded):
        raise ValueError("Signature must be unpadded base64url")
    padding = "=" * ((4 - len(encoded) % 4) % 4)
    try:
        raw = base64.urlsafe_b64decode((encoded + padding).encode("ascii"))
    except Exception as exc:
        raise ValueError(f"Invalid base64url encoding: {exc}") from exc
    if len(raw) != expected_len:
        raise ValueError(f"Expected {expected_len} decoded bytes, got {len(raw)}")
    # Reject non-canonical trailing bits.
    if b64url_encode(raw) != encoded:
        raise ValueError("Non-canonical base64url encoding rejected")
    return raw


def ed25519_sign(private_key: Ed25519PrivateKey, canonical_bytes: bytes) -> str:
    """Sign exact canonical JCS bytes with Ed25519; return unpadded base64url signature."""
    sig = private_key.sign(canonical_bytes)
    return b64url_encode(sig)


def ed25519_verify(
    public_key: Ed25519PublicKey,
    canonical_bytes: bytes,
    signature_b64url: str,
) -> bool:
    """Verify unpadded base64url 64-byte Ed25519 signature over canonical JCS bytes."""
    try:
        sig = b64url_decode_exact(signature_b64url, expected_len=64)
        public_key.verify(sig, canonical_bytes)
        return True
    except (ValueError, InvalidSignature):
        return False


def evidence_ref_sort_key(ref: EvidenceRef | dict[str, Any]) -> tuple[bytes, ...]:
    """CS-03 §14.2 EvidenceRef identity ordering in ascending UTF-16 code units."""
    data = ref.model_dump() if hasattr(ref, "model_dump") else ref
    rtype = data["record_type"]
    if rtype == "IncidentObservation":
        return (
            utf16_sort_key(rtype),
            utf16_sort_key(data["run_id"]),
            utf16_sort_key(data["source_id"]),
            utf16_sort_key(data["event_id"]),
        )
    return (utf16_sort_key(rtype), utf16_sort_key(data["record_id"]))


def sort_evidence_refs(refs: Sequence[EvidenceRef]) -> list[EvidenceRef]:
    """Sort EvidenceRef sequence by UTF-16 identity tuple and reject duplicates."""
    seen: set[tuple[bytes, ...]] = set()
    keyed: list[tuple[tuple[bytes, ...], EvidenceRef]] = []
    for ref in refs:
        k = evidence_ref_sort_key(ref)
        if k in seen:
            raise ValueError(f"Duplicate EvidenceRef rejected: {ref.model_dump()}")
        seen.add(k)
        keyed.append((k, ref))
    keyed.sort(key=lambda item: item[0])
    return [item[1] for item in keyed]


def sort_unique_strings(values: Sequence[str], *, reject_duplicates: bool = True) -> list[str]:
    """Sort string set in ascending UTF-16 code units."""
    if reject_duplicates and len(set(values)) != len(values):
        raise ValueError("Duplicate string value rejected in set array")
    unique = set(values) if not reject_duplicates else values
    return sorted(unique, key=utf16_sort_key)


def _sort_locators(locators: Sequence[dict[str, str]]) -> list[dict[str, str]]:
    seen: set[tuple[bytes, bytes, bytes, bytes]] = set()
    keyed: list[tuple[tuple[bytes, bytes, bytes, bytes], dict[str, str]]] = []
    for loc in locators:
        k = (
            utf16_sort_key(loc["reference"]),
            utf16_sort_key(loc["version"]),
            utf16_sort_key(loc["digest"]),
            utf16_sort_key(loc["path"]),
        )
        if k in seen:
            raise ValueError(f"Duplicate source locator rejected: {loc}")
        seen.add(k)
        keyed.append((k, dict(loc)))
    keyed.sort(key=lambda item: item[0])
    return [item[1] for item in keyed]


def _normalize_evidence_dicts(refs: Sequence[EvidenceRef | dict[str, Any]]) -> list[dict[str, Any]]:
    seen: set[tuple[bytes, ...]] = set()
    keyed: list[tuple[tuple[bytes, ...], dict[str, Any]]] = []
    for ref in refs:
        d = ref.model_dump() if hasattr(ref, "model_dump") else dict(ref)
        k = evidence_ref_sort_key(d)
        if k in seen:
            raise ValueError(f"Duplicate EvidenceRef rejected: {d}")
        seen.add(k)
        keyed.append((k, d))
    keyed.sort(key=lambda item: item[0])
    return [item[1] for item in keyed]


def _normalize_projection_records(
    records: Sequence[dict[str, Any]],
    id_field: str,
) -> list[dict[str, Any]]:
    seen: set[bytes] = set()
    keyed: list[tuple[bytes, dict[str, Any]]] = []
    for rec in records:
        rec_copy = dict(rec)
        rid = rec_copy[id_field]
        k = utf16_sort_key(rid)
        if k in seen:
            raise ValueError(f"Duplicate {id_field} rejected: {rid!r}")
        seen.add(k)
        rec_copy["source_references"] = _sort_locators(rec_copy.get("source_references", []))
        rec_copy["evidence_references"] = _normalize_evidence_dicts(
            rec_copy.get("evidence_references", [])
        )
        keyed.append((k, rec_copy))
    keyed.sort(key=lambda item: item[0])
    return [item[1] for item in keyed]


# ---------------------------------------------------------------------------
# CS-03 v0.8 §3.1.16.3 / §14.2 — action_hash (purpose="action_intent")
# ---------------------------------------------------------------------------


def build_action_intent_projection(
    *,
    intent_kind: str,
    run_id: str,
    action_id: str,
    target_asset_id: str,
    inventory_reference: str,
    catalog_version: str,
    intended_executor: str | None,
    action_type: str,
    # observe/execute fields
    parameters: dict[str, Any] | None = None,
    preconditions: Sequence[str] | None = None,
    expected_postconditions: Sequence[str] | None = None,
    ttl_seconds: int | None = None,
    compensation_policy: dict[str, Any] | None = None,
    # release fields
    original_attempt_id: str | None = None,
    transition_type: str | None = None,
    nft_table_and_chain: str | None = None,
    nft_interface: str | None = None,
    nft_rule_handle: str | None = None,
    release_evidence_ref: EvidenceRef | dict[str, Any] | None = None,
    containment_verification_id: str | None = None,
    reason: str | None = None,
) -> dict[str, Any]:
    """Build exact canonical projection for action_hash (purpose='action_intent')."""
    base: dict[str, Any] = {
        "schema_version": "1.0",
        "purpose": "action_intent",
        "intent_kind": intent_kind,
        "run_id": run_id,
        "action_id": action_id,
        "target_asset_id": target_asset_id,
        "inventory_reference": inventory_reference,
        "catalog_version": catalog_version,
        "intended_executor": intended_executor,
        "action_type": action_type,
    }
    if intent_kind in ("observe", "execute"):
        if parameters is None or preconditions is None or expected_postconditions is None:
            raise ValueError("observe/execute requires parameters, preconditions, postconditions")
        if ttl_seconds is None:
            raise ValueError("observe/execute requires ttl_seconds")
        params_copy = dict(parameters)
        if action_type == "A3_allowlist" and "selected_optional_dependencies" in params_copy:
            params_copy["selected_optional_dependencies"] = sort_unique_strings(
                params_copy["selected_optional_dependencies"]
            )
        base.update(
            {
                "parameters": params_copy,
                "preconditions": sort_unique_strings(preconditions),
                "expected_postconditions": sort_unique_strings(expected_postconditions),
                "ttl_seconds": ttl_seconds,
                "compensation_policy": (
                    dict(compensation_policy) if compensation_policy is not None else None
                ),
            }
        )
        return base
    if intent_kind == "release":
        if (
            original_attempt_id is None
            or transition_type is None
            or nft_table_and_chain is None
            or nft_interface is None
            or nft_rule_handle is None
            or release_evidence_ref is None
            or reason is None
        ):
            raise ValueError("release intent missing required release fields")
        rel_ev = (
            release_evidence_ref.model_dump()
            if hasattr(release_evidence_ref, "model_dump")
            else dict(release_evidence_ref)
        )
        base.update(
            {
                "original_attempt_id": original_attempt_id,
                "transition_type": transition_type,
                "nft_table_and_chain": nft_table_and_chain,
                "nft_interface": nft_interface,
                "nft_rule_handle": nft_rule_handle,
                "release_evidence_ref": rel_ev,
                "containment_verification_id": containment_verification_id,
                "reason": reason,
            }
        )
        return base
    raise ValueError(f"Unsupported intent_kind: {intent_kind!r}")


# ---------------------------------------------------------------------------
# CS-03 v0.8 §3.1.16.4 / §14.2 — reviewed_context_hash
# ---------------------------------------------------------------------------


def build_reviewed_context_projection(
    *,
    run_id: str,
    action_id: str,
    action_hash: str,
    state_id: str,
    policy_version: str,
    policy_hash: str,
    inventory_reference: str,
    dependency_reference: str | None,
    catalog_version: str,
    evidence_references: Sequence[EvidenceRef],
    expected_generation: dict[str, int],
    approval_level: str,
    proposal_reference: dict[str, Any],
    rationale: str,
    material_facts: Sequence[dict[str, Any]],
    current_protections: Sequence[dict[str, Any]],
    dependencies: Sequence[dict[str, Any]],
    projected_impact: Sequence[dict[str, Any]],
    applicable_policy_findings: Sequence[dict[str, Any]],
    uncertainty: Sequence[dict[str, Any]],
    requested_action_window: dict[str, int | None],
    approval_level_reason: str,
) -> dict[str, Any]:
    """Build exact canonical projection for reviewed_context_hash."""
    return {
        "schema_version": "1.0",
        "purpose": "reviewed_context",
        "run_id": run_id,
        "action_id": action_id,
        "action_hash": action_hash,
        "state_id": state_id,
        "policy_version": policy_version,
        "policy_hash": policy_hash,
        "inventory_reference": inventory_reference,
        "dependency_reference": dependency_reference,
        "catalog_version": catalog_version,
        "evidence_references": _normalize_evidence_dicts(evidence_references),
        "expected_generation": dict(expected_generation),
        "approval_level": approval_level,
        "review_content": {
            "proposal_reference": dict(proposal_reference),
            "rationale": rationale,
            "material_facts": _normalize_projection_records(material_facts, "fact_id"),
            "current_protections": _normalize_projection_records(
                current_protections, "protection_id"
            ),
            "dependencies": _normalize_projection_records(dependencies, "dependency_id"),
            "projected_impact": _normalize_projection_records(projected_impact, "impact_id"),
            "applicable_policy_findings": _normalize_projection_records(
                applicable_policy_findings, "predicate_id"
            ),
            "uncertainty": _normalize_projection_records(uncertainty, "uncertainty_id"),
            "requested_action_window": dict(requested_action_window),
            "approval_level_reason": approval_level_reason,
        },
    }


# ---------------------------------------------------------------------------
# CS-03 v0.8 §3.1.16.4 / §3.1.16.5 — material_context semantic fingerprint
# ---------------------------------------------------------------------------


def _strip_refs(records: Sequence[dict[str, Any]]) -> list[dict[str, Any]]:
    stripped: list[dict[str, Any]] = []
    for rec in records:
        stripped.append(
            {
                k: v
                for k, v in rec.items()
                if k not in ("source_references", "evidence_references")
            }
        )
    return stripped


def build_material_context_projection(
    *,
    action_intent: dict[str, Any],
    reviewed_context: dict[str, Any],
) -> dict[str, Any]:
    """Build semantic material_context projection (drops cosmetic IDs, refs, rationale)."""
    intent_kind = action_intent["intent_kind"]
    rc = reviewed_context["review_content"]
    if intent_kind == "release":
        params: dict[str, Any] = {
            "transition_type": action_intent["transition_type"],
            "nft_table_and_chain": action_intent["nft_table_and_chain"],
            "nft_interface": action_intent["nft_interface"],
            "nft_rule_handle": action_intent["nft_rule_handle"],
        }
        compensation: dict[str, Any] | None = None
        preconditions: list[str] = []
        postconditions: list[str] = []
    else:
        params = dict(action_intent["parameters"])
        compensation = (
            dict(action_intent["compensation_policy"])
            if action_intent["compensation_policy"] is not None
            else None
        )
        preconditions = list(action_intent["preconditions"])
        postconditions = list(action_intent["expected_postconditions"])

    return {
        "schema_version": "1.0",
        "purpose": "material_context",
        "intent_kind": intent_kind,
        "action_type": action_intent["action_type"],
        "target_asset_id": action_intent["target_asset_id"],
        "inventory_reference": action_intent["inventory_reference"],
        "catalog_version": action_intent["catalog_version"],
        "policy_version": reviewed_context["policy_version"],
        "policy_hash": reviewed_context["policy_hash"],
        "dependency_reference": reviewed_context["dependency_reference"],
        "parameters": params,
        "compensation_policy": compensation,
        "preconditions": preconditions,
        "expected_postconditions": postconditions,
        "requested_action_window": dict(rc["requested_action_window"]),
        "expected_generation": dict(reviewed_context["expected_generation"]),
        "approval_level": reviewed_context["approval_level"],
        "material_facts": _strip_refs(rc["material_facts"]),
        "current_protections": _strip_refs(rc["current_protections"]),
        "dependencies": _strip_refs(rc["dependencies"]),
        "projected_impact": _strip_refs(rc["projected_impact"]),
        "applicable_policy_findings": _strip_refs(rc["applicable_policy_findings"]),
        "uncertainty": _strip_refs(rc["uncertainty"]),
    }


# ---------------------------------------------------------------------------
# Approval hashes (§3.1.13.2)
# ---------------------------------------------------------------------------


def compute_approval_request_hash(req: ApprovalRequest) -> str:
    """SHA-256 of JCS immutable ApprovalRequest fields (excluding mutable state)."""
    projection = {
        "schema_version": req.schema_version,
        "approval_request_id": req.approval_request_id,
        "run_id": req.run_id,
        "action_id": req.action_id,
        "approval_level": req.approval_level,
        "action_hash": req.action_hash,
        "reviewed_context_hash": req.reviewed_context_hash,
        "policy_version": req.policy_version,
        "policy_hash": req.policy_hash,
        "evidence_references": _normalize_evidence_dicts(req.evidence_references),
        "requested_at": req.requested_at,
        "expires_at": req.expires_at,
    }
    _, digest = canonical_digest(projection)
    return digest


def build_approval_decision_signable(dec: ApprovalDecision) -> dict[str, Any]:
    """Build signable ApprovalDecision projection (omits payload_digest & signature)."""
    data = dec.model_dump()
    att = dict(data["source_attestation"])
    att.pop("payload_digest", None)
    att.pop("signature", None)
    data["source_attestation"] = att
    return data


def compute_approval_decision_hash(dec: ApprovalDecision) -> str:
    """SHA-256 of JCS complete signed ApprovalDecision including signature."""
    _, digest = canonical_digest(dec.model_dump())
    return digest


def compute_approval_binding_hash(
    req: ApprovalRequest,
    decisions: Sequence[ApprovalDecision],
) -> str:
    """Compute approval_binding_hash sorted ascending by UTF-16 approval_id."""
    request_hash = compute_approval_request_hash(req)
    entries = sorted(
        [
            {
                "approval_id": dec.approval_id,
                "decision_hash": compute_approval_decision_hash(dec),
            }
            for dec in decisions
        ],
        key=lambda item: utf16_sort_key(item["approval_id"]),
    )
    binding = {
        "schema_version": "1.0",
        "purpose": "approval_binding",
        "approval_request_id": req.approval_request_id,
        "request_hash": request_hash,
        "decisions": entries,
    }
    _, digest = canonical_digest(binding)
    return digest
