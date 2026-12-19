"""Strict JSON parsing, RFC 8785 JCS canonicalization, and Ed25519 helpers.

Compatible with Python 3.13 (Windows dev host) and Python 3.14 (Ubuntu lab VMs).
Zero private keys are embedded or persisted by this module.
"""

from __future__ import annotations

import base64
import copy
from datetime import datetime, timezone
import hashlib
import json
import math
import re
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

UTC_MS_REGEX = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$")
SHA256_PREFIX_REGEX = re.compile(r"^sha256:[0-9a-f]{64}$")
B64URL_REGEX = re.compile(r"^[A-Za-z0-9_-]+$")


class StrictJSONError(ValueError):
    """Raised when raw JSON violates strict UTF-8 / RFC 8259 / GP-0067 rules."""


class CryptoVerificationError(ValueError):
    """Raised when digest, encoding, or Ed25519 signature verification fails."""


def _no_duplicate_pairs_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for k, v in pairs:
        if k in obj:
            raise StrictJSONError(f"Duplicate JSON key detected: {k!r}")
        obj[k] = v
    return obj


def _reject_nonfinite_constant(token: str) -> Any:
    raise StrictJSONError(f"Non-finite JSON numeric constant rejected: {token}")


def _check_no_surrogates(value: Any) -> None:
    if isinstance(value, str):
        for ch in value:
            cp = ord(ch)
            if 0xD800 <= cp <= 0xDFFF:
                raise StrictJSONError("Lone Unicode surrogate rejected")
    elif isinstance(value, list):
        for item in value:
            _check_no_surrogates(item)
    elif isinstance(value, dict):
        for k, v in value.items():
            _check_no_surrogates(k)
            _check_no_surrogates(v)


def parse_strict_json_bytes(raw: bytes) -> Any:
    """Decode strict UTF-8 JSON rejecting duplicate keys, NaN/Inf, and surrogates."""
    if not isinstance(raw, (bytes, bytearray)):
        raise StrictJSONError("Expected raw JSON bytes")
    try:
        text = bytes(raw).decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise StrictJSONError(f"Invalid UTF-8 payload: {exc}") from exc

    # Reject UTF-8 BOM or lone surrogate escapes after decoding
    if text.startswith("\ufeff"):
        raise StrictJSONError("UTF-8 BOM rejected")

    try:
        data = json.loads(
            text,
            object_pairs_hook=_no_duplicate_pairs_hook,
            parse_constant=_reject_nonfinite_constant,
        )
    except StrictJSONError:
        raise
    except json.JSONDecodeError as exc:
        raise StrictJSONError(f"Malformed JSON: {exc}") from exc

    _check_no_surrogates(data)
    return data


def _jcs_format_number(value: int | float) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if not math.isfinite(value):
        raise StrictJSONError("Non-finite float rejected in JCS serialization")
    if value == 0.0:
        return "0"
    if value.is_integer() and abs(value) < 1e21:
        return str(int(value))
    # Python repr produces shortest exact round-trip representation
    text = repr(value)
    if "e" in text or "E" in text:
        mantissa, exp_str = text.lower().split("e")
        exp = int(exp_str)
        if mantissa.endswith(".0"):
            mantissa = mantissa[:-2]
        return f"{mantissa}e{exp:+d}" if exp < 0 else f"{mantissa}e+{exp}"
    return text


def jcs_dumps(obj: Any) -> str:
    """Serialize a Python JSON value using RFC 8785 JSON Canonicalization Scheme."""
    if obj is None:
        return "null"
    if isinstance(obj, bool):
        return "true" if obj else "false"
    if isinstance(obj, (int, float)):
        return _jcs_format_number(obj)
    if isinstance(obj, str):
        _check_no_surrogates(obj)
        return json.dumps(obj, ensure_ascii=False, allow_nan=False)
    if isinstance(obj, list):
        return "[" + ",".join(jcs_dumps(item) for item in obj) + "]"
    if isinstance(obj, dict):
        keys = list(obj.keys())
        for k in keys:
            if not isinstance(k, str):
                raise StrictJSONError("JCS object keys must be strings")
            _check_no_surrogates(k)
        # RFC 8785 §3.2.3: sort lexicographically by UTF-16 code units
        keys.sort(key=lambda k: k.encode("utf-16-be"))
        parts = [f"{json.dumps(k, ensure_ascii=False)}:{jcs_dumps(obj[k])}" for k in keys]
        return "{" + ",".join(parts) + "}"
    raise StrictJSONError(f"Unsupported type for JCS serialization: {type(obj).__name__}")


def jcs_bytes(obj: Any) -> bytes:
    """Return UTF-8 encoded RFC 8785 JCS canonical bytes."""
    return jcs_dumps(obj).encode("utf-8", errors="strict")


def validate_utc_ms(value: str) -> str:
    """Validate strict YYYY-MM-DDTHH:mm:ss.SSSZ format and calendar correctness."""
    if not isinstance(value, str) or not UTC_MS_REGEX.match(value):
        raise ValueError(f"Timestamp must match YYYY-MM-DDTHH:mm:ss.SSSZ: {value!r}")
    # Also ensure valid calendar date/time (e.g., reject month 13 or day 32)
    parse_utc_ms(value)
    return value


def parse_utc_ms(value: str) -> datetime:
    """Parse strict UTC millisecond ISO-8601 timestamp into aware datetime."""
    if not isinstance(value, str) or not UTC_MS_REGEX.match(value):
        raise ValueError(f"Invalid UTC millisecond timestamp: {value!r}")
    dt = datetime.strptime(value, "%Y-%m-%dT%H:%M:%S.%fZ")
    return dt.replace(tzinfo=timezone.utc)


def format_utc_ms(dt: datetime) -> str:
    """Format an aware datetime as strict YYYY-MM-DDTHH:mm:ss.SSSZ."""
    if dt.tzinfo is None:
        raise ValueError("datetime must be timezone-aware")
    utc = dt.astimezone(timezone.utc)
    ms = utc.microsecond // 1000
    return f"{utc.strftime('%Y-%m-%dT%H:%M:%S')}.{ms:03d}Z"


def sha256_prefixed(data: bytes) -> str:
    """Return sha256:<64 lowercase hex> digest."""
    return f"sha256:{hashlib.sha256(data).hexdigest()}"


def b64url_encode_unpadded(raw: bytes) -> str:
    """Encode raw bytes using unpadded RFC 4648 base64url."""
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def b64url_decode_exact_64(sig: str) -> bytes:
    """Decode unpadded base64url Ed25519 signature and enforce exact 64 bytes."""
    if not isinstance(sig, str) or not sig:
        raise CryptoVerificationError("Signature must be a non-empty string")
    if "=" in sig or not B64URL_REGEX.match(sig):
        raise CryptoVerificationError("Signature must be unpadded base64url")
    # Reject invalid base64 length (mod 4 == 1)
    if len(sig) % 4 == 1:
        raise CryptoVerificationError("Invalid base64url signature length")
    padded = sig + ("=" * ((4 - len(sig) % 4) % 4))
    try:
        raw = base64.urlsafe_b64decode(padded.encode("ascii"))
    except Exception as exc:
        raise CryptoVerificationError(f"Malformed base64url signature: {exc}") from exc
    if len(raw) != 64:
        raise CryptoVerificationError(f"Ed25519 signature must decode to 64 bytes, got {len(raw)}")
    # Ensure canonical unpadded re-encoding (no non-zero trailing bits)
    if b64url_encode_unpadded(raw) != sig:
        raise CryptoVerificationError("Non-canonical base64url encoding in signature")
    return raw


def canonical_signed_projection(
    envelope: dict[str, Any],
    attestation_field: str,
    transport_fields: tuple[str, ...] = (),
) -> bytes:
    """Build exact canonical JCS bytes for signing/verifying a GP-0067 envelope.

    For envelopes carrying a nested attestation object (e.g. 'signed_authorization',
    'signed_release_authorization', 'source_attestation'), remove only 'payload_digest'
    and 'signature' inside that object plus any excluded transport_fields.
    For top-level signed records (e.g. RevocationSnapshot), pass attestation_field=''.
    """
    projected = copy.deepcopy(envelope)
    for field in transport_fields:
        projected.pop(field, None)

    if attestation_field == "":
        projected.pop("payload_digest", None)
        projected.pop("signature", None)
    else:
        target = projected.get(attestation_field)
        if not isinstance(target, dict):
            raise CryptoVerificationError(f"Missing attestation object: {attestation_field}")
        target.pop("payload_digest", None)
        target.pop("signature", None)

    return jcs_bytes(projected)


def sign_ed25519_jcs_envelope(
    envelope: dict[str, Any],
    private_key: Ed25519PrivateKey,
    attestation_field: str,
    transport_fields: tuple[str, ...] = (),
) -> dict[str, Any]:
    """Return a copy of envelope signed with Ed25519 over RFC 8785 JCS bytes."""
    signed = copy.deepcopy(envelope)
    canonical = canonical_signed_projection(signed, attestation_field, transport_fields)
    digest = sha256_prefixed(canonical)
    sig_b64 = b64url_encode_unpadded(private_key.sign(canonical))
    if attestation_field == "":
        signed["payload_digest"] = digest
        signed["signature"] = sig_b64
    else:
        signed[attestation_field]["payload_digest"] = digest
        signed[attestation_field]["signature"] = sig_b64
    return signed


def verify_ed25519_jcs_envelope(
    envelope: dict[str, Any],
    public_key: Ed25519PublicKey,
    attestation_field: str,
    transport_fields: tuple[str, ...] = (),
) -> bytes:
    """Verify payload_digest and detached Ed25519 signature over canonical JCS bytes.

    Returns the exact canonical signed bytes upon success.
    """
    if attestation_field == "":
        holder = envelope
    else:
        holder = envelope.get(attestation_field)  # type: ignore[assignment]
        if not isinstance(holder, dict):
            raise CryptoVerificationError(f"Missing attestation object: {attestation_field}")

    expected_digest = holder.get("payload_digest")
    sig_str = holder.get("signature")
    if not isinstance(expected_digest, str) or not SHA256_PREFIX_REGEX.match(expected_digest):
        raise CryptoVerificationError("Invalid or missing payload_digest format")
    sig_bytes = b64url_decode_exact_64(sig_str if isinstance(sig_str, str) else "")

    canonical = canonical_signed_projection(envelope, attestation_field, transport_fields)
    actual_digest = sha256_prefixed(canonical)
    if actual_digest != expected_digest:
        raise CryptoVerificationError("payload_digest mismatch against canonical JCS bytes")

    try:
        public_key.verify(sig_bytes, canonical)
    except InvalidSignature as exc:
        raise CryptoVerificationError("Ed25519 signature verification failed") from exc

    return canonical
