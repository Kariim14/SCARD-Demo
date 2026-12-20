"""Minimal environment-driven runtime bootstrap for the SCARD Control Server (`H07`).

Zero hardcoded keys, passwords, or fixture fallbacks. All runtime secrets and endpoints
must be supplied explicitly via environment variables.
"""

from __future__ import annotations

import base64
import json
import os
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from fastapi import FastAPI
import httpx2

from .api import create_app
from .c09_adapter import MahmoudC09
from .store import Store
from .verification import VerificationStore


def _require_env(name: str) -> str:
    value = os.environ.get(name, "").strip()
    if not value:
        raise RuntimeError(f"Missing required environment variable: {name}")
    return value


def _load_public_keys(path: str) -> dict[str, Ed25519PublicKey]:
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    keys: dict[str, Ed25519PublicKey] = {}
    for key_id, entry in raw.items():
        b64 = entry["public_key_b64url"] if isinstance(entry, dict) else entry
        padded = b64 + ("=" * ((4 - len(b64) % 4) % 4))
        keys[key_id] = Ed25519PublicKey.from_public_bytes(base64.urlsafe_b64decode(padded.encode("ascii")))
    if not keys:
        raise RuntimeError(f"No Ed25519 public keys loaded from {path}")
    return keys


def build_cs_app_from_env() -> FastAPI:
    """Construct the CS ASGI application wired with PostgreSQL and optional C09 verification."""
    dsn = _require_env("SCARD_CS_POSTGRES_DSN")
    audience = _require_env("SCARD_CS_AUDIENCE")
    store = Store(dsn, audience=audience)

    verifier_url = os.environ.get("SCARD_VERIFIER_BASE_URL", "").strip()
    verifier_keys_path = os.environ.get("SCARD_VERIFIER_PUBLIC_KEYS_PATH", "").strip()
    verification: VerificationStore | None = None
    if verifier_url or verifier_keys_path:
        if not (verifier_url and verifier_keys_path):
            raise RuntimeError(
                "Both SCARD_VERIFIER_BASE_URL and SCARD_VERIFIER_PUBLIC_KEYS_PATH must be set together"
            )
        verifier_client = httpx2.Client(
            base_url=verifier_url,
            timeout=10.0,
            headers={"X-GP0067-Caller-Role": os.environ.get("SCARD_VERIFIER_CALLER_ROLE", "cs_integration_layer")},
        )
        verification = VerificationStore(
            store,
            MahmoudC09(verifier_client),
            verifier_public_keys=_load_public_keys(verifier_keys_path),
            verifier_issuer=os.environ.get("SCARD_VERIFIER_ISSUER", "VER-01"),
        )

    enable_trace = os.environ.get("SCARD_ENABLE_OPERATOR_TRACE", "true").lower() in ("1", "true", "yes")
    poll_pending = os.environ.get("SCARD_POLL_PENDING", "true").lower() in ("1", "true", "yes")
    return create_app(
        store,
        poll_pending=poll_pending,
        enable_operator_trace=enable_trace,
        verification=verification,
    )
