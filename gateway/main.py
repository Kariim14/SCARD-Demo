"""Runnable uvicorn entrypoint for C08 Trusted Gateway Adapter (`GW-01`).

Fails closed if trust bundle or source signing key is missing, or if any key
in the trust bundle mismatches `GP0067_GW_TRUST_DOMAIN`.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Mapping

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import load_pem_private_key
from fastapi import FastAPI
import uvicorn

from gateway.app import create_gateway_app
from gateway.attestation import SourceAttestationSigner
from gateway.executor import EffectExecutor, LinuxNftablesExecutor, NoEffectFakeExecutor
from gateway.ledger import PersistentRevocationCache, SQLiteGatewayLedger
from gateway.trust import SystemClock, TrustBundle
from gateway.validator import GatewayConfig, GatewayService


def load_ed25519_private_key_pem(path: Path) -> Ed25519PrivateKey:
    if not path.is_file():
        raise FileNotFoundError(f"Ed25519 private key not found: {path}")
    key = load_pem_private_key(path.read_bytes(), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError(f"Key at {path} is not an Ed25519 private key")
    return key


def _parse_bool(value: str | None, default: bool = False) -> bool:
    if value is None:
        return default
    return value.strip().lower() in ("1", "true", "yes", "on")


def build_gateway_app_from_env(env: Mapping[str, str] | None = None) -> FastAPI:
    cfg = os.environ if env is None else env
    db_path = Path(cfg.get("GP0067_GW_DB_PATH", "/var/lib/gp0067-gw/gateway.db"))
    bundle_path = Path(cfg.get("GP0067_GW_TRUST_BUNDLE_PATH", "/etc/gp0067/trust_bundle.json"))
    trust_domain = cfg.get("GP0067_GW_TRUST_DOMAIN", "gp0067-enforcement")
    source_key_path = Path(cfg.get("GP0067_GW_SOURCE_KEY_PATH", "/etc/gp0067/keys/gw01_source_ed25519.pem"))
    source_key_id = cfg.get("GP0067_GW_SOURCE_KEY_ID", "gw01-source-key-01")
    executor_mode = cfg.get("GP0067_GW_EXECUTOR_MODE", "nftables").strip().lower()
    policy_version = cfg.get("GP0067_GW_NFT_POLICY_VERSION", "v1.3")
    allow_isolated_clock = _parse_bool(cfg.get("GP0067_GW_ALLOW_ISOLATED_LOCAL_CLOCK"), False)

    if not bundle_path.is_file():
        raise FileNotFoundError(f"Trust bundle not found: {bundle_path}")
    raw_bundle = json.loads(bundle_path.read_text(encoding="utf-8"))
    trust_bundle = TrustBundle.from_public_b64url_dict(raw_bundle, expected_trust_domain=trust_domain)

    source_priv = load_ed25519_private_key_pem(source_key_path)
    source_signer = SourceAttestationSigner(
        source_key_id=source_key_id,
        private_key=source_priv,
        issuer="GW-01",
        stream_id="gw01-source-stream",
    )

    ledger = SQLiteGatewayLedger(db_path, trust_domain=trust_domain)
    revocation_cache = PersistentRevocationCache(ledger)
    clock = SystemClock(clock_sync_ok=allow_isolated_clock)

    executor: EffectExecutor
    if executor_mode == "nftables":
        executor = LinuxNftablesExecutor(nft_policy_version=policy_version)
    elif executor_mode == "fake":
        executor = NoEffectFakeExecutor(nft_policy_version=policy_version)
    else:
        raise ValueError(f"Unsupported GP0067_GW_EXECUTOR_MODE: {executor_mode!r}")

    service = GatewayService(
        config=GatewayConfig(
            trust_domain=trust_domain,
            nft_policy_version=policy_version,
        ),
        trust_bundle=trust_bundle,
        revocation_cache=revocation_cache,
        clock=clock,
        store=ledger,
        executor=executor,
        source_signer=source_signer,
    )
    app = create_gateway_app(service)
    app.state.gp0067_ledger = ledger
    app.state.gp0067_service = service
    return app


if __name__ == "__main__":
    host = os.environ.get("GP0067_GW_HOST", "0.0.0.0")
    port = int(os.environ.get("GP0067_GW_PORT", "8443"))
    uvicorn.run(build_gateway_app_from_env(), host=host, port=port)
