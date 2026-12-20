"""Runnable uvicorn entrypoint for C09 Independent Verifier (`VER-01`).

Uses a separate SQLite WAL ledger and a separate Ed25519 source signing key
from GW-01. Fails closed if source key is missing.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Mapping

from fastapi import FastAPI
import uvicorn

from gateway.attestation import SourceAttestationSigner
from gateway.main import load_ed25519_private_key_pem
from gateway.trust import SystemClock
from verifier.app import create_verifier_app
from verifier.ledger import SQLiteVerifierLedger
from verifier.live_prober import LiveProbeConfig, LiveProbeProvider
from verifier.service import VerifierService


def _parse_bool(value: str | None, default: bool = False) -> bool:
    if value is None:
        return default
    return value.strip().lower() in ("1", "true", "yes", "on")


def build_verifier_app_from_env(env: Mapping[str, str] | None = None) -> FastAPI:
    cfg = os.environ if env is None else env
    db_path = Path(cfg.get("GP0067_VER_DB_PATH", "/var/lib/gp0067-ver/verifier.db"))
    source_key_path = Path(cfg.get("GP0067_VER_SOURCE_KEY_PATH", "/etc/gp0067/keys/ver01_source_ed25519.pem"))
    source_key_id = cfg.get("GP0067_VER_SOURCE_KEY_ID", "ver01-source-key-01")
    gw_readback_url = cfg.get("GP0067_VER_GW_READBACK_URL", "http://10.67.60.1:8443")
    business_url = cfg.get("GP0067_VER_BUSINESS_CHECK_URL") or None
    probe_timeout_s = float(cfg.get("GP0067_VER_PROBE_TIMEOUT_S", "1.5"))
    allow_isolated_clock = _parse_bool(cfg.get("GP0067_VER_ALLOW_ISOLATED_LOCAL_CLOCK"), False)
    auto_run_jobs = _parse_bool(cfg.get("GP0067_VER_AUTO_RUN_JOBS"), False)
    cs_callback_url = cfg.get("GP0067_VER_CS_CALLBACK_URL") or None

    source_priv = load_ed25519_private_key_pem(source_key_path)
    source_signer = SourceAttestationSigner(
        source_key_id=source_key_id,
        private_key=source_priv,
        issuer="VER-01",
        stream_id="ver01-source-stream",
    )

    ledger = SQLiteVerifierLedger(db_path, verifier_id="VER-01", stream_id="ver01-source-stream")
    prober = LiveProbeProvider(
        LiveProbeConfig(
            gateway_readback_url=gw_readback_url,
            business_check_url=business_url,
            probe_timeout_s=probe_timeout_s,
            allow_isolated_local_clock=allow_isolated_clock,
        )
    )
    clock = SystemClock(clock_sync_ok=allow_isolated_clock)
    service = VerifierService(
        clock=clock,
        probe_provider=prober,
        ledger=ledger,
        source_signer=source_signer,
        auto_run_jobs=auto_run_jobs,
        cs_callback_url=cs_callback_url,
    )
    app = create_verifier_app(service)
    app.state.gp0067_ledger = ledger
    app.state.gp0067_prober = prober
    app.state.gp0067_service = service
    return app


if __name__ == "__main__":
    host = os.environ.get("GP0067_VER_HOST", "10.67.60.10")
    port = int(os.environ.get("GP0067_VER_PORT", "8444"))
    uvicorn.run(build_verifier_app_from_env(), host=host, port=port)
