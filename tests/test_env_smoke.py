"""F0 environment smoke test only — not live evidence.

Verifies the isolated local Python environment supports FastAPI, Pydantic v2,
HTTPX, Ed25519 (ephemeral in-memory key only), and SQLite WAL mode.
"""

from __future__ import annotations

import sqlite3
from pathlib import Path

import cryptography
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import fastapi
import httpx
import pydantic
import pytest
import yaml


def test_core_dependencies_importable() -> None:
    assert fastapi.__version__
    assert httpx.__version__
    assert cryptography.__version__
    assert pydantic.__version__.startswith("2.")
    assert yaml.__version__


def test_ed25519_in_memory_roundtrip() -> None:
    """Ephemeral F0 key check — no keys are persisted to disk."""
    priv = Ed25519PrivateKey.generate()
    pub = priv.public_key()
    payload = b'{"gp0067":"f0-smoke"}'
    sig = priv.sign(payload)
    assert len(sig) == 64
    pub.verify(sig, payload)  # Raises InvalidSignature on failure


def test_sqlite_wal_mode(tmp_path: Path) -> None:
    db_path = tmp_path / "f0_smoke.db"
    conn = sqlite3.connect(db_path)
    try:
        mode = conn.execute("PRAGMA journal_mode=WAL;").fetchone()[0]
        assert mode.lower() == "wal"
        conn.execute("CREATE TABLE t (id TEXT PRIMARY KEY);")
        conn.execute("INSERT INTO t (id) VALUES ('ok');")
        conn.commit()
        row = conn.execute("SELECT id FROM t WHERE id = 'ok';").fetchone()
        assert row == ("ok",)
    finally:
        conn.close()
