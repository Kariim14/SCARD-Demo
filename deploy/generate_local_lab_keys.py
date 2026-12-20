#!/usr/bin/env python3
"""Offline Ed25519 key generator for isolated local GP-0067 lab VMs.

Writes PEM private key (chmod 600) and public base64url metadata JSON.
NEVER commit generated private keys into Git.
"""

from __future__ import annotations

import argparse
import base64
import json
import os
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate an isolated Ed25519 keypair.")
    parser.add_argument("--key-id", required=True)
    parser.add_argument("--issuer", required=True)
    parser.add_argument("--purpose", required=True)
    parser.add_argument("--trust-domain", default="gp0067-enforcement")
    parser.add_argument("--priv-out", type=Path, required=True)
    parser.add_argument("--pub-out", type=Path, required=True)
    parser.add_argument("--force", action="store_true")
    args = parser.parse_args()

    if args.priv_out.exists() and not args.force:
        print(f"Key already exists at {args.priv_out}; skipping generation.")
        return

    args.priv_out.parent.mkdir(parents=True, exist_ok=True)
    args.pub_out.parent.mkdir(parents=True, exist_ok=True)

    priv = Ed25519PrivateKey.generate()
    priv_bytes = priv.private_bytes(
        encoding=Encoding.PEM,
        format=PrivateFormat.PKCS8,
        encryption_algorithm=NoEncryption(),
    )
    args.priv_out.write_bytes(priv_bytes)
    try:
        os.chmod(args.priv_out, 0o600)
    except OSError:
        pass

    raw_pub = priv.public_key().public_bytes(encoding=Encoding.Raw, format=PublicFormat.Raw)
    pub_b64u = base64.urlsafe_b64encode(raw_pub).rstrip(b"=").decode("ascii")
    meta = {
        args.key_id: {
            "issuer": args.issuer,
            "purpose": args.purpose,
            "algorithm": "Ed25519",
            "trust_domain": args.trust_domain,
            "public_key_b64url": pub_b64u,
        }
    }
    args.pub_out.write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")
    print(f"Generated {args.key_id} ({args.issuer}/{args.purpose}) -> {args.priv_out} & {args.pub_out}")


if __name__ == "__main__":
    main()
