"""Structured request/boundary errors for C07 (Safety Governor).

Per CS-03 v0.8 §3.2 / §3.1.16.3, malformed, unauthenticated, unbindable, or
unavailable requests raise structured error envelopes (401/403/409/422/503)
rather than producing a fake GovernorDecision or synthetic hashes.
"""

from __future__ import annotations

from typing import Literal

ErrorStatusCode = Literal[401, 403, 409, 422, 503]


class GovernorRequestError(Exception):
    """Structured non-decision error emitted at a C07 boundary."""

    def __init__(
        self,
        status_code: ErrorStatusCode,
        code: str,
        message: str,
        correlation: dict[str, str] | None = None,
    ) -> None:
        super().__init__(f"[{status_code} {code}] {message}")
        self.status_code: ErrorStatusCode = status_code
        self.code = code
        self.message = message
        # Never leak secrets, tokens, or raw key material into correlation.
        self.correlation: dict[str, str] = dict(correlation) if correlation else {}

    def to_envelope(self) -> dict[str, object]:
        """Return the CS-03 v0.8 error envelope {code, message, correlation}."""
        return {
            "code": self.code,
            "message": self.message,
            "correlation": dict(self.correlation),
        }
