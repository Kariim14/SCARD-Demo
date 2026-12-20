"""Client transport for submitting independent verification jobs to C09 (`VER-01`)."""

from __future__ import annotations

from urllib.parse import quote

import httpx2

from .store import StoreError


class MahmoudC09:
    """Submits `VerificationTriggerRequest` payloads to `POST /api/v1/verifier/jobs`."""

    def __init__(self, client: httpx2.Client):
        # Caller supplies base URL, mTLS/auth settings, and identity headers.
        self.client = client

    def submit_job(self, request_bytes: bytes) -> bytes:
        return self._request(
            "POST",
            "/api/v1/verifier/jobs",
            content=request_bytes,
            headers={"Content-Type": "application/json"},
            follow_redirects=False,
        )

    def get_job_status(self, run_id: str, action_id: str, attempt_id: str) -> bytes:
        key = "/".join(quote(value, safe="") for value in (run_id, action_id, attempt_id))
        return self._request("GET", f"/api/v1/verifier/jobs/{key}", follow_redirects=False)

    def _request(self, method: str, path: str, **kwargs) -> bytes:
        try:
            response = self.client.request(method, path, **kwargs)
        except httpx2.RequestError as error:
            raise StoreError(503, "verifier_unavailable", "C09 verifier request could not be completed") from error
        if response.status_code not in (200, 201, 202):
            raise StoreError(
                503,
                "verifier_rejected_request",
                f"C09 verifier returned HTTP {response.status_code}",
            )
        return response.content
