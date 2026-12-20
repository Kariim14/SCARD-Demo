"""Client for the existing C08 execute and exact receipt lookup routes."""

from urllib.parse import quote

import httpx2

from .store import StoreError


class MahmoudC08:
    def __init__(self, client: httpx2.Client):
        # The caller supplies the management URL, authentication and TLS settings.
        self.client = client

    def execute(self, request_bytes: bytes) -> bytes:
        return self._request(
            "POST", "/api/v1/gateway/actions/execute", content=request_bytes,
            headers={"Content-Type": "application/json"}, follow_redirects=False,
        )

    def receipt(self, run_id: str, action_id: str, attempt_id: str) -> bytes:
        key = "/".join(quote(value, safe="") for value in (run_id, action_id, attempt_id))
        return self._request("GET", f"/api/v1/gateway/executions/{key}", follow_redirects=False)

    def _request(self, method: str, path: str, **kwargs) -> bytes:
        try:
            response = self.client.request(method, path, **kwargs)
        except httpx2.RequestError as error:
            raise StoreError(503, "gateway_outcome_uncertain", "C08 receipt could not be confirmed") from error
        if response.status_code not in (200, 201):
            # Even a missing receipt cannot establish that a timed-out POST had no effect.
            raise StoreError(503, "gateway_outcome_uncertain", "C08 receipt could not be confirmed")
        return response.content
