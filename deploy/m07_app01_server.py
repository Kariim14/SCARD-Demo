"""Lightweight synthetic target + business health server for APP-01 (local M07 prototype only).

Listener 1 (0.0.0.0:8080): GET /        -> 200 JSON (target flow blocked by A2_block_flow)
Listener 2 (0.0.0.0:8081): GET /health  -> 200 JSON (synthetic order-tx check for VER-01)
"""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import threading
import time


class TargetHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802
        body = json.dumps(
            {
                "service": "app01-m07-target",
                "status": "ok",
                "note": "Local laptop M07 synthetic target (NOT formal D09)",
            }
        ).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return


class HealthHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802
        body = json.dumps(
            {
                "business_tx_succeeded": True,
                "business_tx_failed_step": "none",
                "db_record_verified": True,
                "synthetic_order_id": "ord-m07-local-001",
                "business_tx_latency_ms": 4,
            }
        ).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return


def main() -> None:
    target_port = int(os.environ.get("M07_TARGET_PORT", "8080"))
    health_port = int(os.environ.get("M07_HEALTH_PORT", "8081"))
    s_target = ThreadingHTTPServer(("0.0.0.0", target_port), TargetHandler)
    s_health = ThreadingHTTPServer(("0.0.0.0", health_port), HealthHandler)
    t1 = threading.Thread(target=s_target.serve_forever, daemon=True)
    t2 = threading.Thread(target=s_health.serve_forever, daemon=True)
    t1.start()
    t2.start()
    print(f"M07 APP-01 server listening on :{target_port} (target) and :{health_port} (health)", flush=True)
    try:
        while True:
            time.sleep(1.0)
    except KeyboardInterrupt:
        pass
    finally:
        s_target.shutdown()
        s_health.shutdown()


if __name__ == "__main__":
    main()
