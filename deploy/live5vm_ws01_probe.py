"""Lightweight live TCP/HTTP probe trigger running inside WS-01 (10.67.20.20:8090).

Used ONLY by the local F2 5-VM interactive lab so CTRL-01 can ask WS-01 to
execute REAL data-plane probes to APP-01 (10.67.30.10:22 SSH and :8080 HTTP).
"""

from __future__ import annotations

import errno
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import socket
import time
import urllib.error
import urllib.request

TARGET_IP = os.environ.get("LIVE5VM_APP_IP", "10.67.30.10")
SSH_PORT = int(os.environ.get("LIVE5VM_APP_SSH_PORT", "22"))
HTTP_PORT = int(os.environ.get("LIVE5VM_APP_HTTP_PORT", "8080"))
PROBE_TIMEOUT_S = float(os.environ.get("LIVE5VM_PROBE_TIMEOUT_S", "2.5"))


def _probe_ssh() -> dict:
    t0 = time.monotonic()
    try:
        with socket.create_connection((TARGET_IP, SSH_PORT), timeout=PROBE_TIMEOUT_S) as sock:
            sock.settimeout(PROBE_TIMEOUT_S)
            banner = None
            try:
                raw = sock.recv(80)
                if raw:
                    banner = raw.decode("utf-8", errors="replace").strip()
            except OSError:
                banner = None
            return {
                "target": f"{TARGET_IP}:{SSH_PORT}",
                "reachable": True,
                "outcome": "reachable",
                "banner": banner,
                "latency_ms": int((time.monotonic() - t0) * 1000),
            }
    except (TimeoutError, socket.timeout):
        return {
            "target": f"{TARGET_IP}:{SSH_PORT}",
            "reachable": False,
            "outcome": "blocked_timeout",
            "banner": None,
            "latency_ms": int((time.monotonic() - t0) * 1000),
        }
    except ConnectionRefusedError:
        return {
            "target": f"{TARGET_IP}:{SSH_PORT}",
            "reachable": False,
            "outcome": "blocked_rst",
            "banner": None,
            "latency_ms": int((time.monotonic() - t0) * 1000),
        }
    except OSError as exc:
        outcome = "blocked_unreachable" if exc.errno in (errno.EHOSTUNREACH, errno.ENETUNREACH) else "error"
        return {
            "target": f"{TARGET_IP}:{SSH_PORT}",
            "reachable": False,
            "outcome": outcome,
            "banner": None,
            "error": str(exc),
            "latency_ms": int((time.monotonic() - t0) * 1000),
        }


def _probe_http() -> dict:
    url = f"http://{TARGET_IP}:{HTTP_PORT}/"
    t0 = time.monotonic()
    try:
        with urllib.request.urlopen(url, timeout=PROBE_TIMEOUT_S) as resp:
            _ = resp.read(256)
            return {
                "target": url,
                "reachable": True,
                "http_status": int(resp.status),
                "latency_ms": int((time.monotonic() - t0) * 1000),
                "error": None,
            }
    except urllib.error.HTTPError as exc:
        return {
            "target": url,
            "reachable": True,
            "http_status": int(exc.code),
            "latency_ms": int((time.monotonic() - t0) * 1000),
            "error": None,
        }
    except Exception as exc:
        return {
            "target": url,
            "reachable": False,
            "http_status": None,
            "latency_ms": int((time.monotonic() - t0) * 1000),
            "error": str(exc),
        }


class ProbeHandler(BaseHTTPRequestHandler):
    def _send_json(self, code: int, payload: dict) -> None:
        raw = json.dumps(payload).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/health":
            self._send_json(200, {"vm": "WS-01", "ip": "10.67.20.20", "status": "ok"})
            return
        if self.path == "/probe":
            self._send_json(
                200,
                {
                    "vm": "WS-01",
                    "source_ip": "10.67.20.20",
                    "ssh_22": _probe_ssh(),
                    "http_8080": _probe_http(),
                },
            )
            return
        self._send_json(404, {"error": "not_found"})

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return


def main() -> None:
    port = int(os.environ.get("LIVE5VM_WS01_PORT", "8090"))
    server = ThreadingHTTPServer(("0.0.0.0", port), ProbeHandler)
    print(f"WS-01 live probe agent listening on 0.0.0.0:{port}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
