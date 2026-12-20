"""Live independent ProbeProvider for C09 (`VER-01`, `M06` / `F2`).

Executes read-only GW-01 readback queries, independent TCP data-plane probes,
optional 5-step synthetic business checks, and `chronyc tracking` health checks.
Never treats C08 ACK as proof of containment, and never fabricates missing checks.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import errno
import re
import socket
import subprocess
import time
from typing import Any, Callable

import httpx

from contracts.canonical import format_utc_ms, parse_utc_ms
from contracts.verifier_models import (
    ApplicationPositiveCheck,
    ControlPlaneReadbackCheck,
    CycleEvidenceRef,
    DataPlaneNegativeProbe,
    PathProbeOutcome,
    SensorHealthStatus,
    VerificationTriggerRequest,
    VerifierHealthBlock,
)
from verifier.evaluator import CycleObservation

TcpProbeFn = Callable[[str, int, float], tuple[PathProbeOutcome, int | None]]
ChronyCheckFn = Callable[[], tuple[bool, int | None]]

_SYS_TIME_RE = re.compile(r"System time\s*:\s*([0-9.]+)\s+seconds\s+(slow|fast)", re.IGNORECASE)
_LEAP_RE = re.compile(r"Leap status\s*:\s*(.+)", re.IGNORECASE)


@dataclass(frozen=True)
class LiveProbeConfig:
    gateway_readback_url: str = "http://10.67.60.1:8443"
    business_check_url: str | None = None
    probe_timeout_s: float = 1.5
    http_timeout_s: float = 3.0
    max_clock_offset_ms: int = 500
    allow_isolated_local_clock: bool = False
    verifier_source_ip: str = "10.67.60.10"


def _default_tcp_probe(dest_ip: str, dest_port: int, timeout_s: float) -> tuple[PathProbeOutcome, int | None]:
    t0 = time.monotonic()
    try:
        with socket.create_connection((dest_ip, dest_port), timeout=timeout_s):
            elapsed_ms = int((time.monotonic() - t0) * 1000)
            return "still_reachable", elapsed_ms
    except (TimeoutError, socket.timeout):
        elapsed_ms = int((time.monotonic() - t0) * 1000)
        return "blocked_timeout", elapsed_ms
    except ConnectionRefusedError:
        elapsed_ms = int((time.monotonic() - t0) * 1000)
        return "blocked_rst", elapsed_ms
    except OSError as exc:
        elapsed_ms = int((time.monotonic() - t0) * 1000)
        if exc.errno in (errno.EHOSTUNREACH, errno.ENETUNREACH):
            return "blocked_icmp_unreachable", elapsed_ms
        return "probe_error", elapsed_ms


def _parse_chrony_tracking(stdout: str, max_clock_offset_ms: int) -> tuple[bool, int | None]:
    leap_match = _LEAP_RE.search(stdout)
    leap_ok = bool(leap_match) and "not synchronised" not in leap_match.group(1).lower()
    time_match = _SYS_TIME_RE.search(stdout)
    offset_ms: int | None = None
    if time_match:
        secs = float(time_match.group(1))
        sign = -1 if time_match.group(2).lower() == "slow" else 1
        offset_ms = int(round(sign * secs * 1000.0))
    synced = leap_ok and offset_ms is not None and abs(offset_ms) <= max_clock_offset_ms
    return synced, offset_ms


def _default_chrony_check(max_clock_offset_ms: int) -> tuple[bool, int | None]:
    try:
        proc = subprocess.run(
            ["chronyc", "tracking"],
            shell=False,
            capture_output=True,
            text=True,
            timeout=2.0,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False, None
    if proc.returncode != 0:
        return False, None
    return _parse_chrony_tracking(proc.stdout, max_clock_offset_ms)


def _rule_scope_matches(expected_scope: dict[str, Any], actual_scope: dict[str, Any]) -> bool:
    for key in ("source_ip", "dest_ip", "protocol", "dest_port"):
        if key in expected_scope and actual_scope.get(key) != expected_scope[key]:
            return False
    expected_verdict = expected_scope.get("expected_verdict") or expected_scope.get("verdict")
    if expected_verdict is not None and actual_scope.get("verdict") != expected_verdict:
        return False
    return True


class LiveProbeProvider:
    """Independent live prober implementing the `ProbeProvider` Protocol for `VER-01`."""

    def __init__(
        self,
        config: LiveProbeConfig | None = None,
        *,
        http_client: httpx.Client | None = None,
        tcp_probe_fn: TcpProbeFn | None = None,
        chrony_check_fn: ChronyCheckFn | None = None,
    ) -> None:
        self.config = config or LiveProbeConfig()
        self._owns_client = http_client is None
        self._client = http_client or httpx.Client(timeout=self.config.http_timeout_s)
        self._tcp_probe = tcp_probe_fn or _default_tcp_probe
        self._chrony_check = chrony_check_fn or (
            lambda: _default_chrony_check(self.config.max_clock_offset_ms)
        )

    def close(self) -> None:
        if self._owns_client:
            self._client.close()

    def _readback_url(self) -> str:
        return f"{self.config.gateway_readback_url.rstrip('/')}/api/v1/gateway/ruleset/readback"

    def _probe_control_plane(
        self,
        request: VerificationTriggerRequest,
        now_utc: datetime,
    ) -> tuple[ControlPlaneReadbackCheck, bool | None, int | None, int | None]:
        """Returns (readback_check, ordered_before_stateful_accept, observed_generation, freshness_ms)."""
        if not request.applicable_checks.control_plane_readback:
            return (
                ControlPlaneReadbackCheck(
                    applicable=False,
                    gateway_reachable=None,
                    nft_rule_present=None,
                    nft_rule_scope_matches=None,
                    nft_table_and_chain=None,
                    nft_interface=None,
                    nft_rule_handle=None,
                    nft_policy_version=None,
                ),
                None,
                None,
                0,
            )

        try:
            resp = self._client.get(
                self._readback_url(),
                headers={"X-GP0067-Caller-Role": "verifier_readonly"},
            )
            if resp.status_code != 200:
                raise httpx.HTTPStatusError(
                    f"Unexpected readback status {resp.status_code}",
                    request=resp.request,
                    response=resp,
                )
            body = resp.json()
        except (httpx.HTTPError, ValueError):
            return (
                ControlPlaneReadbackCheck(
                    applicable=True,
                    gateway_reachable=False,
                    nft_rule_present=None,
                    nft_rule_scope_matches=None,
                    nft_table_and_chain=None,
                    nft_interface=None,
                    nft_rule_handle=None,
                    nft_policy_version=None,
                ),
                None,
                None,
                None,
            )

        observed_gen = body.get("enforcement_generation")
        gw_clock_str = body.get("gateway_clock_utc")
        freshness_ms: int | None = None
        if isinstance(gw_clock_str, str):
            try:
                gw_dt = parse_utc_ms(gw_clock_str)
                freshness_ms = max(0, int((now_utc - gw_dt).total_seconds() * 1000))
            except ValueError:
                freshness_ms = None

        tag = f"gp0067:{request.run_id}:{request.action_id}:{request.attempt_id}"
        expected_handle = request.execution_reference.get("nft_rule_handle")
        active_rules = body.get("active_rules", [])
        matched: dict[str, Any] | None = None
        for r in active_rules:
            if not isinstance(r, dict):
                continue
            if r.get("comment_tag") == tag:
                if expected_handle is None or str(r.get("nft_rule_handle")) == str(expected_handle):
                    matched = r
                    break

        if matched is None:
            return (
                ControlPlaneReadbackCheck(
                    applicable=True,
                    gateway_reachable=True,
                    nft_rule_present=False,
                    nft_rule_scope_matches=False,
                    nft_table_and_chain=None,
                    nft_interface=None,
                    nft_rule_handle=None,
                    nft_policy_version=body.get("nft_policy_version"),
                ),
                None,
                int(observed_gen) if isinstance(observed_gen, int) else None,
                freshness_ms,
            )

        scope_ok = _rule_scope_matches(request.expected_scope, matched.get("scope_summary", {}))
        ordered_ok = matched.get("nft_subchain") == "gp0067_containment"
        return (
            ControlPlaneReadbackCheck(
                applicable=True,
                gateway_reachable=True,
                nft_rule_present=True,
                nft_rule_scope_matches=scope_ok,
                nft_table_and_chain=matched.get("nft_table_and_chain"),
                nft_interface=matched.get("nft_interface"),
                nft_rule_handle=str(matched["nft_rule_handle"]) if matched.get("nft_rule_handle") is not None else None,
                nft_policy_version=body.get("nft_policy_version"),
            ),
            ordered_ok,
            int(observed_gen) if isinstance(observed_gen, int) else None,
            freshness_ms,
        )

    def _probe_data_plane(
        self,
        request: VerificationTriggerRequest,
        cycle_number: int,
    ) -> list[DataPlaneNegativeProbe]:
        if not request.applicable_checks.data_plane_negative_probe:
            return []

        if request.action_type == "A1_activate_decoy":
            # D07/D12 live profile-marker probe is not claimed implemented yet; return unknown honestly.
            decoy_ip = str(request.expected_scope.get("decoy_ip", "10.67.40.10"))
            decoy_port = int(request.expected_scope.get("decoy_port", 22))
            return [
                DataPlaneNegativeProbe(
                    probe_id=f"dp-a1-{cycle_number:03d}",
                    applicable=True,
                    tested_source_ip=self.config.verifier_source_ip,
                    tested_dest_ip=decoy_ip,
                    tested_dest_port=decoy_port,
                    tested_protocol="tcp",
                    path_probe_outcome="decoy_marker_unobservable",
                    probe_response_time_ms=None,
                )
            ]

        dest_ip = request.expected_scope.get("dest_ip") or request.expected_scope.get("target_ip")
        dest_port = request.expected_scope.get("dest_port")
        protocol = str(request.expected_scope.get("protocol", "tcp"))
        if not isinstance(dest_ip, str) or protocol not in ("tcp", "udp", "icmp"):
            return []
        if protocol == "tcp" and isinstance(dest_port, int):
            outcome, rtt_ms = self._tcp_probe(dest_ip, dest_port, self.config.probe_timeout_s)
            return [
                DataPlaneNegativeProbe(
                    probe_id=f"dp-tcp-{cycle_number:03d}",
                    applicable=True,
                    tested_source_ip=self.config.verifier_source_ip,
                    tested_dest_ip=dest_ip,
                    tested_dest_port=dest_port,
                    tested_protocol="tcp",
                    path_probe_outcome=outcome,
                    probe_response_time_ms=rtt_ms,
                )
            ]
        return [
            DataPlaneNegativeProbe(
                probe_id=f"dp-{protocol}-{cycle_number:03d}",
                applicable=True,
                tested_source_ip=self.config.verifier_source_ip,
                tested_dest_ip=dest_ip,
                tested_dest_port=int(dest_port) if isinstance(dest_port, int) and protocol != "icmp" else None,
                tested_protocol=protocol,  # type: ignore[arg-type]
                path_probe_outcome="probe_error",
                probe_response_time_ms=None,
            )
        ]

    def _probe_business(
        self,
        request: VerificationTriggerRequest,
        cycle_number: int,
    ) -> ApplicationPositiveCheck:
        if not request.applicable_checks.application_positive_check:
            return ApplicationPositiveCheck(
                applicable=False,
                probe_id=None,
                business_tx_succeeded=None,
                business_tx_failed_step=None,
                db_record_verified=None,
                synthetic_order_id=None,
                business_tx_latency_ms=None,
            )

        if not self.config.business_check_url:
            # Never fabricate pass or N/A when no business check endpoint is configured.
            return ApplicationPositiveCheck(
                applicable=True,
                probe_id=None,
                business_tx_succeeded=None,
                business_tx_failed_step=None,
                db_record_verified=None,
                synthetic_order_id=None,
                business_tx_latency_ms=None,
            )

        t0 = time.monotonic()
        try:
            resp = self._client.get(self.config.business_check_url)
            latency_ms = int((time.monotonic() - t0) * 1000)
            if resp.status_code != 200:
                return ApplicationPositiveCheck(
                    applicable=True,
                    probe_id=f"biz-{cycle_number:03d}",
                    business_tx_succeeded=False,
                    business_tx_failed_step="unknown",
                    db_record_verified=False,
                    synthetic_order_id=None,
                    business_tx_latency_ms=latency_ms,
                )
            data = resp.json()
            return ApplicationPositiveCheck(
                applicable=True,
                probe_id=f"biz-{cycle_number:03d}",
                business_tx_succeeded=bool(data.get("business_tx_succeeded")),
                business_tx_failed_step=data.get("business_tx_failed_step", "none"),
                db_record_verified=bool(data.get("db_record_verified")),
                synthetic_order_id=data.get("synthetic_order_id"),
                business_tx_latency_ms=int(data.get("business_tx_latency_ms", latency_ms)),
            )
        except (httpx.HTTPError, ValueError):
            return ApplicationPositiveCheck(
                applicable=True,
                probe_id=f"biz-{cycle_number:03d}",
                business_tx_succeeded=None,
                business_tx_failed_step=None,
                db_record_verified=None,
                synthetic_order_id=None,
                business_tx_latency_ms=None,
            )

    def _effective_clock_status(self) -> tuple[bool, int | None]:
        synced, offset_ms = self._chrony_check()
        if not synced and self.config.allow_isolated_local_clock:
            return True, offset_ms if offset_ms is not None else 0
        return synced, offset_ms

    def observe_cycle(
        self,
        request: VerificationTriggerRequest,
        cycle_number: int,
    ) -> CycleObservation:
        now_utc = datetime.now(timezone.utc)
        cp_check, ordered_ok, observed_gen, freshness_ms = self._probe_control_plane(request, now_utc)
        dp_probes = self._probe_data_plane(request, cycle_number)
        biz_check = self._probe_business(request, cycle_number)
        clock_ok, _offset_ms = self._effective_clock_status()

        gw_ok = (not cp_check.applicable) or (cp_check.gateway_reachable is True)
        sensor_status: SensorHealthStatus = "healthy" if (gw_ok and clock_ok) else "degraded"
        evidence_refs: list[CycleEvidenceRef] = []
        if cp_check.applicable and cp_check.gateway_reachable:
            evidence_refs.append(
                CycleEvidenceRef(record_type="ReadbackSnapshot", record_id=f"rb-{request.attempt_id}-{cycle_number:03d}")
            )
        for p in dp_probes:
            evidence_refs.append(CycleEvidenceRef(record_type="ProbeTrace", record_id=p.probe_id))
        if biz_check.applicable and biz_check.probe_id:
            evidence_refs.append(CycleEvidenceRef(record_type="BusinessTxCheck", record_id=biz_check.probe_id))

        return CycleObservation(
            probe_timestamp_utc=format_utc_ms(now_utc),
            monotonic_seconds=time.monotonic(),
            control_plane_readback=cp_check,
            data_plane_negative_probes=dp_probes,
            application_positive_check=biz_check,
            verifier_health=VerifierHealthBlock(
                verifier_heartbeat_ok=True,
                sensor_health_status=sensor_status,
                clock_sync_ok=clock_ok,
                telemetry_freshness_ms=freshness_ms,
            ),
            ordered_before_stateful_accept=ordered_ok,
            enforcement_generation_observed=observed_gen,
            probe_ambiguous=False,
            evidence_references=evidence_refs,
        )

    def health_snapshot(self) -> dict[str, Any]:
        clock_ok, offset_ms = self._effective_clock_status()
        gw_reachable = False
        try:
            resp = self._client.get(
                self._readback_url(),
                headers={"X-GP0067-Caller-Role": "verifier_readonly"},
            )
            gw_reachable = resp.status_code == 200
        except httpx.HTTPError:
            gw_reachable = False

        biz_reachable = False
        if self.config.business_check_url:
            try:
                resp = self._client.get(self.config.business_check_url)
                biz_reachable = resp.status_code == 200
            except httpx.HTTPError:
                biz_reachable = False

        sensor_status: SensorHealthStatus = "healthy" if (clock_ok and gw_reachable) else "degraded"
        return {
            "verifier_heartbeat_ok": True,
            "sensor_health_status": sensor_status,
            "clock_sync_ok": clock_ok,
            "clock_offset_ms": offset_ms,
            "gateway_ro_reachable": gw_reachable,
            "benign_probe_partner_reachable": biz_reachable,
            "pending_spool_count": 0,
        }
