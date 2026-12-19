"""Pluggable C08 executors: NoEffectFakeExecutor (F0/F1) and LinuxNftablesExecutor (F2).

LinuxNftablesExecutor never invokes shell=True and compiles closed, parameterized
nft argv arrays solely for A2_block_flow, A3_allowlist, and A7_quarantine.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import timedelta
import json
import subprocess
from typing import Callable, Protocol

from contracts.canonical import format_utc_ms, parse_utc_ms, sha256_prefixed
from contracts.models import (
    A2Parameters,
    A3Parameters,
    A7Parameters,
    ConfigurationReadbackReference,
    GatewayExecuteRequest,
    GatewayRollbackRequest,
)


class ExecutorUncertainError(RuntimeError):
    """Raised when an executor call times out or leaves physical outcome uncertain (NFR-09)."""


class ExecutorMissingHandleError(LookupError):
    """Raised when a tracked nftables handle cannot be found for rollback."""


@dataclass
class AppliedRuleRecord:
    nft_rule_handle: str
    nft_table_and_chain: str
    nft_subchain: str
    nft_interface: str
    comment_tag: str
    action_type: str
    target_asset_id: str
    scope_summary: dict[str, object]
    applied_at_utc: str
    reassessment_due_at_utc: str


def make_comment_tag(run_id: str, action_id: str, attempt_id: str) -> str:
    return f"gp0067:{run_id}:{action_id}:{attempt_id}"


def expected_scope_summary(req: GatewayExecuteRequest) -> tuple[str, str, dict[str, object]]:
    """Return canonical (subchain, interface, scope_summary) for a validated execute request."""
    p = req.parameters
    if isinstance(p, A2Parameters):
        return (
            "gp0067_a2_block_flow",
            p.interface,
            {
                "source_ip": p.source_ip,
                "dest_ip": p.dest_ip,
                "protocol": p.protocol,
                "dest_port": p.dest_port,
                "verdict": p.rule_action,
            },
        )
    if isinstance(p, A3Parameters):
        return (
            "gp0067_a3_allowlist",
            p.interface,
            {
                "target_scope_type": p.target_scope_type,
                "target_cidr_or_ip": p.target_cidr_or_ip,
                "allowlist_profile_reference": p.allowlist_profile_reference,
                "default_policy": p.default_policy,
            },
        )
    assert isinstance(p, A7Parameters)
    return (
        "gp0067_a7_quarantine",
        p.interface,
        {
            "target_ip": p.target_ip,
            "quarantine_mode": p.quarantine_mode,
            "previous_mode": p.previous_mode,
        },
    )


class EffectExecutor(Protocol):
    def apply_execute(
        self,
        req: GatewayExecuteRequest,
        *,
        now_utc_str: str,
        new_generation: int,
    ) -> ConfigurationReadbackReference: ...

    def apply_rollback(
        self,
        req: GatewayRollbackRequest,
        *,
        now_utc_str: str,
        new_generation: int,
    ) -> ConfigurationReadbackReference: ...

    def list_active_rules(self) -> list[AppliedRuleRecord]: ...

    def ruleset_digest(self) -> str: ...


class NoEffectFakeExecutor:
    """Zero-side-effect fake executor for F0/F1 tests with NFR-09 fault injection."""

    def __init__(
        self,
        *,
        nft_table_and_chain: str = "inet filter forward",
        nft_policy_version: str = "v1.3",
    ) -> None:
        self._table_chain = nft_table_and_chain
        self._policy_version = nft_policy_version
        self._next_handle = 47
        self._rules: dict[str, AppliedRuleRecord] = {}
        self.execute_calls: int = 0
        self.rollback_calls: int = 0
        # Fault-injection flags for NFR-09 reconciliation tests (F0 only)
        self.inject_crash_before_apply: bool = False
        self.inject_crash_after_apply: bool = False
        self.inject_scope_mismatch_after_apply: bool = False

    def ruleset_digest(self) -> str:
        payload = "|".join(
            f"{h}:{r.comment_tag}:{r.applied_at_utc}" for h, r in sorted(self._rules.items())
        ).encode("utf-8")
        return sha256_prefixed(payload)

    def apply_execute(
        self,
        req: GatewayExecuteRequest,
        *,
        now_utc_str: str,
        new_generation: int,
    ) -> ConfigurationReadbackReference:
        self.execute_calls += 1
        if self.inject_crash_before_apply:
            self.inject_crash_before_apply = False
            raise ExecutorUncertainError("Simulated crash/timeout before rule insertion")

        handle = str(self._next_handle)
        self._next_handle += 1
        subchain, iface, scope = expected_scope_summary(req)
        if self.inject_scope_mismatch_after_apply:
            scope = dict(scope)
            if "dest_port" in scope:
                scope["dest_port"] = 9999
            else:
                scope["tampered"] = True

        reassess_dt = parse_utc_ms(now_utc_str) + timedelta(seconds=req.restriction_ttl_seconds)
        self._rules[handle] = AppliedRuleRecord(
            nft_rule_handle=handle,
            nft_table_and_chain=self._table_chain,
            nft_subchain=subchain,
            nft_interface=iface,
            comment_tag=make_comment_tag(req.run_id, req.action_id, req.attempt_id),
            action_type=req.action_type,
            target_asset_id=req.target_asset_id,
            scope_summary=scope,
            applied_at_utc=now_utc_str,
            reassessment_due_at_utc=format_utc_ms(reassess_dt),
        )

        if self.inject_scope_mismatch_after_apply:
            self.inject_scope_mismatch_after_apply = False
            raise ExecutorUncertainError("Simulated crash after mismatched rule insertion")
        if self.inject_crash_after_apply:
            self.inject_crash_after_apply = False
            raise ExecutorUncertainError("Simulated crash/timeout after rule insertion")

        return ConfigurationReadbackReference(
            nft_table_and_chain=self._table_chain,
            nft_interface=iface,
            nft_rule_handle=handle,
            nft_policy_version=self._policy_version,
            ruleset_digest=self.ruleset_digest(),
            readback_timestamp_utc=now_utc_str,
            applied_at_utc=now_utc_str,
        )

    def apply_rollback(
        self,
        req: GatewayRollbackRequest,
        *,
        now_utc_str: str,
        new_generation: int,
    ) -> ConfigurationReadbackReference:
        self.rollback_calls += 1
        removed = self._rules.pop(req.nft_rule_handle, None)
        if removed is None:
            raise ExecutorMissingHandleError(
                f"Tracked nftables rule handle {req.nft_rule_handle!r} not found."
            )
        return ConfigurationReadbackReference(
            nft_table_and_chain=req.nft_table_and_chain,
            nft_interface=req.nft_interface,
            nft_rule_handle=req.nft_rule_handle,
            nft_policy_version=self._policy_version,
            ruleset_digest=self.ruleset_digest(),
            readback_timestamp_utc=now_utc_str,
            applied_at_utc=removed.applied_at_utc,
        )

    def list_active_rules(self) -> list[AppliedRuleRecord]:
        return list(self._rules.values())


CommandRunner = Callable[[list[str]], tuple[int, str, str]]


def _default_subprocess_runner(argv: list[str]) -> tuple[int, str, str]:
    proc = subprocess.run(argv, shell=False, capture_output=True, text=True, check=False)
    return proc.returncode, proc.stdout, proc.stderr


class LinuxNftablesExecutor:
    """Closed, parameterized nftables executor for Linux GW-01 (F2).

    Never uses shell=True. Can be unit-tested on Windows using an injected mock runner.
    """

    def __init__(
        self,
        *,
        family: str = "inet",
        table: str = "filter",
        chain: str = "gp0067_containment",
        nft_binary: str = "nft",
        nft_policy_version: str = "v1.3",
        runner: CommandRunner | None = None,
    ) -> None:
        self.family = family
        self.table = table
        self.chain = chain
        self.nft_binary = nft_binary
        self.nft_policy_version = nft_policy_version
        self._runner: CommandRunner = runner or _default_subprocess_runner
        self._last_readback_digest: str = sha256_prefixed(b"")

    @property
    def table_and_chain(self) -> str:
        return f"{self.family} {self.table} {self.chain}"

    def build_add_rule_argv(self, req: GatewayExecuteRequest) -> list[str]:
        """Compile a strictly closed nft add rule argv vector."""
        comment = make_comment_tag(req.run_id, req.action_id, req.attempt_id)
        base = [self.nft_binary, "add", "rule", self.family, self.table, self.chain]
        p = req.parameters
        if isinstance(p, A2Parameters):
            argv = base + [
                "iifname",
                p.interface,
                "ip",
                "saddr",
                p.source_ip,
                "ip",
                "daddr",
                p.dest_ip,
            ]
            if p.protocol in ("tcp", "udp"):
                assert p.dest_port is not None
                argv += [p.protocol, "dport", str(p.dest_port)]
            else:
                argv += ["ip", "protocol", "icmp"]
            argv += ["ct", "state", "new,established", "counter", "drop", "comment", f'"{comment}"']
            return argv
        if isinstance(p, A3Parameters):
            # Default drop anchor rule for scoped host/subnet; allowlist rules sit ahead in dedicated chain
            return base + [
                "iifname",
                p.interface,
                "ip",
                "saddr",
                p.target_cidr_or_ip,
                "ct",
                "state",
                "new,established",
                "counter",
                "drop",
                "comment",
                f'"{comment}"',
            ]
        assert isinstance(p, A7Parameters)
        return base + [
            "iifname",
            p.interface,
            "ip",
            "saddr",
            p.target_ip,
            "ct",
            "state",
            "new,established",
            "counter",
            "drop",
            "comment",
            f'"{comment}"',
        ]

    def build_delete_rule_argv(self, handle: str) -> list[str]:
        if not handle.isdigit():
            raise ValueError(f"nft rule handle must be numeric string, got {handle!r}")
        return [self.nft_binary, "delete", "rule", self.family, self.table, self.chain, "handle", handle]

    def _run(self, argv: list[str]) -> str:
        rc, stdout, stderr = self._runner(argv)
        if rc != 0:
            raise ExecutorUncertainError(f"nft command failed (rc={rc}): {stderr.strip()}")
        return stdout

    def _parse_ruleset_json(self, stdout: str) -> list[AppliedRuleRecord]:
        self._last_readback_digest = sha256_prefixed(stdout.encode("utf-8"))
        data = json.loads(stdout)
        entries = data.get("nftables", [])
        records: list[AppliedRuleRecord] = []
        for entry in entries:
            rule = entry.get("rule")
            if not isinstance(rule, dict):
                continue
            comment = rule.get("comment")
            if not isinstance(comment, str) or not comment.startswith("gp0067:"):
                continue
            handle = str(rule.get("handle", ""))
            iface = ""
            scope: dict[str, object] = {}
            for expr in rule.get("expr", []):
                if "match" in expr:
                    m = expr["match"]
                    left = m.get("left", {})
                    right = m.get("right")
                    if "meta" in left and left["meta"].get("key") == "iifname":
                        iface = str(right)
                    elif "payload" in left:
                        pl = left["payload"]
                        proto = str(pl.get("protocol", ""))
                        fld = str(pl.get("field", ""))
                        if proto == "ip" and fld == "saddr":
                            scope["source_ip"] = right
                        elif proto == "ip" and fld == "daddr":
                            scope["dest_ip"] = right
                        elif proto in ("tcp", "udp") and fld == "dport":
                            scope["protocol"] = proto
                            scope["dest_port"] = int(right) if isinstance(right, (int, str)) and str(right).isdigit() else right
                        elif proto == "ip" and fld == "protocol" and right == "icmp":
                            scope["protocol"] = "icmp"
                            scope["dest_port"] = None
                        else:
                            scope[f"{proto}.{fld}"] = right
                elif "drop" in expr:
                    scope["verdict"] = "drop"
            records.append(
                AppliedRuleRecord(
                    nft_rule_handle=handle,
                    nft_table_and_chain=f"{rule.get('family', self.family)} {rule.get('table', self.table)} {rule.get('chain', self.chain)}",
                    nft_subchain=str(rule.get("chain", self.chain)),
                    nft_interface=iface,
                    comment_tag=comment,
                    action_type="A2_block_flow",
                    target_asset_id="unknown",
                    scope_summary=scope,
                    applied_at_utc="1970-01-01T00:00:00.000Z",
                    reassessment_due_at_utc="1970-01-01T00:00:00.000Z",
                )
            )
        return records

    def list_active_rules(self) -> list[AppliedRuleRecord]:
        stdout = self._run([self.nft_binary, "-j", "-a", "list", "ruleset"])
        return self._parse_ruleset_json(stdout)

    def ruleset_digest(self) -> str:
        stdout = self._run([self.nft_binary, "-j", "-a", "list", "ruleset"])
        self._last_readback_digest = sha256_prefixed(stdout.encode("utf-8"))
        return self._last_readback_digest

    def apply_execute(
        self,
        req: GatewayExecuteRequest,
        *,
        now_utc_str: str,
        new_generation: int,
    ) -> ConfigurationReadbackReference:
        argv = self.build_add_rule_argv(req)
        self._run(argv)
        tag = make_comment_tag(req.run_id, req.action_id, req.attempt_id)
        rules = self.list_active_rules()
        matched = next((r for r in rules if r.comment_tag == tag), None)
        if matched is None:
            raise ExecutorUncertainError(f"Rule {tag!r} missing from live nftables readback after add")
        _sub, iface, _scope = expected_scope_summary(req)
        return ConfigurationReadbackReference(
            nft_table_and_chain=self.table_and_chain,
            nft_interface=iface,
            nft_rule_handle=matched.nft_rule_handle,
            nft_policy_version=self.nft_policy_version,
            ruleset_digest=self._last_readback_digest,
            readback_timestamp_utc=now_utc_str,
            applied_at_utc=now_utc_str,
        )

    def apply_rollback(
        self,
        req: GatewayRollbackRequest,
        *,
        now_utc_str: str,
        new_generation: int,
    ) -> ConfigurationReadbackReference:
        rules = self.list_active_rules()
        matched = next((r for r in rules if r.nft_rule_handle == req.nft_rule_handle), None)
        if matched is None:
            raise ExecutorMissingHandleError(f"Handle {req.nft_rule_handle!r} not found in live ruleset")
        self._run(self.build_delete_rule_argv(req.nft_rule_handle))
        after_rules = self.list_active_rules()
        if any(r.nft_rule_handle == req.nft_rule_handle for r in after_rules):
            raise ExecutorUncertainError(f"Handle {req.nft_rule_handle!r} still present after delete")
        return ConfigurationReadbackReference(
            nft_table_and_chain=req.nft_table_and_chain,
            nft_interface=req.nft_interface,
            nft_rule_handle=req.nft_rule_handle,
            nft_policy_version=self.nft_policy_version,
            ruleset_digest=self._last_readback_digest,
            readback_timestamp_utc=now_utc_str,
            applied_at_utc=matched.applied_at_utc,
        )
