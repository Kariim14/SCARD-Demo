"""Signed PolicyBundle, anti-rollback PolicySnapshotManager, and pinned Inventory/Dependency Catalogue.

All values in default_inventory_catalogue() match Mahmoud's AssetInventory_v1.json
and CS-03 v0.8 §14.3 exact dependency tuples (no Cartesian expansion).
Missing classifications always remain 'unknown', never 'optional'.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from pydantic import Field

from .canonical import canonical_digest, ed25519_sign, ed25519_verify, strict_json_loads
from .contracts import (
    ApprovalLevel,
    Base64UrlSig,
    OpaqueId,
    PosInt,
    SchemaVersion,
    Sha256Digest,
    StrictContractModel,
)
from .errors import GovernorRequestError


# ---------------------------------------------------------------------------
# Signed Policy Bundle
# ---------------------------------------------------------------------------


class TimingDefaults(StrictContractModel):
    l1_approval_deadline_s: PosInt = 120
    l2_approval_deadline_s: PosInt = 300
    grant_start_validity_s: PosInt = 30
    default_ttl_s: PosInt = 300
    min_ttl_s: PosInt = 60
    max_ttl_s: PosInt = 600
    evidence_max_age_s: PosInt = 60
    clock_skew_s: PosInt = 5
    revocation_refresh_s: PosInt = 5
    revocation_max_stale_s: PosInt = 15
    max_incident_proposals: PosInt = 3
    cooldown_s: PosInt = 10


class L0ExplicitAllow(StrictContractModel):
    A0_observe: bool = True
    A1_activate_decoy: bool = True
    A2_block_flow_optional_low_impact: bool = True
    A3_allowlist: bool = False
    A7_quarantine: bool = False


class L2Rules(StrictContractModel):
    A7_strict_requires_l2: bool = True
    subnet_allowlist_requires_l2: bool = True


class ProtectedReleaseRules(StrictContractModel):
    A7_release_min_level: Literal["L1", "L2"] = "L1"


class PolicyAttestation(StrictContractModel):
    record_type: Literal["PolicyBundle"]
    purpose: Literal["policy_bundle"]
    issuer: OpaqueId
    key_id: OpaqueId
    algorithm: Literal["Ed25519"]
    payload_digest: Sha256Digest
    signature: Base64UrlSig


class PolicyBundle(StrictContractModel):
    schema_version: SchemaVersion
    policy_version: OpaqueId
    trust_domain: OpaqueId
    catalog_version: OpaqueId
    inventory_reference: OpaqueId
    dependency_reference: OpaqueId
    sequence: PosInt
    allowed_actions: list[OpaqueId] = Field(min_length=1)
    intended_executors: dict[str, OpaqueId]
    allowed_callers: list[OpaqueId] = Field(min_length=1)
    l0_explicit_allow: L0ExplicitAllow
    l2_rules: L2Rules
    protected_release_rules: ProtectedReleaseRules
    timing_defaults: TimingDefaults
    attestation: PolicyAttestation


def load_policy_template(path: Path) -> dict[str, Any]:
    """Load an unsigned policy template JSON, stripping documentation keys starting with '_'."""
    raw = strict_json_loads(path.read_bytes())
    if not isinstance(raw, dict):
        raise ValueError("Policy template must be a JSON object")
    return {k: v for k, v in raw.items() if not k.startswith("_")}


def sign_policy_bundle(
    unsigned_body: dict[str, Any],
    *,
    private_key: Ed25519PrivateKey,
    key_id: str,
    issuer: str = "policy-admin",
) -> PolicyBundle:
    """Sign a PolicyBundle payload using a dedicated admin policy key."""
    signable = dict(unsigned_body)
    signable.pop("attestation", None)
    signable["attestation"] = {
        "record_type": "PolicyBundle",
        "purpose": "policy_bundle",
        "issuer": issuer,
        "key_id": key_id,
        "algorithm": "Ed25519",
    }
    canonical, digest = canonical_digest(signable)
    signature = ed25519_sign(private_key, canonical)
    full = dict(unsigned_body)
    full["attestation"] = {
        **signable["attestation"],
        "payload_digest": digest,
        "signature": signature,
    }
    return PolicyBundle.model_validate(full)


def _policy_signable_projection(bundle: PolicyBundle) -> dict[str, Any]:
    data = bundle.model_dump()
    att = dict(data["attestation"])
    att.pop("payload_digest", None)
    att.pop("signature", None)
    data["attestation"] = att
    return data


def compute_policy_hash(bundle: PolicyBundle) -> str:
    """Return canonical SHA-256 digest of the PolicyBundle signable body."""
    _, digest = canonical_digest(_policy_signable_projection(bundle))
    return digest


class PolicySnapshotManager:
    """Verifies signed PolicyBundles, enforces anti-rollback, and serves the active snapshot."""

    def __init__(
        self,
        trusted_policy_keys: dict[str, Ed25519PublicKey],
        expected_trust_domain: str,
        expected_issuer: str = "policy-admin",
    ) -> None:
        self._trusted_keys = dict(trusted_policy_keys)
        self._expected_trust_domain = expected_trust_domain
        self._expected_issuer = expected_issuer
        self._active: PolicyBundle | None = None
        self._active_hash: str | None = None
        self._highest_sequence: int = 0

    def activate(self, bundle: PolicyBundle) -> str:
        """Validate signature, domain, and monotonic sequence; activate atomically."""
        if bundle.trust_domain != self._expected_trust_domain:
            raise GovernorRequestError(
                403,
                "POLICY_TRUST_DOMAIN_MISMATCH",
                f"Policy trust_domain {bundle.trust_domain!r} does not match expected domain",
            )
        att = bundle.attestation
        if att.issuer != self._expected_issuer:
            raise GovernorRequestError(
                403,
                "POLICY_ISSUER_INVALID",
                f"Untrusted policy issuer {att.issuer!r}",
            )
        pub = self._trusted_keys.get(att.key_id)
        if pub is None:
            raise GovernorRequestError(
                403,
                "POLICY_KEY_UNTRUSTED",
                f"Unknown policy signing key_id {att.key_id!r}",
            )
        canonical, digest = canonical_digest(_policy_signable_projection(bundle))
        if digest != att.payload_digest:
            raise GovernorRequestError(
                403,
                "POLICY_DIGEST_MISMATCH",
                "PolicyBundle payload_digest does not match canonical bytes",
            )
        if not ed25519_verify(pub, canonical, att.signature):
            raise GovernorRequestError(
                403,
                "POLICY_SIGNATURE_INVALID",
                "PolicyBundle Ed25519 signature verification failed",
            )
        if bundle.sequence < self._highest_sequence:
            raise GovernorRequestError(
                409,
                "POLICY_ROLLBACK",
                f"Policy sequence {bundle.sequence} < highest accepted {self._highest_sequence}",
            )
        if bundle.sequence == self._highest_sequence and self._active is not None:
            if digest == self._active_hash:
                return self._active_hash
            raise GovernorRequestError(
                409,
                "POLICY_SEQUENCE_CONFLICT",
                f"Conflicting PolicyBundle for sequence {bundle.sequence}",
            )
        self._active = bundle
        self._active_hash = digest
        self._highest_sequence = bundle.sequence
        return digest

    def get_active(self) -> tuple[PolicyBundle, str]:
        """Return (active PolicyBundle, policy_hash) or fail closed with 503."""
        if self._active is None or self._active_hash is None:
            raise GovernorRequestError(
                503,
                "POLICY_UNAVAILABLE",
                "No trusted active PolicyBundle is loaded",
            )
        return self._active, self._active_hash


# ---------------------------------------------------------------------------
# Pinned Inventory, Dependency Model & Decoy Profile Catalogue
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class AssetRecord:
    asset_id: str
    subnet: str
    ip_addresses: tuple[str, ...]
    gateway_interface: str | None
    trust_assumption: str
    owner_component: str
    exposed_ports: tuple[tuple[str, int], ...] = ()


@dataclass(frozen=True)
class DependencyLink:
    """Explicit single endpoint/protocol/port tuple (no Cartesian expansion)."""

    dependency_id: str
    source_asset_id: str
    dest_asset_id: str
    protocol: Literal["tcp", "udp", "icmp"]
    port: int | None
    classification: Literal["required", "optional", "unknown"]
    criticality: str | None
    allowlist_removable: bool


@dataclass(frozen=True)
class AllowlistProfile:
    profile_reference: str
    target_asset_id: str
    required_dependency_ids: tuple[str, ...]
    permitted_optional_dependency_ids: tuple[str, ...]
    deny_direction: Literal["bidirectional"] = "bidirectional"
    default_policy: Literal["drop"] = "drop"


@dataclass(frozen=True)
class DecoyProfileSpec:
    profile_id: str
    profile_version: str
    bundle_sha256: str
    fixed_hostname: str
    fixed_ssh_banner: str
    lure_tier: Literal["base", "med", "high"]
    expected_profile_marker_ref: str
    safe_reversion_profile_id: str


class InventoryCatalogueStore:
    """Immutable pinned inventory, dependency tuples, allowlists, and decoy profiles."""

    def __init__(
        self,
        *,
        inventory_reference: str,
        inventory_digest: str,
        dependency_reference: str,
        dependency_digest: str,
        catalog_version: str,
        assets: dict[str, AssetRecord],
        dependency_links: tuple[DependencyLink, ...],
        allowlist_profiles: dict[str, AllowlistProfile],
        decoy_profiles: dict[str, DecoyProfileSpec],
        approved_a0_sources: frozenset[str],
    ) -> None:
        self.inventory_reference = inventory_reference
        self.inventory_digest = inventory_digest
        self.dependency_reference = dependency_reference
        self.dependency_digest = dependency_digest
        self.catalog_version = catalog_version
        self.assets = assets
        self.dependency_links = dependency_links
        self.allowlist_profiles = allowlist_profiles
        self.decoy_profiles = decoy_profiles
        self.approved_a0_sources = approved_a0_sources

    def get_asset(self, asset_id: str) -> AssetRecord | None:
        return self.assets.get(asset_id)

    def match_dependencies(
        self,
        source_asset_id: str,
        dest_asset_id: str,
        protocol: str,
        dest_port: int | None,
    ) -> list[DependencyLink]:
        """Match exact endpoint/protocol/port tuple — never Cartesian expansion."""
        return [
            link
            for link in self.dependency_links
            if link.source_asset_id == source_asset_id
            and link.dest_asset_id == dest_asset_id
            and link.protocol == protocol
            and link.port == dest_port
        ]

    def get_allowlist_profile(self, profile_reference: str) -> AllowlistProfile | None:
        return self.allowlist_profiles.get(profile_reference)

    def get_decoy_profile(self, profile_id: str, version: str) -> DecoyProfileSpec | None:
        spec = self.decoy_profiles.get(profile_id)
        if spec is None or spec.profile_version != version:
            return None
        return spec

    def classify_dependency_id(self, dep_id: str) -> Literal["required", "optional", "unknown"]:
        """Return classification for a dependency ID; missing always returns 'unknown'."""
        matches = [link.classification for link in self.dependency_links if link.dependency_id == dep_id]
        if not matches:
            return "unknown"
        if "required" in matches:
            return "required"
        if "unknown" in matches:
            return "unknown"
        return "optional"

    def is_protected_management_asset(self, asset_id: str) -> bool:
        asset = self.assets.get(asset_id)
        if asset is None:
            return False
        return asset.subnet in ("10.67.50.0/24", "10.67.60.0/24") or asset_id in (
            "GW-01",
            "CTRL-01",
            "MON-01",
            "VER-01",
        )


def _digest_for(label: str, payload: dict[str, Any]) -> str:
    _, digest = canonical_digest({"label": label, "data": payload})
    return digest


def build_default_lab9_catalogue(
    *,
    catalog_version: str = "catalog-lab9-v1.0",
) -> InventoryCatalogueStore:
    """Build pinned inventory-lab9-v1.0 / deps-orderapp-v1.0 / allowlist-ws01-baseline-v1.

    Explicitly expands known tuples from AssetInventory_v1.json scope notes so
    never-permitted edges (e.g., VER-01 -> DEC-01:8445) are NOT granted.
    """
    assets = {
        "GW-01": AssetRecord(
            asset_id="GW-01",
            subnet="all_lab_subnets",
            ip_addresses=(
                "10.67.10.1",
                "10.67.20.1",
                "10.67.30.1",
                "10.67.31.1",
                "10.67.40.1",
                "10.67.50.1",
                "10.67.60.1",
            ),
            gateway_interface="if-management",
            trust_assumption="trusted_external_enforcement_point",
            owner_component="C08",
            exposed_ports=(("tcp", 8443),),
        ),
        "ATT-01": AssetRecord(
            asset_id="ATT-01",
            subnet="10.67.10.0/24",
            ip_addresses=("10.67.10.10",),
            gateway_interface="if-attack",
            trust_assumption="untrusted_attack_origin",
            owner_component="C13",
        ),
        "BENIGN-01": AssetRecord(
            asset_id="BENIGN-01",
            subnet="10.67.20.0/24",
            ip_addresses=("10.67.20.10",),
            gateway_interface="if-client",
            trust_assumption="benign_client",
            owner_component="C13",
        ),
        "WS-01": AssetRecord(
            asset_id="WS-01",
            subnet="10.67.20.0/24",
            ip_addresses=("10.67.20.20",),
            gateway_interface="if-client",
            trust_assumption="potentially_compromised_endpoint",
            owner_component="C13",
        ),
        "APP-01": AssetRecord(
            asset_id="APP-01",
            subnet="10.67.30.0/24",
            ip_addresses=("10.67.30.10",),
            gateway_interface="if-business",
            trust_assumption="protected_business_asset",
            owner_component="C08",
            exposed_ports=(("tcp", 22), ("tcp", 443)),
        ),
        "DB-01": AssetRecord(
            asset_id="DB-01",
            subnet="10.67.31.0/24",
            ip_addresses=("10.67.31.20",),
            gateway_interface="if-database",
            trust_assumption="protected_data_asset",
            owner_component="C08",
            exposed_ports=(("tcp", 5432),),
        ),
        "DEC-01": AssetRecord(
            asset_id="DEC-01",
            subnet="10.67.40.0/24",
            ip_addresses=("10.67.40.10",),
            gateway_interface="if-decoy",
            trust_assumption="isolated_deception_asset",
            owner_component="C06",
            exposed_ports=(("tcp", 22), ("tcp", 8445)),
        ),
        "CTRL-01": AssetRecord(
            asset_id="CTRL-01",
            subnet="10.67.50.0/24",
            ip_addresses=("10.67.50.10",),
            gateway_interface="if-management",
            trust_assumption="trusted_control_plane",
            owner_component="CS",
        ),
        "MON-01": AssetRecord(
            asset_id="MON-01",
            subnet="10.67.50.0/24",
            ip_addresses=("10.67.50.20",),
            gateway_interface="if-management",
            trust_assumption="trusted_telemetry_collector",
            owner_component="C06",
            exposed_ports=(("tcp", 1514), ("tcp", 1515)),
        ),
        "VER-01": AssetRecord(
            asset_id="VER-01",
            subnet="10.67.60.0/24",
            ip_addresses=("10.67.60.10",),
            gateway_interface="if-verification",
            trust_assumption="independent_verifier",
            owner_component="C09",
            exposed_ports=(("tcp", 8444),),
        ),
    }

    # Explicit per-link tuples per CS-03 §14.3 (no Cartesian expansion).
    dependency_links = (
        # Required business workflow paths
        DependencyLink("dep-biz-order-api", "BENIGN-01", "APP-01", "tcp", 443, "required", "critical_business_workflow", False),
        DependencyLink("dep-biz-order-db", "APP-01", "DB-01", "tcp", 5432, "required", "critical_business_workflow", False),
        # Required telemetry paths to MON-01
        DependencyLink("dep-infra-telemetry", "WS-01", "MON-01", "tcp", 1514, "required", "mandatory_telemetry", False),
        DependencyLink("dep-infra-telemetry", "WS-01", "MON-01", "tcp", 1515, "required", "mandatory_telemetry", False),
        DependencyLink("dep-infra-telemetry", "APP-01", "MON-01", "tcp", 1514, "required", "mandatory_telemetry", False),
        DependencyLink("dep-infra-telemetry", "APP-01", "MON-01", "tcp", 1515, "required", "mandatory_telemetry", False),
        DependencyLink("dep-infra-telemetry", "DB-01", "MON-01", "tcp", 1514, "required", "mandatory_telemetry", False),
        DependencyLink("dep-infra-telemetry", "DB-01", "MON-01", "tcp", 1515, "required", "mandatory_telemetry", False),
        DependencyLink("dep-infra-telemetry", "DEC-01", "MON-01", "tcp", 1514, "required", "mandatory_telemetry", False),
        DependencyLink("dep-infra-telemetry", "DEC-01", "MON-01", "tcp", 1515, "required", "mandatory_telemetry", False),
        # Required time sync
        DependencyLink("dep-infra-time-sync", "WS-01", "GW-01", "udp", 123, "required", "mandatory_time_sync", False),
        DependencyLink("dep-infra-time-sync", "APP-01", "GW-01", "udp", 123, "required", "mandatory_time_sync", False),
        DependencyLink("dep-infra-time-sync", "DB-01", "GW-01", "udp", 123, "required", "mandatory_time_sync", False),
        DependencyLink("dep-infra-time-sync", "DEC-01", "GW-01", "udp", 123, "required", "mandatory_time_sync", False),
        # Required control & verification paths (per scope_note: VER-01 never hits DEC-01:8445)
        DependencyLink("dep-ctrl-mgmt-ver", "CTRL-01", "GW-01", "tcp", 8443, "required", "protected_control_and_verification", False),
        DependencyLink("dep-ctrl-mgmt-ver", "CTRL-01", "DEC-01", "tcp", 8445, "required", "protected_control_and_verification", False),
        DependencyLink("dep-ctrl-mgmt-ver", "CTRL-01", "VER-01", "tcp", 8444, "required", "protected_control_and_verification", False),
        DependencyLink("dep-ctrl-mgmt-ver", "VER-01", "GW-01", "tcp", 8443, "required", "protected_control_and_verification", False),
        DependencyLink("dep-ctrl-mgmt-ver", "VER-01", "DEC-01", "tcp", 22, "required", "protected_control_and_verification", False),
        # Optional workstation paths
        DependencyLink("approved_order_service_access", "WS-01", "APP-01", "tcp", 443, "optional", "non_critical_workstation_access", True),
        DependencyLink("ws01_app01_ssh_admin_test", "WS-01", "APP-01", "tcp", 22, "optional", None, True),
    )

    allowlist_profiles = {
        "allowlist-ws01-baseline-v1": AllowlistProfile(
            profile_reference="allowlist-ws01-baseline-v1",
            target_asset_id="WS-01",
            required_dependency_ids=("dep-infra-telemetry", "dep-infra-time-sync"),
            permitted_optional_dependency_ids=("approved_order_service_access",),
        )
    }

    base_bundle_digest = _digest_for("cowrie-prof-base-v1", {"tier": "base", "marker": "marker-base-v1-skel"})
    med_bundle_digest = _digest_for("cowrie-prof-med-v1", {"tier": "med", "marker": "marker-med-v1-readme"})
    high_bundle_digest = _digest_for("cowrie-prof-high-v1", {"tier": "high", "marker": "marker-high-v1-staging"})

    decoy_profiles = {
        "cowrie-prof-base-v1": DecoyProfileSpec(
            profile_id="cowrie-prof-base-v1",
            profile_version="1.0",
            bundle_sha256=base_bundle_digest,
            fixed_hostname="decoy-srv-01",
            fixed_ssh_banner="SSH-2.0-OpenSSH_9.2p1",
            lure_tier="base",
            expected_profile_marker_ref="marker-base-v1-skel",
            safe_reversion_profile_id="cowrie-prof-base-v1",
        ),
        "cowrie-prof-med-v1": DecoyProfileSpec(
            profile_id="cowrie-prof-med-v1",
            profile_version="1.0",
            bundle_sha256=med_bundle_digest,
            fixed_hostname="decoy-srv-01",
            fixed_ssh_banner="SSH-2.0-OpenSSH_9.2p1",
            lure_tier="med",
            expected_profile_marker_ref="marker-med-v1-readme",
            safe_reversion_profile_id="cowrie-prof-base-v1",
        ),
        "cowrie-prof-high-v1": DecoyProfileSpec(
            profile_id="cowrie-prof-high-v1",
            profile_version="1.0",
            bundle_sha256=high_bundle_digest,
            fixed_hostname="decoy-srv-01",
            fixed_ssh_banner="SSH-2.0-OpenSSH_9.2p1",
            lure_tier="high",
            expected_profile_marker_ref="marker-high-v1-staging",
            safe_reversion_profile_id="cowrie-prof-base-v1",
        ),
    }

    inv_digest = _digest_for("inventory-lab9-v1.0", {"assets": sorted(assets.keys())})
    dep_digest = _digest_for(
        "deps-orderapp-v1.0",
        {"links": [f"{l.dependency_id}:{l.source_asset_id}->{l.dest_asset_id}:{l.protocol}:{l.port}" for l in dependency_links]},
    )

    return InventoryCatalogueStore(
        inventory_reference="inventory-lab9-v1.0",
        inventory_digest=inv_digest,
        dependency_reference="deps-orderapp-v1.0",
        dependency_digest=dep_digest,
        catalog_version=catalog_version,
        assets=assets,
        dependency_links=dependency_links,
        allowlist_profiles=allowlist_profiles,
        decoy_profiles=decoy_profiles,
        approved_a0_sources=frozenset({"MON-01", "GW-01", "VER-01"}),
    )


def build_local_demo_catalogue(
    *,
    catalog_version: str = "catalog-local-demo-v1.0",
) -> InventoryCatalogueStore:
    """Build local-demo catalogue extending lab9 with M07 APP-01 HTTP/health ports.

    - Adds APP-01 exposed ports tcp:8080 (synthetic target) and tcp:8081 (health).
    - Adds WS-01 -> APP-01:tcp:8080 as optional (eligible for L0 A2_block_flow).
    - Adds VER-01 -> APP-01:tcp:8081 as required (protected business health check).
    """
    base = build_default_lab9_catalogue(catalog_version=catalog_version)
    assets = dict(base.assets)
    app01 = assets["APP-01"]
    assets["APP-01"] = AssetRecord(
        asset_id=app01.asset_id,
        subnet=app01.subnet,
        ip_addresses=app01.ip_addresses,
        gateway_interface=app01.gateway_interface,
        trust_assumption=app01.trust_assumption,
        owner_component=app01.owner_component,
        exposed_ports=app01.exposed_ports + (("tcp", 8080), ("tcp", 8081)),
    )
    dependency_links = base.dependency_links + (
        DependencyLink(
            "ws01_app01_local_demo_http",
            "WS-01",
            "APP-01",
            "tcp",
            8080,
            "optional",
            "non_critical_workstation_access",
            True,
        ),
        DependencyLink(
            "dep-biz-local-demo-health",
            "VER-01",
            "APP-01",
            "tcp",
            8081,
            "required",
            "critical_business_workflow",
            False,
        ),
    )
    inv_digest = _digest_for("inventory-local-demo-v1.0", {"assets": sorted(assets.keys())})
    dep_digest = _digest_for(
        "deps-local-demo-v1.0",
        {
            "links": [
                f"{l.dependency_id}:{l.source_asset_id}->{l.dest_asset_id}:{l.protocol}:{l.port}"
                for l in dependency_links
            ]
        },
    )
    return InventoryCatalogueStore(
        inventory_reference="inventory-local-demo-v1.0",
        inventory_digest=inv_digest,
        dependency_reference="deps-local-demo-v1.0",
        dependency_digest=dep_digest,
        catalog_version=catalog_version,
        assets=assets,
        dependency_links=dependency_links,
        allowlist_profiles=base.allowlist_profiles,
        decoy_profiles=base.decoy_profiles,
        approved_a0_sources=base.approved_a0_sources,
    )


def approval_level_max(a: ApprovalLevel, b: ApprovalLevel) -> ApprovalLevel:
    order = {"L0": 0, "L1": 1, "L2": 2}
    return a if order[a] >= order[b] else b
