from datetime import UTC, datetime
from decimal import Decimal

from contracts import StateSnapshot
from contracts.state import AssetContext, RiskContext, Uncertainty


def utc_text(value: datetime) -> str:
    return value.astimezone(UTC).isoformat().replace("+00:00", "Z")


def observation_freshness(timestamp: str, now: datetime, max_age: int, max_skew: int) -> str:
    if now.utcoffset() is None:
        raise ValueError("Clock must return an aware datetime")
    seconds, _, fraction = timestamp[:-1].partition(".")
    age = now - datetime.fromisoformat(seconds).replace(tzinfo=UTC)
    # Compare the subsecond part directly, including wire precision beyond microseconds.
    age_seconds = Decimal(age.days * 86400 + age.seconds) + Decimal(age.microseconds).scaleb(-6)
    if age_seconds < -max_skew or (
        age_seconds == -max_skew and fraction.strip("0")
    ):
        return "unknown"
    if age_seconds - max_age > Decimal(f"0.{fraction or '0'}"):
        return "stale"
    return "fresh"


def build_snapshot(
    *, run_id: str, state_id: str, revision: int, now: datetime,
    applied: list[dict], pending: list[dict],
) -> StateSnapshot:
    asset_context = AssetContext(
        inventory_reference=None, reachability_reference=None, trust_boundary_reference=None,
    )
    risk_context = RiskContext(
        attacker_estimate_reference=None, defensive_context_reference=None, deception_context_reference=None,
    )
    missing = [f"asset_context.{name}" for name, _ in asset_context]
    missing.extend(f"risk_context.{name}" for name, _ in risk_context)
    missing.extend(("attack_graph_reference", "dependency_reference", "uncertainty.sensor_health_reference"))
    return StateSnapshot(
        schema_version="1.0",
        state_id=state_id,
        run_id=run_id,
        revision=revision,
        created_at=utc_text(now),
        asset_context=asset_context,
        attack_graph_reference=None,
        dependency_reference=None,
        risk_context=risk_context,
        uncertainty=Uncertainty(
            missing=sorted(missing),
            stale_observations=[row["ref"] for row in applied if row["as_of_freshness"] == "stale"],
            delayed_observations=[row["ref"] for row in applied if row["intake_freshness"] == "stale"],
            noisy_observations=[],
            unknown_freshness_observations=[row["ref"] for row in applied if row["as_of_freshness"] == "unknown"],
            pending_observations=pending,
            conflicts=[],
            sensor_health_reference=None,
        ),
        observation_references=[row["ref"] for row in applied],
        verification_references=[],
    )


