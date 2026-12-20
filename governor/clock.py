"""UTC and monotonic clock abstractions for deterministic C07 evaluation.

All deadlines and signed timestamps use synchronized UTC (YYYY-MM-DDTHH:mm:ss.SSSZ).
Duration checks (e.g., sustained windows, elapsed time) use monotonic seconds.
An untrusted clock fails closed for affected privileged operations.
"""

from __future__ import annotations

import re
import time
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Protocol, runtime_checkable

# Strict millisecond UTC format required for signed CS-03 v0.8 records.
UTC_MS_REGEX = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$")
# Broader ISO-8601 UTC Z format accepted on unsigned/intake schemas (e.g. ActionProposal).
UTC_ANY_Z_REGEX = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,6})?Z$")


@runtime_checkable
class Clock(Protocol):
    """Protocol for injectable time sources."""

    def now_utc(self) -> datetime:
        """Return current timezone-aware UTC datetime."""

    def monotonic_seconds(self) -> float:
        """Return monotonic elapsed seconds for duration measurements."""

    def is_trusted(self) -> bool:
        """Return True iff the clock is synchronized and trusted."""


@dataclass
class FixedTestClock:
    """Deterministic test clock for F0/F1 unit tests and rehearsals."""

    _utc: datetime
    _monotonic: float = 0.0
    _trusted: bool = True

    def __post_init__(self) -> None:
        if self._utc.tzinfo is None:
            raise ValueError("FixedTestClock datetime must be timezone-aware UTC")
        self._utc = self._utc.astimezone(timezone.utc)

    def now_utc(self) -> datetime:
        return self._utc

    def monotonic_seconds(self) -> float:
        return self._monotonic

    def is_trusted(self) -> bool:
        return self._trusted

    def advance(self, seconds: float) -> None:
        """Advance both UTC and monotonic clocks forward."""
        if seconds < 0:
            raise ValueError("Cannot advance clock backwards")
        self._utc = self._utc + timedelta(seconds=seconds)
        self._monotonic += seconds

    def set_utc(self, new_utc: datetime) -> None:
        if new_utc.tzinfo is None:
            raise ValueError("new_utc must be timezone-aware UTC")
        self._utc = new_utc.astimezone(timezone.utc)

    def set_trusted(self, trusted: bool) -> None:
        self._trusted = trusted


@dataclass
class SystemClock:
    """Host UTC + monotonic clock for isolated local VM deployments."""

    trusted: bool = True

    def now_utc(self) -> datetime:
        return datetime.now(timezone.utc)

    def monotonic_seconds(self) -> float:
        return time.monotonic()

    def is_trusted(self) -> bool:
        return self.trusted


def format_utc_ms(dt: datetime) -> str:
    """Format a timezone-aware datetime as strict YYYY-MM-DDTHH:mm:ss.SSSZ.

    Rejects naive datetimes and avoids post-sign truncation by rounding/formatting
    at millisecond precision prior to signing.
    """
    if dt.tzinfo is None:
        raise ValueError("Datetime must be timezone-aware")
    utc = dt.astimezone(timezone.utc)
    ms = utc.microsecond // 1000
    return (
        f"{utc.year:04d}-{utc.month:02d}-{utc.day:02d}"
        f"T{utc.hour:02d}:{utc.minute:02d}:{utc.second:02d}.{ms:03d}Z"
    )


def parse_utc_timestamp(value: str, *, require_ms: bool = False) -> datetime:
    """Parse a strict UTC ISO-8601 string ending in 'Z'.

    Rejects non-UTC offsets, naive timestamps, whitespace padding, and
    unsupported fractional precision.
    """
    if not isinstance(value, str):
        raise ValueError("Timestamp must be a string")
    pattern = UTC_MS_REGEX if require_ms else UTC_ANY_Z_REGEX
    if not pattern.match(value):
        expected = "YYYY-MM-DDTHH:mm:ss.SSSZ" if require_ms else "ISO-8601 UTC Z"
        raise ValueError(f"Invalid UTC timestamp {value!r}; expected {expected}")
    base = value[:-1]
    if "." in base:
        head, frac = base.split(".", 1)
        frac_padded = frac.ljust(6, "0")
        iso = f"{head}.{frac_padded}+00:00"
    else:
        iso = f"{base}+00:00"
    try:
        return datetime.fromisoformat(iso).astimezone(timezone.utc)
    except ValueError as exc:
        raise ValueError(f"Invalid calendar timestamp {value!r}: {exc}") from exc
