from datetime import UTC, datetime
from typing import Annotated, Literal

from pydantic import AfterValidator, BaseModel, ConfigDict, Field, StringConstraints


class WireModel(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid", allow_inf_nan=False)


class VersionedRecord(WireModel):
    schema_version: Literal["1.0"]


NonBlank = Annotated[str, StringConstraints(min_length=1, pattern=r"\S")]
Port = Annotated[int, Field(ge=1, le=65535)]
PositiveInt = Annotated[int, Field(gt=0)]

_DATE_TIME = r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?"


def normalize_timestamp(value: str) -> str:
    parsed = datetime.fromisoformat(value)
    try:
        normalized = parsed.astimezone(UTC)
    except OverflowError as error:
        raise ValueError("Timestamp is outside the supported UTC range") from error
    # Convert only the integral seconds to retain the wire's fractional precision.
    fraction = value[19:-1] if value.endswith("Z") else value[19:-6]
    return normalized.replace(microsecond=0, tzinfo=None).isoformat() + fraction + "Z"


Timestamp = Annotated[
    str,
    StringConstraints(pattern=_DATE_TIME + r"(Z|[+-](?:[01]\d|2[0-3]):[0-5]\d)$"),
    Field(json_schema_extra={"format": "date-time"}),
    AfterValidator(normalize_timestamp),
]
UtcTimestamp = Annotated[
    str,
    StringConstraints(pattern=_DATE_TIME + "Z$"),
    Field(json_schema_extra={"format": "date-time"}),
    AfterValidator(normalize_timestamp),
]
