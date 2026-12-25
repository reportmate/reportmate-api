"""Response shapes for the published OpenAPI spec.

The clients generate their types from the spec, so a field renamed here and in
its route fails their builds. These models describe a response; they never
build it. Routes name them in ``responses=`` and not ``response_model=``, which
would validate, coerce and drop fields from the JSON that is sent.
tests/test_response_schemas.py holds each route to its model.

A field with a default is one a client may not find: null in the database, or
absent from an older API.
"""

from typing import Any, Dict, List, Literal, Optional

from pydantic import BaseModel


def documented(model: type[BaseModel]) -> Dict[int | str, Dict[str, Any]]:
    """The ``responses=`` value that publishes ``model`` as the 200 body."""
    return {200: {"model": model}}


class InstallsVisibility(BaseModel):
    setting: Literal["auto", "on", "off"]
    hasData: Optional[bool] = None
    show: bool


class SettingsResponse(BaseModel):
    exists: bool
    value: Optional[Dict[str, Any]] = None
    schemaVersion: int
    updatedAt: Optional[str] = None
    updatedBy: Optional[str] = None
    installs: Optional[InstallsVisibility] = None


class OidcConfig(BaseModel):
    enabled: bool
    issuers: List[str]
    audience: Optional[str] = None
    audiences: List[str]


class AuthConfigResponse(BaseModel):
    credentials: List[str]
    oidc: OidcConfig


class FleetEvent(BaseModel):
    id: int
    device: str
    deviceName: Optional[str] = None
    assetTag: Optional[str] = None
    kind: Optional[str] = None
    message: Optional[str] = None
    ts: Optional[str] = None
    platform: Optional[str] = None
    serialNumber: str
    eventType: Optional[str] = None
    timestamp: Optional[str] = None


class EventsResponse(BaseModel):
    success: bool
    events: List[FleetEvent]
    total: int
    totalEvents: int
    count: int
    limit: int
    offset: int


class IngestFailure(BaseModel):
    id: int
    ts: Optional[str] = None
    failureType: str
    reason: str
    detail: Optional[str] = None
    statusCode: Optional[int] = None
    outcome: Literal["rejected", "retried", "accepted"]
    endpoint: Optional[str] = None
    clientIp: Optional[str] = None
    userAgent: Optional[str] = None
    serialNumber: Optional[str] = None
    deviceUuid: Optional[str] = None
    deviceName: Optional[str] = None
    platform: Optional[str] = None
    clientVersion: Optional[str] = None


class IngestFailureReason(BaseModel):
    reason: str
    count: int
    devices: int
    lastSeen: Optional[str] = None


class IngestFailureCounts(BaseModel):
    rejected: int
    retried: int
    accepted: int


class IngestFailuresResponse(BaseModel):
    success: bool
    failures: List[IngestFailure]
    summary: List[IngestFailureReason]
    total: int
    count: int
    limit: int
    offset: int
    hours: int
    outcome: Literal["rejected", "retried", "accepted", "all"]
    counts: IngestFailureCounts
