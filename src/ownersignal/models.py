"""Shared data types. Provided: read this file first."""
from dataclasses import dataclass, field
from datetime import datetime


@dataclass(frozen=True)
class Event:
    """One CloudTrail record, reduced to the fields the rules need."""
    id: str
    name: str            # e.g. "StopLogging"
    source: str          # e.g. "cloudtrail.amazonaws.com"
    time: datetime
    actor: str           # user name, role ARN, or "root"
    actor_type: str      # "Root", "IAMUser", "AssumedRole", ...
    source_ip: str
    region: str
    account: str
    params: dict         # requestParameters
    response: dict       # responseElements
    extra: dict          # additionalEventData
    error: str | None    # errorCode, set when the call failed


@dataclass(frozen=True)
class Finding:
    """A rule matched an event."""
    rule_id: str
    title: str
    technique: str       # MITRE ATT&CK ID
    severity: int        # 1-10
    resource_id: str
    event: Event


@dataclass(frozen=True)
class Asset:
    """Who owns a resource and how much it matters."""
    resource_id: str
    owner: str | None = None
    criticality: str = "unknown"   # low, medium, high, critical, unknown


@dataclass(frozen=True)
class ScoredFinding:
    finding: Finding
    asset: Asset
    score: int           # 0-100
    priority: str        # P1 (worst) to P4
    reasons: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class Action:
    """What the responder decided to do about a finding."""
    kind: str            # "revoke_ingress", "deactivate_key" or "notify"
    target: str
    notify: str          # who gets told
    needs_approval: bool
