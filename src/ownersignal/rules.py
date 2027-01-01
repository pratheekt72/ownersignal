"""Detection rules.

A rule is a function that takes an Event and returns:
  * the ID of the affected resource, if the event is suspicious
  * None, if it is not
The @rule decorator registers it. OS-01 is done as a worked example.

ATT&CK IDs were checked against attack.mitre.org on 2026-12-31. Older guides
use T1562.x for disabling defenses. Those IDs have been replaced.
"""
from dataclasses import dataclass
from datetime import timedelta
from typing import Callable

from .models import Event, Finding


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    technique: str
    severity: int
    match: Callable[[Event], str | None]


RULES: list[Rule] = []


def rule(id: str, title: str, technique: str, severity: int):
    def register(fn):
        RULES.append(Rule(id, title, technique, severity, fn))
        return fn
    return register


def to_finding(r: Rule, event: Event, resource_id: str) -> Finding:
    return Finding(r.id, r.title, r.technique, r.severity, resource_id, event)


@rule("OS-01", "Root user signed in to the console", "T1078.004", 9)
def root_login(event: Event) -> str | None:
    # A failed root login is noise. A successful one should almost never happen.
    if (event.name == "ConsoleLogin"
            and event.actor_type == "Root"
            and event.response.get("ConsoleLogin") == "Success"):
        return f"account/{event.account}"
    return None


@rule("OS-02", "Console sign-in without MFA", "T1078.004", 6)
def login_without_mfa(event: Event) -> str | None:
    """A successful ConsoleLogin by an IAMUser where extra["MFAUsed"] is "No".
    Skip root (OS-01 has it) and AssumedRole: for SSO users, MFA happens at
    the identity provider, so AWS reports "No" even when MFA was used.
    Return "user/<actor>".
    """
    if (event.name == "ConsoleLogin" and event.actor_type == "IAMUser"
            and event.response.get("ConsoleLogin") == "Success"
            and event.extra.get("MFAUsed") == "No"):
        return f"user/{event.actor}"
    return None


@rule("OS-03", "Access key created for another user", "T1098.001", 7)
def key_for_other_user(event: Event) -> str | None:
    """CreateAccessKey where params["userName"] is someone other than the actor.
    If userName is missing, the caller made a key for themselves: not a match.
    Ignore failed calls (event.error is set). Return "user/<target user>".
    """
    target = event.params.get("userName")
    if event.name == "CreateAccessKey" and not event.error and target and target != event.actor:
        return f"user/{target}"
    return None


@rule("OS-04", "AdministratorAccess attached", "T1098.003", 8)
def admin_attached(event: Event) -> str | None:
    """AttachUserPolicy, AttachRolePolicy or AttachGroupPolicy where
    params["policyArn"] ends with "/AdministratorAccess". Ignore failed calls.
    Return "user/<name>", "role/<name>" or "group/<name>", from
    params["userName"], params["roleName"] or params["groupName"].
    """
    kinds = {"AttachUserPolicy": "user", "AttachRolePolicy": "role", "AttachGroupPolicy": "group"}
    kind = kinds.get(event.name)
    is_admin = event.params.get("policyArn", "").endswith("/AdministratorAccess")
    if kind and is_admin and not event.error:
        return f"{kind}/{event.params[kind + 'Name']}"
    return None


@rule("OS-05", "CloudTrail logging stopped or deleted", "T1685.002", 9)
def trail_disabled(event: Event) -> str | None:
    """StopLogging or DeleteTrail, from source "cloudtrail.amazonaws.com".
    Ignore failed calls. Return "trail/<params name>".
    """
    if (event.source == "cloudtrail.amazonaws.com" and not event.error
            and event.name in {"StopLogging", "DeleteTrail"}):
        return f"trail/{event.params['name']}"
    return None


@rule("OS-06", "GuardDuty detector deleted", "T1685", 9)
def guardduty_deleted(event: Event) -> str | None:
    """DeleteDetector from "guardduty.amazonaws.com". Ignore failed calls.
    Return "detector/<params detectorId>".
    """
    if (event.source == "guardduty.amazonaws.com" and not event.error
            and event.name == "DeleteDetector"):
        return f"detector/{event.params['detectorId']}"
    return None


@rule("OS-07", "SSH or RDP opened to the internet", "T1686.001", 8)
def admin_port_open(event: Event) -> str | None:
    """AuthorizeSecurityGroupIngress that lets 0.0.0.0/0 or ::/0 reach port 22
    or 3389. Ignore failed calls. Return params["groupId"].
    Look at scenarios/OS-07.json for the nested shape. Three traps:
      * 22 can sit inside a range, such as fromPort 0 to toPort 1024
      * ipProtocol "-1" means all traffic, and has no fromPort or toPort
      * ipRanges or ipv6Ranges can be an empty {}
    """
    if event.name != "AuthorizeSecurityGroupIngress" or event.error:
        return None
    for p in event.params.get("ipPermissions", {}).get("items", []):
        v4 = [i.get("cidrIp") for i in p.get("ipRanges", {}).get("items", [])]
        v6 = [i.get("cidrIpv6") for i in p.get("ipv6Ranges", {}).get("items", [])]
        if "0.0.0.0/0" not in v4 and "::/0" not in v6:
            continue
        all_traffic = p.get("ipProtocol") == "-1"
        # With no ports given, 1 <= port <= 0 is never true, so it can't match.
        admin_port = any(p.get("fromPort", 1) <= port <= p.get("toPort", 0)
                         for port in (22, 3389))
        if all_traffic or admin_port:
            return event.params["groupId"]
    return None


@rule("OS-08", "S3 public access block removed", "T1530", 7)
def s3_block_removed(event: Event) -> str | None:
    """DeleteBucketPublicAccessBlock, or PutBucketPublicAccessBlock where any
    setting in params["PublicAccessBlockConfiguration"] is False.
    Ignore failed calls. Return "bucket/<params bucketName>".
    T1530 is the closest fit, not an exact one: this event makes data theft
    possible, it isn't the theft. Be ready to say so.
    """
    if event.error:
        return None
    config = event.params.get("PublicAccessBlockConfiguration") or {}
    if event.name == "DeleteBucketPublicAccessBlock" or (
            event.name == "PutBucketPublicAccessBlock" and False in config.values()):
        return f"bucket/{event.params['bucketName']}"
    return None


@rule("OS-09", "EBS snapshot made public", "T1537", 8)
def snapshot_public(event: Event) -> str | None:
    """ModifySnapshotAttribute where params["createVolumePermission"]["add"]
    ["items"] contains {"group": "all"}. Removing that permission must not
    match. Ignore failed calls. Return params["snapshotId"].
    """
    added = event.params.get("createVolumePermission", {}).get("add", {}).get("items", [])
    if event.name == "ModifySnapshotAttribute" and not event.error and {"group": "all"} in added:
        return event.params["snapshotId"]
    return None


# OS-10 needs memory: one failed login is normal, five are not. It takes the
# store as well as the event, so it is not in RULES.
BRUTE_FORCE = Rule("OS-10", "Repeated failed console sign-ins", "T1110", 7,
                   match=lambda event: None)
THRESHOLD = 5
WINDOW = timedelta(minutes=10)


def brute_force(event: Event, store) -> str | None:
    """

    On a failed ConsoleLogin (response["ConsoleLogin"] == "Failure"):
      1. key = f"failed-login/{event.source_ip}"
      2. store.record(key, event.time, event.id)
      3. if store.count_since(key, event.time - WINDOW) >= THRESHOLD, return key
    Otherwise return None.
    Group by IP, not user: AWS hides the user name when the name is wrong.
    """
    if event.name != "ConsoleLogin" or event.response.get("ConsoleLogin") != "Failure":
        return None
    key = f"failed-login/{event.source_ip}"
    store.record(key, event.time, event.id)
    return key if store.count_since(key, event.time - WINDOW) >= THRESHOLD else None


def detect(event: Event, store) -> list[Finding]:
    """Run every rule on one event. Provided."""
    findings = [to_finding(r, event, hit) for r in RULES if (hit := r.match(event))]
    if hit := brute_force(event, store):
        findings.append(to_finding(BRUTE_FORCE, event, hit))
    return findings
