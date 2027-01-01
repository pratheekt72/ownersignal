"""Turn raw CloudTrail JSON into an Event. Provided.

The same record arrives in two shapes:
  * EventBridge wraps it: {"detail-type": ..., "detail": {<record>}}
  * CloudTrail log files in S3 (what Wazuh reads) hold the bare record
"""
from datetime import datetime

from .models import Event


def normalize(raw: dict) -> Event:
    r = raw.get("detail", raw)
    who = r.get("userIdentity") or {}
    kind = who.get("type", "Unknown")
    actor = "root" if kind == "Root" else (
        who.get("userName") or who.get("arn") or "unknown")
    return Event(
        id=r["eventID"],
        name=r["eventName"],
        source=r["eventSource"],
        time=datetime.fromisoformat(r["eventTime"].replace("Z", "+00:00")),
        actor=actor,
        actor_type=kind,
        source_ip=r.get("sourceIPAddress", ""),
        region=r.get("awsRegion", ""),
        account=r.get("recipientAccountId", ""),
        # CloudTrail sends null, not {}, for these when they are empty.
        params=r.get("requestParameters") or {},
        response=r.get("responseElements") or {},
        extra=r.get("additionalEventData") or {},
        error=r.get("errorCode"),
    )
