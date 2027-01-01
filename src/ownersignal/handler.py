"""AWS Lambda entry point: one CloudTrail event in, alerts out.

Errors are never caught here. A raised error makes Lambda retry, then park
the event in the dead-letter queue. A swallowed one would lose the alert.
"""
import json
import os
from functools import cache

import boto3

from .models import Action, ScoredFinding
from .pipeline import process
from .store import Store


@cache
def clients():
    """Create AWS clients once, then reuse them while the Lambda stays warm."""
    return Store(), boto3.client("sns")


def to_log(scored: ScoredFinding, action: Action) -> dict:
    finding, event = scored.finding, scored.finding.event
    return {
        "type": "finding",
        "rule": finding.rule_id,
        "technique": finding.technique,
        "priority": scored.priority,
        "score": scored.score,
        "resource": finding.resource_id,
        "owner": scored.asset.owner,
        "actor": event.actor,
        "event_id": event.id,
        "event_time": event.time.isoformat(),
        "planned_action": action.kind,
        "needs_approval": action.needs_approval,
    }


def to_email(scored: ScoredFinding, action: Action) -> dict:
    finding, event = scored.finding, scored.finding.event
    lines = [
        f"{finding.title} ({finding.rule_id}, ATT&CK {finding.technique})",
        "",
        f"Resource:   {finding.resource_id}",
        f"Who did it: {event.actor} from {event.source_ip}",
        f"When:       {event.time.isoformat()} in {event.region}",
        f"Who to ask: {action.notify}",
        f"Score:      {scored.score} ({', '.join(scored.reasons)})",
        f"Suggested:  {action.kind} (approval needed: {action.needs_approval})",
        "",
        "OwnerSignal has not changed anything in the account.",
    ]
    # Only fixed text goes in the subject: SNS rejects long or multi-line ones.
    return {"Subject": f"[{scored.priority}] {finding.title}", "Message": "\n".join(lines)}


def lambda_handler(event, context):
    store, sns = clients()
    results = process(event, store)
    for scored, action in results:
        # Log first, so a failed publish still leaves a record.
        print(json.dumps(to_log(scored, action)))
        sns.publish(TopicArn=os.environ["TOPIC_ARN"], **to_email(scored, action))
    return {"findings": len(results)}
