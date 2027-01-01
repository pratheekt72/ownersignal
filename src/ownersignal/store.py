"""DynamoDB storage.

Two tables:
  assets    partition key resource_id. Who owns what.
  activity  partition key subject, sort key sort. What happened, and when.
"""
from datetime import datetime, timedelta

import boto3
from boto3.dynamodb.conditions import Key

from .models import Asset

KEEP = timedelta(days=30)


def create_tables(dynamodb) -> None:
    """For tests and local runs. In AWS, Terraform creates these. Provided."""
    for name, keys in {"assets": ["resource_id"], "activity": ["subject", "sort"]}.items():
        dynamodb.create_table(
            TableName=f"ownersignal-{name}",
            KeySchema=[{"AttributeName": k, "KeyType": t} for k, t in zip(keys, ["HASH", "RANGE"])],
            AttributeDefinitions=[{"AttributeName": k, "AttributeType": "S"} for k in keys],
            BillingMode="PAY_PER_REQUEST",
        )


class Store:
    def __init__(self, dynamodb=None):
        dynamodb = dynamodb or boto3.resource("dynamodb")
        self.assets = dynamodb.Table("ownersignal-assets")
        self.activity = dynamodb.Table("ownersignal-activity")

    def put_asset(self, asset: Asset) -> None:
        """Provided."""
        self.assets.put_item(Item={
            "resource_id": asset.resource_id,
            "owner": asset.owner,
            "criticality": asset.criticality,
        })

    def get_asset(self, resource_id: str) -> Asset:
        """Look up an asset. If it isn't in the table, return
        Asset(resource_id), which has no owner and "unknown" criticality.
        Never raise for a missing asset: an unowned resource is a finding,
        not an error.
        """
        item = self.assets.get_item(Key={"resource_id": resource_id}).get("Item")
        if not item:
            return Asset(resource_id)
        return Asset(resource_id, item.get("owner"), item.get("criticality", "unknown"))

    def record(self, subject: str, when: datetime, event_id: str) -> None:
        """Save one row to self.activity with these attributes:
          subject     as given
          sort        f"{when.isoformat()}#{event_id}"
          expires_at  int timestamp of when + KEEP (DynamoDB TTL deletes it)
        EventBridge can deliver an event twice. Why does this sort key make
        that harmless? Work it out before you move on.
        """
        self.activity.put_item(Item={
            "subject": subject,
            "sort": f"{when.isoformat()}#{event_id}",
            "expires_at": int((when + KEEP).timestamp()),
        })

    def count_since(self, subject: str, since: datetime, skip_event: str | None = None) -> int:
        """Count rows for subject at or after since, leaving out any row that
        skip_event saved itself. Without that, a repeat delivery of an event
        would count its own first delivery as an earlier finding.
        """
        result = self.activity.query(
            KeyConditionExpression=Key("subject").eq(subject) & Key("sort").gte(since.isoformat()),
        )
        count = 0
        for row in result["Items"]:
            # sort looks like "<time>#<event id>/<rule id>"
            saved_by = row["sort"].split("#")[1].split("/")[0]
            if saved_by != skip_event:
                count += 1
        return count
