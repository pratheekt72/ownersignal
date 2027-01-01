"""Put CloudTrail events in the shape Wazuh's AWS module gives them.

Matching the real shape matters: a rule tested on a different one can pass
here and then never fire on real logs.
"""

# CloudTrail sends these as null or as an object. Wazuh's database accepts only
# one type per field and drops alerts that don't fit, so always send an object.
OBJECT_FIELDS = ("additionalEventData", "responseElements", "requestParameters")


def unwrap(value):
    """Wazuh's AWS module replaces a one-item list with the item itself."""
    if not isinstance(value, dict):
        return value
    return {k: v[0] if isinstance(v, list) and len(v) == 1 else unwrap(v)
            for k, v in value.items()}


def to_wazuh(event: dict) -> dict:
    aws = {**unwrap(event), "source": "cloudtrail"}
    for name in OBJECT_FIELDS:
        if name in aws and not isinstance(aws[name], dict):
            aws[name] = {"string": str(aws[name])}
    return {"integration": "aws", "aws": aws}
