"""Put CloudTrail events in the shape Wazuh's AWS module gives them.

Matching the real shape matters: a rule tested on a different one can pass
here and then never fire on real logs.
"""


def unwrap(value):
    """Wazuh's AWS module replaces a one-item list with the item itself."""
    if not isinstance(value, dict):
        return value
    return {k: v[0] if isinstance(v, list) and len(v) == 1 else unwrap(v)
            for k, v in value.items()}


def to_wazuh(event: dict) -> dict:
    return {"integration": "aws", "aws": {**unwrap(event), "source": "cloudtrail"}}
