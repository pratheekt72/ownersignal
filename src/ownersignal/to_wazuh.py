"""Print the scenarios as JSON lines in the format Wazuh's AWS module emits.

Provided.  Run: python -m ownersignal.to_wazuh
Wazuh's built-in AWS rules look for integration=aws and aws.source=cloudtrail,
so the same custom rules work on these lines and on real CloudTrail logs.
"""
import json

from .evaluate import load

if __name__ == "__main__":
    for scenario in load():
        for event in scenario["events"]:
            print(json.dumps({"integration": "aws", "aws": {**event, "source": "cloudtrail"}}))
