"""Measure detection coverage. Provided.  Run: python -m ownersignal.evaluate

Replays scenarios/*.json against your rules with a simulated DynamoDB.
Coverage = attack scenarios caught by the expected rule / attack scenarios.
Unwritten rules count as missed, so this is your progress bar.
"""
import json
import os
from pathlib import Path

import boto3
from moto import mock_aws

from .events import normalize
from .rules import RULES, brute_force
from .store import Store, create_tables

SCENARIOS = Path(__file__).parents[2] / "scenarios"


def load() -> list[dict]:
    return [json.loads(p.read_text()) for p in sorted(SCENARIOS.glob("*.json"))]


def rules_fired(scenario: dict) -> set[str]:
    os.environ.setdefault("AWS_ACCESS_KEY_ID", "testing")
    os.environ.setdefault("AWS_SECRET_ACCESS_KEY", "testing")
    fired = set()
    with mock_aws():
        db = boto3.resource("dynamodb", region_name="us-east-1")
        create_tables(db)
        store = Store(db)
        checks = [(r.id, r.match) for r in RULES]
        checks.append(("OS-10", lambda e: brute_force(e, store)))
        for raw in scenario["events"]:
            event = normalize(raw)
            for rule_id, check in checks:
                try:
                    if check(event):
                        fired.add(rule_id)
                except NotImplementedError:
                    pass
    return fired


def main() -> None:
    caught = attacks = false_alarms = benign = 0
    for s in load():
        fired, want = rules_fired(s), s["expected_rule"]
        if want:
            attacks += 1
            ok = want in fired
            caught += ok
            print(f"{'caught' if ok else 'MISSED':<12}{want}  {s['name']}")
        else:
            benign += 1
            false_alarms += bool(fired)
            print(f"{'FALSE ALARM' if fired else 'quiet':<12}-----  {s['name']}")
    print(f"\nCoverage: {caught}/{attacks}   False alarms: {false_alarms}/{benign}")


if __name__ == "__main__":
    main()
