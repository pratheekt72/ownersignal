import json
import re
from pathlib import Path

import pytest
from helpers import raw
from ownersignal import handler
from ownersignal.models import Asset

ROOT = Path(__file__).parents[1]


class FakeSns:
    def __init__(self):
        self.sent = []

    def publish(self, **message):
        self.sent.append(message)


@pytest.fixture
def sns(store, monkeypatch):
    fake = FakeSns()
    monkeypatch.setenv("TOPIC_ARN", "arn:aws:sns:us-east-1:111122223333:test")
    monkeypatch.setattr(handler, "clients", lambda: (store, fake))
    return fake


def deliver(name):
    """Send a scenario's first event the way EventBridge does."""
    return handler.lambda_handler({"source": "aws.test", "detail": raw(name)}, None)


def test_attack_sends_one_alert(sns, store, capsys):
    store.put_asset(Asset("sg-0a1b2c3d", "maya", "critical"))
    assert deliver("OS-07") == {"findings": 1}
    (message,) = sns.sent
    assert message["Subject"].startswith("[P2]")
    assert "maya" in message["Message"] and "sg-0a1b2c3d" in message["Message"]
    log = json.loads(capsys.readouterr().out)
    assert (log["rule"], log["owner"], log["score"]) == ("OS-07", "maya", 78)


def test_harmless_event_sends_nothing(sns):
    assert deliver("BENIGN-07") == {"findings": 0}
    assert sns.sent == []


@pytest.mark.parametrize("number", range(1, 10))
def test_subject_fits_sns_limits(sns, number):
    deliver(f"OS-{number:02d}")
    subject = sns.sent[0]["Subject"]
    assert len(subject) < 100 and subject.isascii() and "\n" not in subject


def test_failed_publish_raises_so_lambda_retries(sns, monkeypatch):
    def broken(**message):
        raise RuntimeError("SNS is down")
    monkeypatch.setattr(sns, "publish", broken)
    with pytest.raises(RuntimeError):
        deliver("OS-07")


def test_malformed_event_raises(sns):
    with pytest.raises(KeyError):
        handler.lambda_handler({"detail": {}}, None)


def test_eventbridge_forwards_every_event_the_rules_use():
    """A new rule is useless in AWS if EventBridge never forwards its event."""
    rules = (ROOT / "src/ownersignal/rules.py").read_text()
    used = set(re.findall(r'"([A-Z][a-z]+[A-Z]\w+)"', rules)) - {"PublicAccessBlockConfiguration"}
    terraform = (ROOT / "infra/events.tf").read_text()
    assert len(used) == 12
    assert [name for name in sorted(used) if f'"{name}"' not in terraform] == []
