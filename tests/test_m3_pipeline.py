import pytest
from helpers import BY_ID, raw
from ownersignal.evaluate import load, rules_fired
from ownersignal.events import normalize
from ownersignal.models import Asset, ScoredFinding
from ownersignal.pipeline import process
from ownersignal.respond import plan
from ownersignal.rules import to_finding
from ownersignal.scoring import score


def finding(rule_id="OS-07", resource="sg-0a1b2c3d"):
    return to_finding(BY_ID[rule_id], normalize(raw(rule_id)), resource)   # OS-07 severity: 8


@pytest.mark.parametrize("owner, criticality, earlier, total, priority", [
    ("maya", "low", 0, 48, "P3"),
    ("maya", "medium", 0, 58, "P3"),
    ("maya", "high", 0, 68, "P2"),
    ("maya", "critical", 0, 78, "P2"),
    ("maya", "critical", 1, 83, "P1"),
    (None, "unknown", 0, 78, "P2"),
    (None, "critical", 9, 98, "P1"),
])
def test_score(owner, criticality, earlier, total, priority):
    s = score(finding(), Asset("sg-0a1b2c3d", owner, criticality), earlier)
    assert (s.score, s.priority) == (total, priority)


def test_score_is_capped():
    assert score(finding("OS-01"), Asset("x", None, "critical"), 5).score == 100


def test_reasons_explain_only_what_added_points():
    assert len(score(finding(), Asset("x", "maya", "low"), 0).reasons) == 1
    assert len(score(finding(), Asset("x", None, "critical"), 2).reasons) == 4


def scored(rule_id="OS-07", priority="P2", owner="maya", criticality="high"):
    return ScoredFinding(finding(rule_id, "r"), Asset("r", owner, criticality), 70, priority)


def test_plan_contains_serious_findings():
    assert plan(scored()).kind == "revoke_ingress"
    assert plan(scored("OS-03")).kind == "deactivate_key"
    assert plan(scored("OS-05", "P1")).kind == "notify"
    assert plan(scored(priority="P3")).kind == "notify"


def test_plan_asks_before_touching_critical_or_unknown():
    assert plan(scored()).needs_approval is False
    assert plan(scored(criticality="critical")).needs_approval is True
    assert plan(scored(criticality="unknown")).needs_approval is True
    assert plan(scored("OS-05", "P1", criticality="critical")).needs_approval is False


def test_plan_notifies_owner_or_security():
    assert plan(scored()).notify == "maya"
    assert plan(scored(owner=None)).notify == "security-team"


def test_process_same_event_ranks_by_asset(store):
    store.put_asset(Asset("sg-0a1b2c3d", "maya", "low"))
    (low, _), = process(raw("OS-07"), store)
    assert low.score == 48


def test_process_accepts_eventbridge_shape(store):
    wrapped = {"detail-type": "AWS API Call via CloudTrail", "detail": raw("OS-07")}
    assert len(process(wrapped, store)) == 1


def test_process_remembers_history(store):
    first, second = raw("OS-07"), {**raw("OS-07"), "eventID": "second"}
    (a, _), = process(first, store)
    (b, _), = process(second, store)
    assert b.score == a.score + 5


def test_all_scenarios():
    for s in load():
        want = {s["expected_rule"]} if s["expected_rule"] else set()
        # An unwritten rule can't fire, so skip until everything is built.
        process_ready(s)
        assert rules_fired(s) == want, s["name"]


def process_ready(s):
    from ownersignal.rules import RULES
    for r in RULES:
        r.match(normalize(s["events"][0]))
    from ownersignal.rules import brute_force

    class NoStore:
        def record(self, *a): pass
        def count_since(self, *a): return 0
    brute_force(normalize(s["events"][0]), NoStore())


def test_duplicate_delivery_keeps_the_same_score(store):
    (first, _), = process(raw("OS-07"), store)
    (again, _), = process(raw("OS-07"), store)
    assert again.score == first.score
