from datetime import datetime, timedelta, timezone

from helpers import raw
from ownersignal.events import normalize
from ownersignal.models import Asset
from ownersignal.rules import brute_force

NOW = datetime(2026, 12, 1, 12, tzinfo=timezone.utc)


def test_known_asset(store):
    asset = Asset("sg-1", "maya", "critical")
    store.put_asset(asset)
    assert store.get_asset("sg-1") == asset


def test_missing_asset_has_no_owner(store):
    assert store.get_asset("sg-404") == Asset("sg-404", None, "unknown")


def test_counts_only_this_subject_and_window(store):
    store.record("a", NOW - timedelta(hours=2), "old")
    store.record("a", NOW, "new")
    store.record("b", NOW, "other")
    assert store.count_since("a", NOW - timedelta(hours=1)) == 1


def test_duplicate_delivery_counts_once(store):
    store.record("a", NOW, "same")
    store.record("a", NOW, "same")
    assert store.count_since("a", NOW - timedelta(hours=1)) == 1


def test_rows_expire(store):
    store.record("a", NOW, "x")
    row = store.activity.scan()["Items"][0]
    assert row["expires_at"] == int((NOW + timedelta(days=30)).timestamp())


def failed_login(minute, ip="198.51.100.23"):
    return normalize({**raw("OS-10"), "eventID": f"login-{minute}", "sourceIPAddress": ip,
                      "eventTime": f"2026-12-01T12:{minute:02d}:00Z"})


def test_fifth_failure_fires(store):
    hits = [brute_force(failed_login(m), store) for m in range(5)]
    assert hits == [None] * 4 + ["failed-login/198.51.100.23"]


def test_slow_failures_do_not_fire(store):
    assert not any([brute_force(failed_login(m), store) for m in range(0, 60, 6)])


def test_failures_from_different_ips_do_not_add_up(store):
    assert not any([brute_force(failed_login(m, f"198.51.100.{m}"), store) for m in range(5)])
