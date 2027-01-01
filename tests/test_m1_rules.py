import pytest
from helpers import match, raw

EXPECTED = {
    "OS-01": "account/111122223333",
    "OS-02": "user/dev-sam",
    "OS-03": "user/ci-deploy",
    "OS-04": "user/dev-sam",
    "OS-05": "trail/org-trail",
    "OS-06": "detector/12abc34d567e8fa901bc2d34e56789f0",
    "OS-07": "sg-0a1b2c3d",
    "OS-08": "bucket/customer-exports",
    "OS-09": "snap-0f00ba12",
}


@pytest.mark.parametrize("rule_id", EXPECTED)
def test_catches_attack(rule_id):
    assert match(rule_id, raw(rule_id)) == EXPECTED[rule_id]


@pytest.mark.parametrize("rule_id", EXPECTED)
def test_ignores_lookalike(rule_id):
    assert match(rule_id, raw(rule_id.replace("OS", "BENIGN"))) is None


@pytest.mark.parametrize("rule_id", ["OS-03", "OS-04", "OS-05", "OS-06", "OS-07", "OS-08", "OS-09"])
def test_ignores_failed_call(rule_id):
    assert match(rule_id, {**raw(rule_id), "errorCode": "AccessDenied"}) is None


def test_mfa_rule_skips_root_and_sso():
    for kind in ("Root", "AssumedRole"):
        event = raw("OS-02")
        event["userIdentity"]["type"] = kind
        assert match("OS-02", event) is None


def test_admin_on_a_role():
    event = raw("OS-04")
    event["eventName"] = "AttachRolePolicy"
    event["requestParameters"]["roleName"] = "deploy"
    del event["requestParameters"]["userName"]
    assert match("OS-04", event) == "role/deploy"


def permission(event):
    return event["requestParameters"]["ipPermissions"]["items"][0]


def test_open_port_inside_a_range():
    event = raw("OS-07")
    permission(event).update(fromPort=0, toPort=1024)
    assert match("OS-07", event)


def test_open_all_traffic():
    event = raw("OS-07")
    p = permission(event)
    p["ipProtocol"] = "-1"
    del p["fromPort"], p["toPort"]
    assert match("OS-07", event)


def test_open_over_ipv6():
    event = raw("OS-07")
    permission(event).update(ipRanges={}, ipv6Ranges={"items": [{"cidrIpv6": "::/0"}]})
    assert match("OS-07", event)


def test_public_https_is_fine():
    event = raw("OS-07")
    permission(event).update(fromPort=443, toPort=443)
    assert match("OS-07", event) is None


def test_s3_block_weakened_by_one_setting():
    event = raw("BENIGN-08")
    event["requestParameters"]["PublicAccessBlockConfiguration"]["BlockPublicPolicy"] = False
    assert match("OS-08", event) == "bucket/customer-exports"
