"""Unwritten code shows as xfailed (not built yet), wrong code as failed."""
import boto3
import pytest
from moto import mock_aws

from ownersignal.store import Store, create_tables


@pytest.hookimpl(wrapper=True)
def pytest_runtest_call(item):
    try:
        return (yield)
    except NotImplementedError as e:
        pytest.xfail(f"not written yet: {e}")


@pytest.fixture
def store(monkeypatch):
    for k in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"):
        monkeypatch.setenv(k, "testing")
    with mock_aws():
        db = boto3.resource("dynamodb", region_name="us-east-1")
        create_tables(db)
        yield Store(db)
