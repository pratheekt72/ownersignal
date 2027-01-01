from ownersignal.evaluate import load
from ownersignal.to_wazuh import OBJECT_FIELDS, to_wazuh


def test_object_fields_are_never_null():
    """Mixed types made the dashboard drop alerts that had really fired."""
    for scenario in load():
        for event in scenario["events"]:
            aws = to_wazuh(event)["aws"]
            assert all(isinstance(aws[f], dict) for f in OBJECT_FIELDS if f in aws)


def test_one_item_list_becomes_the_item():
    event = {"requestParameters": {"items": [{"port": 22}]}}
    assert to_wazuh(event)["aws"]["requestParameters"] == {"items": {"port": 22}}
