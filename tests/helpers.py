import copy
import json

from ownersignal.evaluate import SCENARIOS
from ownersignal.events import normalize
from ownersignal.rules import RULES

BY_ID = {r.id: r for r in RULES}


def raw(name: str) -> dict:
    """First event of a scenario, as a copy you can change."""
    return copy.deepcopy(json.loads((SCENARIOS / f"{name}.json").read_text())["events"][0])


def match(rule_id: str, record: dict):
    return BY_ID[rule_id].match(normalize(record))
