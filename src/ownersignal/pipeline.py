"""Join the pieces. MILESTONE 3."""
from .events import normalize
from .models import Action, ScoredFinding
from .respond import plan
from .rules import detect
from .scoring import score
from .store import KEEP, Store


def process(raw: dict, store: Store) -> list[tuple[ScoredFinding, Action]]:
    """For one raw event:
      1. normalize it, then run detect
      2. for each finding, get the asset
      3. count earlier findings: store.count_since(f"finding/{resource_id}",
         event.time - KEEP)
      4. score it and plan the response
      5. then record the finding under f"finding/{resource_id}", with
         f"{event.id}/{rule_id}" as the event ID
    Count before you record, or every finding counts itself.
    """
    raise NotImplementedError("process")
