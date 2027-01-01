"""Decide what to do about a finding.

This file only decides. It never calls AWS. Keeping the decision apart from
the action means you can test every branch with no account and no risk.
"""
from .models import Action, ScoredFinding

SECURITY_TEAM = "security-team"


def plan(scored: ScoredFinding) -> Action:
    """Rules:
      kind            OS-07 -> "revoke_ingress", OS-03 -> "deactivate_key",
                      but only for P1 or P2. Everything else -> "notify".
      target          the finding's resource_id
      notify          the asset's owner, or SECURITY_TEAM if there is none
      needs_approval  True when kind isn't "notify" and the asset is
                      "critical" or "unknown": automation that breaks
                      production is its own incident.
    """
    containment = {"OS-07": "revoke_ingress", "OS-03": "deactivate_key"}
    kind = "notify"
    if scored.priority in {"P1", "P2"}:
        kind = containment.get(scored.finding.rule_id, "notify")
    risky = scored.asset.criticality in {"critical", "unknown"}
    return Action(
        kind=kind,
        target=scored.finding.resource_id,
        notify=scored.asset.owner or SECURITY_TEAM,
        needs_approval=kind != "notify" and risky,
    )
