"""Context-aware risk scoring.

The same event should rank differently on a critical database and a sandbox.
Score, out of 100:
    severity x 6             6 to 60
  + criticality              low 0, medium 10, high 20, critical 30, unknown 20
  + no owner on record       10
  + 5 per earlier finding    on this resource in the last 30 days, at most 10
  capped at 100.
Priority: 80+ is P1, 60+ is P2, 40+ is P3, the rest P4.

These weights are a starting point, not a standard. Once the tests pass,
change one on purpose, update its test and write down why. That reasoning is
what an interviewer will ask about.
"""
from .models import Asset, Finding, ScoredFinding

CRITICALITY = {"low": 0, "medium": 10, "high": 20, "critical": 30, "unknown": 20}


def score(finding: Finding, asset: Asset, earlier_findings: int) -> ScoredFinding:
    """Apply the formula above. Add one short line to reasons for each part
    that added points, such as "critical asset: +30", so an alert explains
    itself. A part worth 0 gets no line.
    """
    parts = [(f"severity {finding.severity}", finding.severity * 6),
             (f"criticality {asset.criticality}", CRITICALITY[asset.criticality]),
             ("no owner", 0 if asset.owner else 10),
             ("earlier findings", min(10, 5 * earlier_findings))]
    total = min(100, sum(points for _, points in parts))
    if total >= 80:
        priority = "P1"
    elif total >= 60:
        priority = "P2"
    elif total >= 40:
        priority = "P3"
    else:
        priority = "P4"
    reasons = [f"{name}: +{points}" for name, points in parts if points]
    return ScoredFinding(finding, asset, total, priority, reasons)
