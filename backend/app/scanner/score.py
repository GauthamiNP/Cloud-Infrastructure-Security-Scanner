"""The security score.

Each finding costs points by severity. The score falls quickly for the first
problems and never goes below zero: 100 * e^(-points / 150). An open critical
finding caps the score at 49 and an open high one at 79, so that many small fixes
cannot hide one serious hole.
"""

from __future__ import annotations

import math
from collections.abc import Iterable

from ..models import SEVERITIES, Finding, Score, Severity

POINTS: dict[Severity, int] = {"critical": 25, "high": 10, "medium": 4, "low": 1, "info": 0}
CAPS: tuple[tuple[Severity, int], ...] = (("critical", 49), ("high", 79))


def score(findings: Iterable[Finding]) -> Score:
    counts = dict.fromkeys(SEVERITIES, 0)
    for finding in findings:
        counts[finding.severity] += 1
    penalty = sum(POINTS[s] * counts[s] for s in SEVERITIES)
    uncapped = round(100 * math.exp(-penalty / 150))
    if penalty and uncapped == 100:
        uncapped = 99
    value, capped_by = uncapped, None
    for severity, cap in CAPS:
        if counts[severity] and value > cap:
            value, capped_by = cap, severity
    return Score(value=value, uncapped=uncapped, capped_by=capped_by, penalty=penalty, counts=counts)
