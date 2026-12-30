from app.models import Finding
from app.scanner.score import score


def findings(*severities: str) -> list[Finding]:
    fields = {"rule_id": "X", "title": "x", "category": "iam", "engine": "custom", "resource": "r", "file": "f"}
    return [Finding(severity=s, line=1, start_line=1, end_line=1, **fields) for s in severities]


def test_clean_code_scores_100():
    assert score([]).value == 100
    assert score(findings("info", "info")).value == 100


def test_any_real_finding_costs_something():
    assert score(findings("low")).value == 99


def test_serious_findings_cap_the_score():
    assert score(findings("critical")).value == 49
    assert score(findings("critical")).capped_by == "critical"
    assert score(findings("high")).value == 79


def test_fixing_any_finding_never_lowers_the_score():
    mix = ["critical", "critical", "high", "medium", "medium", "low"]
    whole = score(findings(*mix)).value
    for i in range(len(mix)):
        assert score(findings(*mix[:i], *mix[i + 1 :])).value >= whole
