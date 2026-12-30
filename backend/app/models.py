from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

Severity = Literal["critical", "high", "medium", "low", "info"]
SEVERITIES: tuple[Severity, ...] = ("critical", "high", "medium", "low", "info")

Category = Literal["iam", "storage", "network", "secrets", "logging", "resilience", "other"]


class SourceFile(BaseModel):
    path: str
    content: str


class Finding(BaseModel):
    rule_id: str
    title: str
    severity: Severity
    category: Category
    engine: Literal["custom", "checkov"]
    resource: str
    file: str
    line: int
    """The line that causes the finding."""
    start_line: int
    end_line: int
    """First and last line of the resource block."""
    snippet: str = ""
    why: str = ""
    fix: str = ""
    fix_code: str = ""
    also_flagged_by: list[str] = Field(default_factory=list)


class Score(BaseModel):
    value: int
    uncapped: int
    capped_by: Severity | None = None
    penalty: int
    counts: dict[str, int]


class ScanResult(BaseModel):
    id: str
    name: str
    created_at: str
    duration_ms: int
    resource_count: int
    passed_checks: int
    suppressed_checks: int
    checkov_version: str | None
    warnings: list[str]
    score: Score
    findings: list[Finding]
    files: list[SourceFile]


class ScanSummary(BaseModel):
    id: str
    name: str
    created_at: str
    resource_count: int
    file_count: int
    score: Score


class Comparison(BaseModel):
    before: ScanSummary
    after: ScanSummary
    score_change: int
    fixed: list[Finding]
    remaining: list[Finding]
    new: list[Finding]
