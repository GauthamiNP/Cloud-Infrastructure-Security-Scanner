from __future__ import annotations

import re
import time
import uuid
from datetime import UTC, datetime

from ..models import SEVERITIES, Comparison, Finding, ScanResult, ScanSummary, SourceFile
from . import catalog, checkov, parser, rules
from .score import score


class NothingToScan(ValueError):
    pass


def scan(files: list[SourceFile], name: str) -> ScanResult:
    started = time.monotonic()
    files = sorted(files, key=lambda f: f.path)
    config = parser.parse(files)
    managed = [b for b in config.blocks if b.kind == "resource"]
    if not config.blocks:
        raise NothingToScan(
            config.errors[0] if config.errors else "These files do not contain any Terraform resources."
        )

    hits = rules.run(config)
    output = checkov.run(files)
    warnings = list(config.errors)
    if output.error:
        warnings.append(f"{output.error}, so only the custom rules were applied.")

    findings = merge(hits, output, files)
    return ScanResult(
        id=uuid.uuid4().hex[:12],
        name=name,
        created_at=datetime.now(UTC).isoformat(timespec="seconds"),
        duration_ms=round((time.monotonic() - started) * 1000),
        resource_count=len(managed),
        passed_checks=output.passed,
        suppressed_checks=output.skipped,
        checkov_version=output.version,
        warnings=warnings,
        score=score(findings),
        findings=findings,
        files=files,
    )


def merge(hits: list[rules.Hit], output: checkov.CheckovOutput, files: list[SourceFile]) -> list[Finding]:
    """Combine both engines, folding a Checkov result into the custom finding it repeats."""
    findings = [(hit, hit.finding()) for hit in hits]
    sources = {f.path: f.content.splitlines() for f in files}
    extra: dict[tuple[str, str, int], Finding] = {}

    for item in output.failed:
        check_id = item["check_id"]
        path = item["file_path"].lstrip("/")
        folder = path.rpartition("/")[0]
        resource = _local_address(item["resource"])
        owners = [
            finding
            for hit, finding in findings
            if check_id in hit.rule.replaces
            and hit.block.module == folder
            and resource in {_local_address(hit.block.address), *hit.related}
        ]
        if owners:
            for finding in owners:
                if check_id not in finding.also_flagged_by:
                    finding.also_flagged_by.append(check_id)
            continue
        severity, category, title, fix = catalog.describe(check_id, item["check_name"], resource)
        start, end = item["file_line_range"]
        lines = sources.get(path, [])
        # The same block is reported once per module call, so key it by where it is written.
        extra[(check_id, path, start)] = Finding(
            rule_id=check_id,
            title=title,
            severity=severity,
            category=category,
            engine="checkov",
            resource=resource,
            file=path,
            line=start,
            start_line=start,
            end_line=end,
            snippet=lines[start - 1].strip() if 0 < start <= len(lines) else "",
            fix=fix,
        )

    merged = [finding for _, finding in findings] + list(extra.values())
    for finding in merged:
        finding.also_flagged_by.sort(key=_natural)
    merged.sort(key=lambda f: (SEVERITIES.index(f.severity), f.engine != "custom", f.file, f.line, f.rule_id))
    return merged


def _local_address(address: str) -> str:
    """Drop module prefixes, indexes and the data prefix, which the engines write differently."""
    address = re.sub(r"\[[^\]]*\]", "", address)
    address = re.sub(r"^(?:module\.[\w-]+\.)+", "", address)
    return address.removeprefix("data.")


def _natural(text: str) -> list[int | str]:
    return [int(part) if part.isdigit() else part for part in re.split(r"(\d+)", text)]


def summary(result: ScanResult) -> ScanSummary:
    return ScanSummary(
        id=result.id,
        name=result.name,
        created_at=result.created_at,
        resource_count=result.resource_count,
        file_count=len(result.files),
        score=result.score,
    )


def compare(before: ScanResult, after: ScanResult) -> Comparison:
    """Match findings by rule and resource, since line numbers move when code is fixed."""
    unmatched: dict[tuple[str, str], list[Finding]] = {}
    for finding in before.findings:
        unmatched.setdefault((finding.rule_id, finding.resource), []).append(finding)
    remaining, new = [], []
    for finding in after.findings:
        earlier = unmatched.get((finding.rule_id, finding.resource))
        if earlier:
            earlier.pop(0)
            remaining.append(finding)
        else:
            new.append(finding)
    left = {id(f) for group in unmatched.values() for f in group}
    return Comparison(
        before=summary(before),
        after=summary(after),
        score_change=after.score.value - before.score.value,
        fixed=[f for f in before.findings if id(f) in left],
        remaining=remaining,
        new=new,
    )
