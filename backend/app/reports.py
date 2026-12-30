"""Downloadable reports. None of them include the uploaded source files."""

from __future__ import annotations

import io
import json
from collections.abc import Callable
from html import escape
from typing import Any

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import HRFlowable, KeepTogether, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from .models import SEVERITIES, Comparison, Finding, ScanResult

INK = colors.HexColor("#1a0f1f")
QUIET = colors.HexColor("#63566b")
RULE = colors.HexColor("#d9d2de")
SEVERITY_INK = {
    "critical": colors.HexColor("#b3123c"),
    "high": colors.HexColor("#b04a00"),
    "medium": colors.HexColor("#7d6000"),
    "low": colors.HexColor("#5a4a78"),
    "info": colors.HexColor("#63566b"),
}


def as_json(result: ScanResult, comparison: Comparison | None = None) -> str:
    data = result.model_dump(exclude={"files"})
    data["files"] = [f.path for f in result.files]
    if comparison:
        data["comparison"] = comparison.model_dump()
    return json.dumps(data, indent=2)


def as_sarif(result: ScanResult, comparison: Comparison | None = None) -> str:
    """SARIF 2.1.0, which GitHub code scanning can show on a pull request."""
    level = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
    number = {"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "2.5", "info": "0.0"}
    rules: dict[str, dict[str, Any]] = {}
    for f in result.findings:
        rules.setdefault(
            f.rule_id,
            {
                "id": f.rule_id,
                "shortDescription": {"text": f.title},
                "help": {"text": " ".join(t for t in (f.why, f.fix) if t) or f.title},
                "properties": {"security-severity": number[f.severity], "tags": ["security", f.category]},
            },
        )
    index = {rule_id: i for i, rule_id in enumerate(rules)}
    document = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "Cloud Infrastructure Security Scanner", "rules": list(rules.values())}},
                "results": [
                    {
                        "ruleId": f.rule_id,
                        "ruleIndex": index[f.rule_id],
                        "level": level[f.severity],
                        "message": {"text": f"{f.title} ({f.resource}). {f.fix}"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": f.file},
                                    "region": {"startLine": f.line},
                                }
                            }
                        ],
                    }
                    for f in result.findings
                ],
            }
        ],
    }
    return json.dumps(document, indent=2)


def as_markdown(result: ScanResult, comparison: Comparison | None = None) -> str:
    lines = [f"# Security report: {_md(result.name)}", ""]
    lines += [f"**Score: {result.score.value} / 100**  ", _counts(result), ""]
    if comparison:
        lines += ["## Compared with the earlier scan", "", _change(comparison), ""]
    for warning in result.warnings:
        lines += [f"> {_md(warning)}", ""]
    lines += ["## Findings", ""]
    if not result.findings:
        lines += ["No problems found.", ""]
    else:
        lines += ["| Severity | Finding | Resource | Location | What to do |", "| --- | --- | --- | --- | --- |"]
        for f in result.findings:
            cells = [f.severity, f"{f.title} ({f.rule_id})", f.resource, f"{f.file}:{f.line}", f.fix]
            lines.append("| " + " | ".join(_md(c) for c in cells) + " |")
        lines.append("")
    lines += ["## About this report", "", _about(result), ""]
    return "\n".join(lines)


def _md(text: str) -> str:
    for char in "\\`*_[]<>|":
        text = text.replace(char, "\\" + char)
    return text.replace("\n", " ")


def _counts(result: ScanResult) -> str:
    return ", ".join(f"{result.score.counts[s]} {s}" for s in SEVERITIES)


def _change(c: Comparison) -> str:
    return (
        f"The score went from {c.before.score.value} to {c.after.score.value}. "
        f"{len(c.fixed)} findings were fixed, {len(c.remaining)} remain and {len(c.new)} are new."
    )


def _about(result: ScanResult) -> str:
    engine = f"Checkov {result.checkov_version} and custom rules" if result.checkov_version else "custom rules only"
    text = (
        f"Scanned {result.created_at} with {engine}: {len(result.files)} files, {result.resource_count} resources, "
        f"{result.passed_checks} Checkov checks passed."
    )
    if result.suppressed_checks:
        text += f" {result.suppressed_checks} checks were skipped by comments in the code."
    return text + (
        " Severities are set by this project. This is a static check of the code: values known only at deploy time, "
        "and changes made outside Terraform, are not covered."
    )


def as_pdf(result: ScanResult, comparison: Comparison | None = None) -> bytes:
    def style(name: str, size: float, **options: Any) -> ParagraphStyle:
        options.setdefault("textColor", INK)
        options.setdefault("fontName", "Helvetica")
        return ParagraphStyle(name, fontSize=size, leading=size * 1.35, **options)

    title = style("title", 20, fontName="Helvetica-Bold", spaceAfter=4)
    heading = style("heading", 13, fontName="Helvetica-Bold", spaceBefore=14, spaceAfter=6)
    body = style("body", 9.5)
    quiet = style("quiet", 8.5, textColor=QUIET)
    code = style("code", 7.5, fontName="Courier", backColor=colors.HexColor("#f5f2f7"), borderPadding=5)
    code.spaceBefore, code.spaceAfter = 8, 8

    story: list[Any] = [
        Paragraph(f"Security report: {escape(result.name)}", title),
        Paragraph(escape(_about(result)), quiet),
        Spacer(1, 10),
    ]
    number = style("number", 30, fontName="Helvetica-Bold", alignment=1)
    small = style("small", 8.5, textColor=QUIET, alignment=1)
    cells = [[Paragraph(str(result.score.value), number)], [Paragraph("score out of 100", small)]]
    for severity in SEVERITIES:
        ink = style(f"n-{severity}", 20, fontName="Helvetica-Bold", alignment=1, textColor=SEVERITY_INK[severity])
        cells[0].append(Paragraph(str(result.score.counts[severity]), ink))
        cells[1].append(Paragraph(severity, small))
    tiles = Table(cells, colWidths=[44 * mm] + [26 * mm] * 5, rowHeights=[42, 18])
    tiles.setStyle(
        TableStyle(
            [
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("LINEABOVE", (0, 0), (-1, 0), 1, INK),
                ("LINEBELOW", (0, 1), (-1, 1), 0.5, RULE),
            ]
        )
    )
    story.append(tiles)
    if comparison:
        story += [Paragraph("Compared with the earlier scan", heading), Paragraph(_change(comparison), body)]
    for warning in result.warnings:
        story += [Spacer(1, 6), Paragraph(f"<b>Note:</b> {escape(warning)}", body)]

    story.append(Paragraph("Findings", heading))
    if not result.findings:
        story.append(Paragraph("No problems found.", body))
    detailed = [f for f in result.findings if f.severity in ("critical", "high", "medium")]
    rest = [f for f in result.findings if f.severity in ("low", "info")]
    for f in detailed:
        story.append(_pdf_finding(f, body, quiet, code))
    if rest:
        story.append(Paragraph("Low severity and informational", heading))
        cell = style("cell", 8)
        rows = [[Paragraph(f"<b>{t}</b>", cell) for t in ("Severity", "Finding", "Resource", "What to do")]]
        for f in rest:
            where = f"{_wrap(f.resource)}<br/><font color='#63566b'>{_wrap(f.file)}:{f.line}</font>"
            rows.append([Paragraph(t, cell) for t in (f.severity, escape(f.title), where, escape(f.fix))])
        table = Table(rows, colWidths=[18 * mm, 48 * mm, 52 * mm, 56 * mm], repeatRows=1)
        table.setStyle(
            TableStyle(
                [
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("LINEBELOW", (0, 0), (-1, -1), 0.4, RULE),
                    ("LEFTPADDING", (0, 0), (-1, -1), 0),
                ]
            )
        )
        story.append(table)

    def footer(canvas: Any, document: Any) -> None:
        canvas.saveState()
        canvas.setFont("Helvetica", 8)
        canvas.setFillColor(QUIET)
        canvas.drawRightString(A4[0] - 18 * mm, 11 * mm, f"Page {document.page}")
        canvas.restoreState()

    output = io.BytesIO()
    margins = dict.fromkeys(("leftMargin", "rightMargin", "topMargin", "bottomMargin"), 18 * mm)
    document = SimpleDocTemplate(output, pagesize=A4, title=f"Security report: {result.name}", **margins)
    document.build(story, onFirstPage=footer, onLaterPages=footer)
    return output.getvalue()


def _wrap(text: str) -> str:
    """Let long resource names break after dots, underscores and slashes."""
    safe = escape(text)
    for char in "._/":
        safe = safe.replace(char, char + "\u200b")
    return safe.replace("\u200b", "<font size='0.1'> </font>")


def _pdf_finding(f: Finding, body: ParagraphStyle, quiet: ParagraphStyle, code: ParagraphStyle) -> KeepTogether:
    ink = SEVERITY_INK[f.severity].hexval().replace("0x", "#")
    also = f", also {', '.join(f.also_flagged_by)}" if f.also_flagged_by else ""
    parts: list[Any] = [
        HRFlowable(width="100%", thickness=0.5, color=RULE, spaceBefore=6, spaceAfter=6),
        Paragraph(f"<font color='{ink}'><b>{f.severity.capitalize()}</b></font>&nbsp; <b>{escape(f.title)}</b>", body),
        Paragraph(f"{escape(f.resource)}, {escape(f.file)} line {f.line} ({f.rule_id}{also})", quiet),
        Spacer(1, 3),
    ]
    parts += [Paragraph(escape(text), body) for text in (f.why, f.fix) if text]
    if f.fix_code:
        html = "<br/>".join(escape(line).replace(" ", "&nbsp;") for line in f.fix_code.splitlines())
        parts.append(Paragraph(html, code))
    return KeepTogether(parts)


FORMATS: dict[str, tuple[str, Callable[..., str | bytes]]] = {
    "pdf": ("application/pdf", as_pdf),
    "json": ("application/json", as_json),
    "sarif": ("application/sarif+json", as_sarif),
    "md": ("text/markdown; charset=utf-8", as_markdown),
}
