"""Measures the custom rules against hand-written labels.

python -m app.evaluate          prints the result
python -m app.evaluate --write  saves it to evaluation/RESULTS.md

One label is one problem on one resource, for example NET-001 on
aws_security_group.web. Checkov's findings are left out, because nobody has
labeled the samples for its several hundred checks.
"""

from __future__ import annotations

import argparse
import json
from dataclasses import dataclass, field
from pathlib import Path

from . import files
from .scanner import parser, rules

ROOT = Path(__file__).resolve().parents[2]
RESULTS = ROOT / "evaluation" / "RESULTS.md"
AREAS = {"iam": "IAM", "storage": "Storage", "network": "Network", "secrets": "Secrets"}

Problem = tuple[str, str, str]
"""Folder, resource address and rule ID."""


@dataclass
class Outcome:
    expected: set[Problem] = field(default_factory=set)
    found: set[Problem] = field(default_factory=set)
    resources: int = 0

    def area(self, category: str | None = None) -> tuple[int, int, int]:
        """True positives, false positives and false negatives."""

        def pick(problems: set[Problem]) -> int:
            return sum(category in (None, rules.RULES[rule].category) for _, _, rule in problems)

        return pick(self.expected & self.found), pick(self.found - self.expected), pick(self.expected - self.found)


def evaluate() -> Outcome:
    labels: dict[str, dict[str, list[str]]] = json.loads((ROOT / "evaluation" / "labels.json").read_text())
    outcome = Outcome()
    for folder, expected in labels.items():
        # A labeled folder inside this one is measured on its own.
        inner = tuple(f"{other[len(folder) + 1 :]}/" for other in labels if other.startswith(f"{folder}/"))
        sources = [f for f in files.from_disk(ROOT / folder) if not f.path.startswith(inner)]
        config = parser.parse(sources)
        if config.errors:
            raise ValueError(f"{folder}: {config.errors[0]}")
        known = {b.address for b in config.blocks}
        if unknown := expected.keys() - known:
            raise ValueError(f"{folder} has labels for resources that do not exist: {', '.join(sorted(unknown))}")
        outcome.resources += sum(b.kind == "resource" for b in config.blocks)
        outcome.expected |= {(folder, address, rule) for address, ids in expected.items() for rule in ids}
        outcome.found |= {(folder, hit.block.address, hit.rule.id) for hit in rules.run(config)}
    return outcome


def ratio(part: int, rest: int) -> str:
    return f"{part / (part + rest):.0%}" if part + rest else "n/a"


def markdown(outcome: Outcome) -> str:
    lines = [
        "# Precision and recall of the custom rules",
        "",
        f"Measured on {outcome.resources} resources with {len(outcome.expected)} labeled problems. "
        "Written by `python -m app.evaluate --write`.",
        "",
        "| Area | Found correctly | False alarms | Missed | Precision | Recall |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for category, name in [*AREAS.items(), (None, "**All**")]:
        right, wrong, missed = outcome.area(category)
        lines.append(f"| {name} | {right} | {wrong} | {missed} | {ratio(right, wrong)} | {ratio(right, missed)} |")
    for title, problems in (
        ("False alarms", outcome.found - outcome.expected),
        ("Missed", outcome.expected - outcome.found),
    ):
        lines += ["", f"## {title}", ""]
        lines += [
            f"- `{address}` in `{folder}`: {rules.RULES[rule].title} ({rule})"
            for folder, address, rule in sorted(problems)
        ] or ["None."]
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> None:
    args = argparse.ArgumentParser(description="Measure the custom rules against labeled Terraform.")
    args.add_argument("--write", action="store_true", help="save the result to evaluation/RESULTS.md")
    text = markdown(evaluate())
    if args.parse_args(argv).write:
        RESULTS.write_text(text)
    print(text)


if __name__ == "__main__":
    main()
