"""Command line scanner: python -m app.cli ../samples/insecure --fail-on high"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import files, reports
from .models import SEVERITIES, ScanResult
from .scanner import engine


def main(argv: list[str] | None = None) -> int:
    args = argparse.ArgumentParser(prog="tfscan", description="Find security problems in Terraform code.")
    args.add_argument("path", type=Path, help="a folder or a .tf file")
    args.add_argument("--format", choices=("text", *reports.FORMATS), default="text")
    args.add_argument("--output", type=Path, help="write the report to this file")
    args.add_argument(
        "--fail-on",
        choices=(*SEVERITIES, "never"),
        default="high",
        help="exit with 1 if a finding is this severe or worse (default: high)",
    )
    options = args.parse_args(argv)
    if options.format == "pdf" and not options.output:
        args.error("--format pdf needs --output")
    if not options.path.exists():
        print(f"{options.path} does not exist.", file=sys.stderr)
        return 2
    try:
        result = engine.scan(files.from_disk(options.path), options.path.resolve().name)
    except (files.UploadError, engine.NothingToScan) as error:
        print(error, file=sys.stderr)
        return 2

    content = text(result) if options.format == "text" else reports.FORMATS[options.format][1](result)
    if options.output:
        options.output.parent.mkdir(parents=True, exist_ok=True)
        options.output.write_bytes(content if isinstance(content, bytes) else content.encode())
        print(f"Score {result.score.value}/100. Report written to {options.output}")
    else:
        print(content)
    # An incomplete scan must not pass a security gate.
    if result.warnings and options.fail_on != "never":
        print("\n".join(result.warnings), file=sys.stderr)
        return 2
    if options.fail_on == "never":
        return 0
    failing = SEVERITIES[: SEVERITIES.index(options.fail_on) + 1]
    return int(any(f.severity in failing for f in result.findings))


def text(result: ScanResult) -> str:
    lines = []
    for f in result.findings:
        lines.append(f"{f.severity.upper():<9}{f.title}")
        lines.append(f"         {f.resource}  {f.file}:{f.line}  {f.rule_id}")
        lines.append(f"         Fix: {f.fix}")
    counts = ", ".join(f"{result.score.counts[s]} {s}" for s in SEVERITIES)
    return "\n".join([*lines, "", f"Score {result.score.value}/100 ({counts})"])


if __name__ == "__main__":
    sys.exit(main())
