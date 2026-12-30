"""Writes the files behind the public demo: real scans of the two samples.

    python -m app.demo ../frontend/demo-public/demo

The demo is a static site, so everything it can show is worked out here.
"""

from __future__ import annotations

import sys
from pathlib import Path

from . import files, reports
from .main import SAMPLE_NAMES, SAMPLES
from .models import ScanResult
from .scanner import engine


def main(target: Path) -> None:
    target.mkdir(parents=True, exist_ok=True)
    scans: dict[str, ScanResult] = {}
    for sample, name in SAMPLE_NAMES.items():
        result = engine.scan(files.from_disk(SAMPLES / sample), name)
        if result.warnings:
            sys.exit(f"The {sample} sample did not scan cleanly: {result.warnings}")
        scans[sample] = result.model_copy(update={"id": sample})

    summaries = [engine.summary(scan).model_dump_json() for scan in reversed(scans.values())]
    (target / "scans.json").write_text(f"[{','.join(summaries)}]")
    for sample, result in scans.items():
        (target / f"scan-{sample}.json").write_text(result.model_dump_json())
        write_reports(target / f"report-{sample}", result)
        for other, baseline in scans.items():
            if other != sample:
                comparison = engine.compare(baseline, result)
                (target / f"compare-{other}-{sample}.json").write_text(comparison.model_dump_json())
                write_reports(target / f"report-{sample}-since-{other}", result, comparison)


def write_reports(stem: Path, *args) -> None:
    for kind, (_, build) in reports.FORMATS.items():
        content = build(*args)
        stem.with_name(f"{stem.name}.{kind}").write_bytes(content if isinstance(content, bytes) else content.encode())


if __name__ == "__main__":
    main(Path(sys.argv[1]))
