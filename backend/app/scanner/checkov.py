from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..models import SourceFile

TIMEOUT_SECONDS = 120


@dataclass
class CheckovOutput:
    failed: list[dict[str, Any]] = field(default_factory=list)
    passed: int = 0
    skipped: int = 0
    version: str | None = None
    error: str | None = None


def run(files: list[SourceFile]) -> CheckovOutput:
    """Run Checkov on a private copy of the files. Nothing leaves this machine."""
    with tempfile.TemporaryDirectory(prefix="tfscan-") as folder:
        root = Path(folder).resolve()
        for file in files:
            target = (root / file.path).resolve()
            if not target.is_relative_to(root):
                raise ValueError(f"Unsafe path: {file.path}")
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(file.content, encoding="utf-8")
        command = [sys.executable, "-m", "checkov.main", "-d", str(root), "--framework", "terraform"]
        command += ["--output", "json", "--compact", "--skip-download"]
        try:
            done = subprocess.run(
                command, cwd=root, capture_output=True, text=True, timeout=TIMEOUT_SECONDS, check=False
            )
            data = json.loads(done.stdout)
        except subprocess.TimeoutExpired:
            return CheckovOutput(error=f"Checkov took longer than {TIMEOUT_SECONDS} seconds and was stopped")
        except (OSError, json.JSONDecodeError):
            return CheckovOutput(error="Checkov could not run")

    if isinstance(data, list):
        data = next((d for d in data if d.get("check_type") == "terraform"), {})
    summary = data.get("summary") or data  # with nothing to check, the summary is the whole output
    return CheckovOutput(
        failed=(data.get("results") or {}).get("failed_checks", []),
        passed=summary.get("passed", 0),
        skipped=summary.get("skipped", 0),
        version=summary.get("checkov_version"),
    )
