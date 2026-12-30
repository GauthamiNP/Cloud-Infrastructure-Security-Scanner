from __future__ import annotations

import sqlite3
from contextlib import closing
from pathlib import Path

from .models import ScanResult, ScanSummary


class Store:
    """Scan history in one SQLite file."""

    def __init__(self, path: Path) -> None:
        self.path = path
        path.parent.mkdir(parents=True, exist_ok=True)
        with closing(self._connect()) as db, db:
            db.execute(
                "CREATE TABLE IF NOT EXISTS scans ("
                "seq INTEGER PRIMARY KEY AUTOINCREMENT, id TEXT UNIQUE NOT NULL, "
                "summary TEXT NOT NULL, result TEXT NOT NULL)"
            )

    def _connect(self) -> sqlite3.Connection:
        return sqlite3.connect(self.path, timeout=10)

    def save(self, result: ScanResult, summary: ScanSummary) -> None:
        with closing(self._connect()) as db, db:
            db.execute(
                "INSERT INTO scans (id, summary, result) VALUES (?, ?, ?)",
                (result.id, summary.model_dump_json(), result.model_dump_json()),
            )

    def recent(self, limit: int = 100) -> list[ScanSummary]:
        with closing(self._connect()) as db:
            rows = db.execute("SELECT summary FROM scans ORDER BY seq DESC LIMIT ?", (limit,)).fetchall()
        return [ScanSummary.model_validate_json(row[0]) for row in rows]

    def get(self, scan_id: str) -> ScanResult | None:
        with closing(self._connect()) as db:
            row = db.execute("SELECT result FROM scans WHERE id = ?", (scan_id,)).fetchone()
        return ScanResult.model_validate_json(row[0]) if row else None

    def delete(self, scan_id: str) -> bool:
        with closing(self._connect()) as db, db:
            return db.execute("DELETE FROM scans WHERE id = ?", (scan_id,)).rowcount > 0
