from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Annotated

from fastapi import FastAPI, File, Form, HTTPException, Request, Response, UploadFile
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from . import files, reports
from .models import Comparison, ScanResult, ScanSummary, SourceFile
from .scanner import engine
from .store import Store

ROOT = Path(__file__).resolve().parents[2]
SAMPLES = Path(os.environ.get("TFSCAN_SAMPLES", ROOT / "samples"))
FRONTEND = Path(os.environ.get("TFSCAN_FRONTEND", ROOT / "frontend" / "dist"))
DATA = Path(os.environ.get("TFSCAN_DATA", ROOT / "data"))
SAMPLE_NAMES = {"insecure": "Example shop, before fixes", "secure": "Example shop, after fixes"}


def create_app(data: Path = DATA) -> FastAPI:
    app = FastAPI(title="Cloud Infrastructure Security Scanner", version="1.0.0")
    store = Store(data / "scans.db")

    @app.middleware("http")
    async def limit_body(request: Request, call_next):
        if "transfer-encoding" in request.headers:
            return JSONResponse({"detail": "Send the upload with a Content-Length header."}, status_code=411)
        # A form with 5 MB of files also carries headers for each part.
        length = request.headers.get("content-length", "0")
        if not length.isdigit() or int(length) > files.MAX_TOTAL_BYTES + 1_000_000:
            return JSONResponse({"detail": "The upload is larger than 5 MB."}, status_code=413)
        return await call_next(request)

    def find(scan_id: str) -> ScanResult:
        result = store.get(scan_id)
        if not result:
            raise HTTPException(404, "This scan does not exist or was deleted.")
        return result

    def run(sources: list[SourceFile], name: str) -> ScanResult:
        try:
            result = engine.scan(sources, name)
        except engine.NothingToScan as error:
            raise HTTPException(422, str(error)) from error
        store.save(result, engine.summary(result))
        return result

    @app.get("/api/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    # Plain `def` endpoints run in a thread pool, so a scan does not block the server.
    @app.post("/api/scans", status_code=201)
    def create_scan(
        uploads: Annotated[list[UploadFile], File(alias="files")], name: Annotated[str, Form()] = ""
    ) -> ScanResult:
        try:
            sources = files.collect([(u.filename or "", u.file.read(files.MAX_TOTAL_BYTES + 1)) for u in uploads])
        except files.UploadError as error:
            raise HTTPException(422, str(error)) from error
        return run(sources, name.strip()[:80] or "Untitled scan")

    @app.post("/api/samples/{sample}/scan", status_code=201)
    def scan_sample(sample: str) -> ScanResult:
        if sample not in SAMPLE_NAMES:
            raise HTTPException(404, "There is no sample with this name.")
        return run(files.from_disk(SAMPLES / sample), SAMPLE_NAMES[sample])

    @app.get("/api/scans")
    def list_scans() -> list[ScanSummary]:
        return store.recent()

    @app.get("/api/scans/{scan_id}")
    def read_scan(scan_id: str) -> ScanResult:
        return find(scan_id)

    @app.delete("/api/scans/{scan_id}", status_code=204)
    def delete_scan(scan_id: str) -> None:
        if not store.delete(scan_id):
            raise HTTPException(404, "This scan does not exist or was deleted.")

    @app.get("/api/compare")
    def compare(before: str, after: str) -> Comparison:
        return engine.compare(find(before), find(after))

    @app.get("/api/scans/{scan_id}/report.{kind}")
    def report(scan_id: str, kind: str, baseline: str | None = None) -> Response:
        if kind not in reports.FORMATS:
            raise HTTPException(404, "Reports are available as pdf, json, sarif and md.")
        result = find(scan_id)
        comparison = engine.compare(find(baseline), result) if baseline else None
        media_type, build = reports.FORMATS[kind]
        slug = re.sub(r"[^a-z0-9]+", "-", result.name.lower()).strip("-") or "scan"
        return Response(
            build(result, comparison),
            media_type=media_type,
            headers={"Content-Disposition": f'attachment; filename="security-report-{slug}.{kind}"'},
        )

    if (FRONTEND / "index.html").is_file():
        app.mount("/assets", StaticFiles(directory=FRONTEND / "assets"), name="assets")

        @app.get("/", include_in_schema=False)
        def index() -> FileResponse:
            return FileResponse(FRONTEND / "index.html")

    return app
