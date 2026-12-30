"""Checks uploads before anything is written to disk or parsed."""

from __future__ import annotations

import io
import re
import zipfile
from pathlib import Path

from .models import SourceFile

MAX_FILES = 200
MAX_FILE_BYTES = 1_000_000
MAX_TOTAL_BYTES = 5_000_000
EXTENSIONS = (".tf", ".tfvars")


class UploadError(ValueError):
    pass


def safe_path(name: str) -> str:
    """Make a relative path that cannot leave the scan folder."""
    parts = [p for p in name.replace("\\", "/").split("/") if p not in ("", ".")]
    if not parts or ".." in parts or any(re.search(r"[\x00-\x1f:]", p) for p in parts):
        raise UploadError(f"{name!r} is not a valid file name.")
    return "/".join(parts)


def _ignored(path: str) -> bool:
    parts = path.split("/")
    return ".terraform" in parts or "__MACOSX" in parts or parts[-1].startswith("._")


def collect(uploads: list[tuple[str, bytes]]) -> list[SourceFile]:
    """Accept .tf and .tfvars files, and .zip archives that contain them."""
    raw: dict[str, bytes] = {}

    def add(name: str, data: bytes) -> None:
        path = safe_path(name)
        if _ignored(path):
            return
        if len(data) > MAX_FILE_BYTES:
            raise UploadError(f"{path} is larger than 1 MB.")
        if path in raw:
            raise UploadError(f"Two files are both named {path}. Upload the folder or a .zip to keep their paths.")
        raw[path] = data
        if len(raw) > MAX_FILES:
            raise UploadError(f"Upload at most {MAX_FILES} Terraform files at a time.")
        if sum(map(len, raw.values())) > MAX_TOTAL_BYTES:
            raise UploadError("The files are larger than 5 MB in total.")

    for name, data in uploads:
        if name.lower().endswith(".zip"):
            for member, content in _unzip(name, data):
                add(member, content)
        elif name.lower().endswith(EXTENSIONS):
            add(name, data)
    if not raw:
        raise UploadError("No Terraform files found. Upload .tf or .tfvars files, or a .zip that contains them.")
    try:
        return [SourceFile(path=p, content=_decode(p, d)) for p, d in sorted(raw.items())]
    except UnicodeDecodeError as error:
        raise UploadError("A file is not UTF-8 text.") from error


def _decode(path: str, data: bytes) -> str:
    try:
        return data.decode("utf-8-sig").replace("\r\n", "\n")
    except UnicodeDecodeError as error:
        raise UploadError(f"{path} is not UTF-8 text.") from error


def _unzip(name: str, data: bytes):
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            for info in archive.infolist():
                if info.is_dir() or not info.filename.lower().endswith(EXTENSIONS):
                    continue
                # Read one byte past the limit, because a header can understate the real size.
                with archive.open(info) as member:
                    yield info.filename, member.read(MAX_FILE_BYTES + 1)
    except (zipfile.BadZipFile, RuntimeError, NotImplementedError) as error:
        raise UploadError(f"{name} is not a readable .zip file.") from error


def from_disk(target: Path) -> list[SourceFile]:
    if target.is_file():
        return collect([(target.name, target.read_bytes())])
    found = [p for p in sorted(target.rglob("*")) if p.is_file() and p.name.endswith(EXTENSIONS)]
    return collect([(p.relative_to(target).as_posix(), p.read_bytes()) for p in found])
