"""Safe ZIP import: no traversal, no symlinks, no archives bombs."""

from __future__ import annotations

import io
import shutil
import zipfile
from pathlib import Path

from .config import Config


class UnsafeArchive(ValueError):
    """Raised when an archive violates the configured safety limits."""


def _relative_path(name: str) -> Path:
    if not name or "\x00" in name or "\\" in name:
        raise UnsafeArchive("invalid member name")
    path = Path(name)
    if path.is_absolute() or path.drive:
        raise UnsafeArchive("absolute paths are not allowed")
    if any(part in ("..", "") for part in path.parts):
        raise UnsafeArchive("parent or empty path segments are not allowed")
    return path


def import_zip(payload: bytes, config: Config, site_dir: str | Path) -> list[str]:
    if len(payload) > config.max_upload_bytes:
        raise UnsafeArchive("archive is too large")
    try:
        archive = zipfile.ZipFile(io.BytesIO(payload))
    except zipfile.BadZipFile as exc:
        raise UnsafeArchive("not a valid ZIP file") from exc

    with archive:
        members = archive.infolist()
        if len(members) > config.max_zip_members:
            raise UnsafeArchive("too many archive members")
        total_limit = int(config.max_total_extracted_bytes)
        if sum(info.file_size for info in members) > total_limit:
            raise UnsafeArchive("uncompressed size is too large")

        allowed = {item.lower() for item in config.allowed_extensions}
        planned: list[tuple[zipfile.ZipInfo, Path]] = []
        seen: set[str] = set()
        for info in members:
            if info.flag_bits & 0x1:
                raise UnsafeArchive("encrypted members are not allowed")
            mode = (info.external_attr >> 16) & 0o170000
            if mode and mode != 0o100000 and not info.is_dir():
                raise UnsafeArchive("symlinks and special files are not allowed")
            relative = _relative_path(info.filename)
            if config.disallow_hidden_files and any(
                part.startswith(".") for part in relative.parts
            ):
                raise UnsafeArchive(f"hidden files are not allowed: {relative}")
            if info.is_dir():
                continue
            key = str(relative).lower()
            if key in seen:
                raise UnsafeArchive(f"duplicate path in archive: {relative}")
            seen.add(key)
            if relative.suffix.lower() not in allowed:
                raise UnsafeArchive(f"file type not allowed: {relative.suffix or relative.name}")
            if info.compress_size and (
                info.file_size / info.compress_size > config.max_compression_ratio
            ):
                raise UnsafeArchive(f"suspicious compression ratio: {relative}")
            planned.append((info, relative))

        root = Path(site_dir).resolve()
        root.mkdir(parents=True, exist_ok=True)
        written: list[str] = []
        extracted = 0
        try:
            for info, relative in planned:
                target = (root / relative).resolve()
                if root not in target.parents:
                    raise UnsafeArchive("member escapes the site directory")
                target.parent.mkdir(parents=True, exist_ok=True)
                with archive.open(info) as source, target.open("wb") as destination:
                    while True:
                        chunk = source.read(64 * 1024)
                        if not chunk:
                            break
                        extracted += len(chunk)
                        if extracted > total_limit:
                            raise UnsafeArchive("uncompressed size is too large")
                        destination.write(chunk)
                written.append(str(relative))
        except UnsafeArchive:
            # Never leave a half-imported site behind.
            for relative_name in written:
                (root / relative_name).unlink(missing_ok=True)
            raise
        return written
