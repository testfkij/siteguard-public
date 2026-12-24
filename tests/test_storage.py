"""ZIP imports must not be able to escape the site directory."""

import io
import zipfile

import pytest

from siteguard.config import Config
from siteguard.storage import UnsafeArchive, import_zip


def make_zip(entries):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, body in entries.items():
            archive.writestr(name, body)
    return buffer.getvalue()


def test_safe_import(tmp_path):
    payload = make_zip({"index.html": "<h1>ok</h1>", "assets/style.css": "body {}"})
    written = import_zip(payload, Config(), tmp_path / "site")
    assert "index.html" in written
    assert (tmp_path / "site" / "assets" / "style.css").read_text() == "body {}"


def test_rejects_traversal(tmp_path):
    with pytest.raises(UnsafeArchive):
        import_zip(make_zip({"../escape.html": "x"}), Config(), tmp_path / "site")


def test_rejects_disallowed_extension(tmp_path):
    with pytest.raises(UnsafeArchive):
        import_zip(make_zip({"shell.py": "x"}), Config(), tmp_path / "site")


def test_rejects_symlink_member(tmp_path):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        info = zipfile.ZipInfo("link.html")
        info.external_attr = 0o120777 << 16
        archive.writestr(info, "somewhere/else")
    with pytest.raises(UnsafeArchive):
        import_zip(buffer.getvalue(), Config(), tmp_path / "site")


def test_rejects_oversized_archive(tmp_path):
    config = Config(max_upload_bytes=10)
    with pytest.raises(UnsafeArchive):
        import_zip(make_zip({"index.html": "x" * 100}), config, tmp_path / "site")


def test_rejects_hidden_and_duplicate_members(tmp_path):
    with pytest.raises(UnsafeArchive):
        import_zip(make_zip({".secret": "x"}), Config(), tmp_path / "site")
    with pytest.raises(UnsafeArchive):
        import_zip(
            make_zip({"index.html": "a", "INDEX.HTML": "b"}),
            Config(),
            tmp_path / "site",
        )
