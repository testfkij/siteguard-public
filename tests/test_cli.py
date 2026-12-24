"""CLI smoke tests."""

import zipfile
from pathlib import Path

from siteguard.cli import main
from siteguard.config import Config


def test_doctor_reports_configuration_errors(tmp_path, capsys):
    bad = Config(
        port=0,
        vpn_cidr_files=[],
        site_dir=str(tmp_path / "missing"),
        data_dir=str(tmp_path / "data"),
    )
    path = tmp_path / "bad.json"
    bad.save(path)
    assert main(["--config", str(path), "doctor"]) == 1
    output = capsys.readouterr().out
    assert "[FAIL]" in output
    assert "port" in output


def test_doctor_succeeds_on_healthy_workspace(tmp_path, config, monkeypatch, capsys):
    monkeypatch.setenv("SITEGUARD_TEST_TOKEN", "x" * 32)
    site, _ = config.paths()
    site.mkdir(parents=True, exist_ok=True)
    (site / "index.html").write_text("<h1>ok</h1>", encoding="utf-8")
    path = tmp_path / "good.json"
    config.save(path)
    assert main(["--config", str(path), "doctor"]) == 0
    assert "[OK" in capsys.readouterr().out


def test_pack_builds_distributable_zip(tmp_path):
    root = Path(__file__).resolve().parents[1]
    output = tmp_path / "kit.zip"
    assert main(["pack", "--root", str(root), "--out", str(output)]) == 0
    with zipfile.ZipFile(output) as archive:
        names = set(archive.namelist())
    assert "siteguard/server.py" in names
    assert "README.md" in names
    assert "SETUP.md" in names
