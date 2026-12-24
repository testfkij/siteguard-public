"""Command line interface for the downloadable SiteGuard kit."""

from __future__ import annotations

import argparse
import shutil
import sys
import zipfile
from pathlib import Path

from . import __version__
from .blocker import audit_site
from .config import Config
from .db import Store

PACK_INCLUDES = (
    "siteguard", "tests", "examples", "README.md", "SETUP.md", "LICENSE",
    "SECURITY.md", "CHANGELOG.md", "CONTRIBUTING.md", "requirements.txt",
    "pyproject.toml", ".github",
)
PACK_EXCLUDED_PARTS = {"__pycache__", ".git", ".venv", "data", ".pytest_cache", ".mypy_cache"}


def _load(path: str) -> Config:
    try:
        return Config.load(path)
    except ValueError as exc:
        print(f"config error: {exc}", file=sys.stderr)
        raise SystemExit(2) from exc


def cmd_init(args: argparse.Namespace) -> int:
    root = Path(args.dir).expanduser().resolve()
    site = root / "site"
    data = root / "data"
    site.mkdir(parents=True, exist_ok=True)
    data.mkdir(parents=True, exist_ok=True)

    config_path = root / "config.json"
    if not config_path.exists():
        Config(site_dir="site", data_dir="data").save(config_path)

    starter = Path(__file__).parent / "starter"
    for name in ("index.html", "style.css"):
        target = site / name
        if not target.exists():
            shutil.copyfile(starter / name, target)

    print(f"workspace ready: {root}")
    print("next steps:")
    print(f"  cd {root}")
    print('  export SITEGUARD_ADMIN_TOKEN="$(python3 -c \'import secrets; print(secrets.token_urlsafe(32))\')"')
    print("  python -m siteguard serve")
    print("  open http://127.0.0.1:8000/ and http://127.0.0.1:8000/_siteguard/admin")
    return 0


def cmd_serve(args: argparse.Namespace) -> int:
    config = _load(args.config)
    if args.host:
        config.host = args.host
    if args.port is not None:
        config.port = args.port
    if not config.admin_token:
        print("warning: SITEGUARD_ADMIN_TOKEN is not set; admin API is disabled", file=sys.stderr)

    import uvicorn
    from .server import create_app

    uvicorn.run(create_app(config), host=config.host, port=config.port, log_level="info")
    return 0


def cmd_check(args: argparse.Namespace) -> int:
    config = _load(args.config)
    site, _ = config.paths()
    report = audit_site(site, config)
    total = sum(len(item["findings"]) for item in report)
    for item in report:
        print(f"{item['path']}:")
        for finding in item["findings"]:
            print(f"  - {finding}")
    print(f"{total} finding(s) across {len(report)} file(s)")
    return 1 if report else 0


def cmd_pack(args: argparse.Namespace) -> int:
    root = Path(args.root).resolve()
    output = Path(args.out).expanduser().resolve()
    output.parent.mkdir(parents=True, exist_ok=True)
    written: list[str] = []
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for name in PACK_INCLUDES:
            source = root / name
            if not source.exists():
                continue
            candidates = source.rglob("*") if source.is_dir() else (source,)
            for item in candidates:
                if not item.is_file() or item.is_symlink():
                    continue
                relative = item.relative_to(root)
                if any(part in PACK_EXCLUDED_PARTS for part in relative.parts):
                    continue
                archive.write(item, relative.as_posix())
                written.append(relative.as_posix())
    print(f"packed {len(written)} files into {output}")
    return 0


def _store(args: argparse.Namespace) -> Store:
    _, data = _load(args.config).paths()
    return Store(data / "siteguard.sqlite3")


def cmd_ban(args: argparse.Namespace) -> int:
    store = _store(args)
    store.ban(args.ip, args.reason, args.minutes)
    print(f"banned {args.ip}")
    return 0


def cmd_unban(args: argparse.Namespace) -> int:
    removed = _store(args).unban(args.ip)
    print(f"removed {args.ip}" if removed else f"{args.ip} was not banned")
    return 0


def cmd_stats(args: argparse.Namespace) -> int:
    counts = _store(args).counts()
    for key, value in counts.items():
        print(f"{key}: {value}")
    return 0


def cmd_doctor(args: argparse.Namespace) -> int:
    from .doctor import format_report, run_doctor

    results = run_doctor(_load(args.config))
    print(format_report(results))
    return 1 if any(item["status"] == "fail" for item in results) else 0


def cmd_update_vpn_list(args: argparse.Namespace) -> int:
    from .vpnlist import DEFAULT_URL, fetch, save

    config = _load(args.config)
    _, data = config.paths()
    target = args.out or str(data / "vpn.txt")
    cidrs = fetch(args.url or DEFAULT_URL)
    save(cidrs, target)
    print(f"saved {len(cidrs)} CIDR ranges to {target}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="siteguard",
        description="Downloadable site kit with anti-VPN checks, bans, moderation and script blocking.",
    )
    parser.add_argument("--config", default="config.json", help="path to config.json (default: ./config.json)")
    parser.add_argument("--version", action="version", version=f"siteguard {__version__}")
    commands = parser.add_subparsers(dest="command", required=True)

    init = commands.add_parser("init", help="create a site workspace")
    init.add_argument("--dir", default="mysite", help="workspace directory")
    init.set_defaults(func=cmd_init)

    serve = commands.add_parser("serve", help="run the guarded site server")
    serve.add_argument("--host")
    serve.add_argument("--port", type=int)
    serve.set_defaults(func=cmd_serve)

    check = commands.add_parser("check", help="scan site files without starting a server")
    check.set_defaults(func=cmd_check)

    pack = commands.add_parser("pack", help="build a distributable ZIP of this kit")
    pack.add_argument("--root", default=".", help="repository root")
    pack.add_argument("--out", default="siteguard-kit.zip", help="output ZIP path")
    pack.set_defaults(func=cmd_pack)

    ban = commands.add_parser("ban", help="add an IP to the blacklist")
    ban.add_argument("ip")
    ban.add_argument("--reason", default="manual ban")
    ban.add_argument("--minutes", type=int, default=0, help="0 = permanent")
    ban.set_defaults(func=cmd_ban)

    unban = commands.add_parser("unban", help="remove an IP from the blacklist")
    unban.add_argument("ip")
    unban.set_defaults(func=cmd_unban)

    stats = commands.add_parser("stats", help="show ban, moderation and audit counts")
    stats.set_defaults(func=cmd_stats)

    doctor = commands.add_parser("doctor", help="check configuration and deployment readiness")
    doctor.set_defaults(func=cmd_doctor)

    update = commands.add_parser("update-vpn-list", help="download a free public VPN CIDR list")
    update.add_argument("--url", help="override the CIDR list URL")
    update.add_argument("--out", help="output file (default: data/vpn.txt)")
    update.set_defaults(func=cmd_update_vpn_list)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args) or 0)
