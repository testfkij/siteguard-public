# SiteGuard

A small, downloadable site kit for publishing a static site with defensive defaults.
Download the ZIP, run it with Python, and get a site with anti-VPN screening, automatic
blacklisting, content moderation and an automatic script blocker.

No account, no subscription, no data sent anywhere by default: it runs on your machine.

> No service can be literally "risk free". SiteGuard reduces common risks with strict
> defaults and local data. Read [SECURITY.md](SECURITY.md) before exposing it publicly.

## Documentation

- [SETUP.md](SETUP.md) — full installation, service, HTTPS proxy and troubleshooting guide
- [SECURITY.md](SECURITY.md) — threat model, limitations and reporting
- [CHANGELOG.md](CHANGELOG.md) — release history
- [CONTRIBUTING.md](CONTRIBUTING.md) — development guidelines
- [LICENSE](LICENSE) — MIT

## Features

| Feature | What it does |
| --- | --- |
| Anti-VPN / proxy screening | Blocks configured VPN/proxy CIDR ranges, untrusted forwarding headers and known scanner user agents. Optional free public CIDR list updater. |
| Automatic blacklist | Suspicious requests accumulate hits and are auto-banned; bans and expiry are stored in SQLite. Manual ban/unban and expired-ban pruning too. |
| Advanced moderation | Keyword, link-domain and regex pattern blocks, PII detection with redaction, spam heuristics and an approve/reject review queue. |
| Automatic script blocker | Removes `<script>`, inline styles, iframes, forms, `on*` handlers, `javascript:` URLs and risky attributes from every HTML page. |
| Secure headers | Strict CSP (`script-src 'none'` for public pages), `nosniff`, frame denial, referrer/permissions policies and optional HSTS. |
| Safe ZIP import | Rejects traversal, absolute paths, symlinks, encrypted members, hidden/duplicate files, oversized files and archive-bomb ratios; rolls back on failure. |
| Rate limiting & admin lockout | Sliding-window per-client limit plus lockout after repeated wrong admin tokens. |
| Audit log | Blocked requests, bans, failed logins, imports and blocked scripts are recorded locally and pruned by retention policy. |
| Admin panel | Token-protected dashboard at `/_siteguard/admin` for bans, moderation, scans, imports and `doctor` checks. |
| Site checks | `python -m siteguard check` audits files; `python -m siteguard doctor` validates the installation. |

## Quickstart

1. Download `siteguard-kit.zip` from the
   [latest release](https://github.com/testfkij/siteguard-public/releases/latest),
   or use `Code` → `Download ZIP` and unzip it.
2. Install the dependencies:

   ```sh
   python -m pip install -r requirements.txt
   ```

3. Create a workspace and set an admin token:

   ```sh
   python -m siteguard init --dir mysite
   cd mysite
   export SITEGUARD_ADMIN_TOKEN="$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')"
   ```

4. Check the installation and start the server:

   ```sh
   python -m siteguard doctor
   python -m siteguard serve
   ```

5. Open `http://127.0.0.1:8000/` for the site and
   `http://127.0.0.1:8000/_siteguard/admin` for the dashboard. Paste the token into
   the admin page to unlock it.

Put your HTML/CSS/images in `mysite/site/`, or import a ZIP from the dashboard.
A starter page is created for you. See [SETUP.md](SETUP.md) for Windows, Termux,
systemd and HTTPS reverse-proxy setup, and
[examples/config.json](examples/config.json) for every setting.

## Anti-VPN setup

The default list is empty, so nothing is blocked by identity alone. To use a free
public list:

```sh
python -m siteguard update-vpn-list
```

That writes `data/vpn.txt`, which is loaded on the next start. You can also add
CIDRs directly to `vpn_cidrs` in `config.json`, or point `vpn_cidr_files` at your
own local lists. Header-based proxy detection is on by default; set
`trust_proxy_headers` to `true` and `block_proxy_headers` to `false` only when the
app is exclusively behind a proxy you control.

VPN detection is heuristic. IP lists go stale and residential VPN traffic can look
ordinary. Treat this as one layer, not a guarantee.

## CLI reference

```text
python -m siteguard init --dir mysite     create a site workspace
python -m siteguard doctor                validate config, paths and security posture
python -m siteguard serve                 run the guarded server
python -m siteguard check                 audit site files (exit 1 if findings)
python -m siteguard pack --out kit.zip    build a distributable ZIP of this kit
python -m siteguard ban IP --reason why   add a blacklist entry
python -m siteguard unban IP              remove a blacklist entry
python -m siteguard stats                 show ban/moderation/audit counts
python -m siteguard update-vpn-list       refresh local VPN CIDRs
```

Pass `--config path/to/config.json` before the command to use another config file.

## Admin API

All admin routes require `X-SiteGuard-Token: <token>` (or `Authorization: Bearer <token>`).
The token comes from the environment variable named in `admin_token_env`. Repeated
wrong tokens lock out the peer for `admin_lockout_minutes`.

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/_siteguard/health` | status, version, counts (public) |
| GET | `/_siteguard/admin` | dashboard (public page, token needed to use it) |
| GET | `/_siteguard/api/stats` | counters |
| GET | `/_siteguard/api/doctor` | pre-flight check results |
| GET / POST | `/_siteguard/api/blacklist` | list / add bans |
| DELETE | `/_siteguard/api/blacklist/{ip}` | remove a ban |
| GET / POST | `/_siteguard/api/moderation` | review queue / review text |
| POST | `/_siteguard/api/moderation/{id}/decide` | approve or reject a queued item |
| GET | `/_siteguard/api/audit` | recent events |
| POST | `/_siteguard/api/scan` | scan site files for scripts |
| POST | `/_siteguard/api/import` | upload a ZIP (`multipart/form-data`, field `file`) |

## Configuration highlights

| Setting | Default | Meaning |
| --- | --- | --- |
| `host` / `port` | `127.0.0.1` / `8000` | bind address and port |
| `site_dir` / `data_dir` | `site` / `data` | site files and local SQLite data |
| `rate_limit_per_minute` | `60` | sliding-window limit per client |
| `admin_max_failures` / `admin_lockout_minutes` | `5` / `15` | admin token brute-force lockout |
| `strict_transport_security` | `false` | HSTS; enable only behind HTTPS |
| `audit_retention_days` | `90` | prune older audit rows (`0` disables) |
| `ban_after_hits` / `ban_minutes` | `10` / `60` | auto-ban threshold and duration |
| `blocked_keywords` / `blocked_domains` / `blocked_patterns` | see example | moderation rules (patterns are regexes) |
| `allowed_extensions` | HTML, CSS, images, fonts, TXT, JSON | served/imported file types |
| `max_upload_bytes` / `max_zip_members` | `5 MB` / `500` | ZIP import limits |
| `max_total_extracted_bytes` / `disallow_hidden_files` | `40 MB` / `true` | extra import safety |
| `trust_proxy_headers` | `false` | trust `X-Forwarded-For` only behind your proxy |

## Development

```sh
python -m pip install -e ".[dev]"
python -m pytest -q
python -m siteguard doctor
```

The suite covers the sanitiser, screening heuristics, rate limiter, hardening,
moderation, ZIP import safety, CLI and the HTTP layer.

## License

MIT — see [LICENSE](LICENSE).
