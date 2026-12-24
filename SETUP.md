# Setup guide

Step-by-step installation for SiteGuard 0.2.0.

## Requirements

- Python 3.11 or newer
- `pip`
- ~50 MB free disk space

No account, database server or paid API is needed. Everything is stored locally in
the workspace directory.

## 1. Get the kit

Download `siteguard-kit.zip` from the
[latest release](https://github.com/testfkij/siteguard-public/releases/latest),
or download the repository ZIP from GitHub (`Code` → `Download ZIP`).

```sh
unzip siteguard-kit.zip
cd siteguard-kit   # or the extracted folder name
```

## 2. Install dependencies

Using a virtual environment is recommended:

```sh
python3 -m venv .venv
```

Activate it:

| Platform | Command |
| --- | --- |
| Linux / macOS | `. .venv/bin/activate` |
| Windows (PowerShell) | `.venv\Scripts\Activate.ps1` |
| Termux / Android | `source .venv/bin/activate` |

Then install:

```sh
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

For development (tests):

```sh
python -m pip install -e ".[dev]"
```

## 3. Create a workspace

```sh
python -m siteguard init --dir mysite
cd mysite
```

This creates:

```text
mysite/
├── config.json     settings (edit this)
├── site/           your published files (index.html, style.css, ...)
└── data/           SQLite bans, moderation queue, audit log, vpn.txt
```

A starter `site/index.html` and `site/style.css` are included.

## 4. Set an admin token

The admin API is disabled until a token exists in the environment. Generate a strong one:

```sh
# Linux / macOS / Termux
export SITEGUARD_ADMIN_TOKEN="$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')"
```

```powershell
# Windows PowerShell
$env:SITEGUARD_ADMIN_TOKEN = python -c "import secrets; print(secrets.token_urlsafe(32))"
```

Save this token somewhere safe — it is a bearer credential for the admin panel.
To make it persistent across shells, add the `export` line to your `~/.bashrc` or
systemd unit (never commit it to git).

## 5. Run a pre-flight check

```sh
python -m siteguard doctor
```

This reports Python version, config validity, token strength, bind address, VPN
range count, directory writability and database status. `WARN` entries are
advisories; `FAIL` entries stop a clean startup and should be fixed first.

## 6. Start the server

```sh
python -m siteguard serve
```

- Site: http://127.0.0.1:8000/
- Admin: http://127.0.0.1:8000/_siteguard/admin (paste your token to unlock)

To bind another address or port:

```sh
python -m siteguard serve --host 127.0.0.1 --port 8080
```

## 7. Add your site

Either copy files into `mysite/site/` or upload a ZIP from the admin panel
(**Import a site ZIP**). Imports reject path traversal, symlinks, encrypted
members, hidden files and disallowed file types.

Check imported content before publishing:

```sh
python -m siteguard check
```

Exit code `0` means no findings; `1` means something the script blocker would
remove.

## 8. Enable anti-VPN ranges (optional, free)

```sh
python -m siteguard update-vpn-list
```

This writes `data/vpn.txt`, loaded on the next start. You can also add CIDRs to
`vpn_cidrs` in `config.json` or list other local CIDR files in `vpn_cidr_files`.

## 9. Running as a service (Linux)

Example systemd unit at `/etc/systemd/system/siteguard.service`:

```ini
[Unit]
Description=SiteGuard static site
After=network.target

[Service]
Type=simple
WorkingDirectory=/opt/siteguard/mysite
Environment=SITEGUARD_ADMIN_TOKEN=REPLACE_WITH_A_LONG_RANDOM_SECRET
ExecStart=/opt/siteguard/.venv/bin/python -m siteguard serve --host 127.0.0.1 --port 8000
Restart=on-failure
User=www-data
Group=www-data
NoNewPrivileges=true
ProtectSystem=strict
ReadWritePaths=/opt/siteguard/mysite

[Install]
WantedBy=multi-user.target
```

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now siteguard
sudo systemctl status siteguard
```

Restrict file permissions so only the service user can read the token and `data/`.

## 10. HTTPS reverse proxy (recommended for public sites)

SiteGuard serves plain HTTP by default and has no built-in TLS. Put Nginx,
Caddy or a similar proxy in front:

```nginx
server {
    listen 443 ssl http2;
    server_name example.com;

    ssl_certificate     /etc/letsencrypt/live/example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/example.com/privkey.pem;

    location / {
        proxy_pass http://127.0.0.1:8000;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        # Only enable this after confirming traffic reaches SiteGuard solely via this proxy:
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    }
}
```

Then in `config.json` set:

```json
{
  "trust_proxy_headers": true,
  "block_proxy_headers": false,
  "strict_transport_security": true
}
```

Only enable `strict_transport_security` once HTTPS is working — HSTS makes
browsers refuse plain HTTP for the domain.

## 11. Upgrading

1. Download the new release ZIP.
2. Keep your `mysite/` workspace (`config.json`, `site/`, `data/`).
3. Replace the `siteguard/` package folder and root docs/requirements.
4. Reinstall dependencies if `requirements.txt` changed.
5. Run `python -m siteguard doctor` and `python -m pytest -q`.

## Troubleshooting

| Symptom | Cause / fix |
| --- | --- |
| Admin API returns `503` | `SITEGUARD_ADMIN_TOKEN` is not set in the server's environment. |
| Admin returns `401` / `429` | Wrong token; repeated failures trigger a lockout. Wait `admin_lockout_minutes` or restart. |
| Every request returns `403` with "proxy forwarding headers" | A proxy is adding `X-Forwarded-For`; set `trust_proxy_headers: true` and `block_proxy_headers: false` behind a trusted proxy. |
| Pages load without CSS | Check that `<link rel="stylesheet" href="/style.css">` points to a same-origin file and `style.css` exists in `site/`. |
| `pip install` fails on Python < 3.11 | Upgrade Python; 3.11+ is required. |
| `doctor` reports data directory not writable | Fix ownership/permissions on `mysite/data`. |

See [README.md](README.md) for features and [SECURITY.md](SECURITY.md) for the
threat model.
