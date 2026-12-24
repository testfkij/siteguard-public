# Security policy

## Supported versions

| Version | Supported |
| --- | --- |
| 0.2.x | Yes |
| 0.1.x | Security fixes only |

Only the latest tagged release receives active fixes. Upgrade to 0.2.0 for the
admin lockout, config validation, audit pruning, stricter import checks and doctor
command.

## Reporting a vulnerability

Use GitHub's private vulnerability reporting for this repository
(`Security` → `Report a vulnerability`). Do not open a public issue for an
exploitable bug. Please include:

- affected version and Python version
- reproduction steps or a minimal proof of concept
- expected vs actual behaviour
- any suggested mitigation

You should receive an acknowledgement within a few days.

## Threat model

SiteGuard is a local static-site server with defensive defaults for people who
want to publish their own static pages without a hosted platform. It is **not** a
WAF, an antivirus, or a complete security product.

### What it protects against

- Accidental or malicious active content in imported HTML (script tags, inline
  handlers, iframes, forms, `javascript:` URLs) via markup filtering and CSP.
- Path traversal, symlinks, encrypted entries, hidden files and decompression
  bombs in uploaded ZIP archives.
- Untrusted proxy headers being used to spoof a client IP.
- Basic IP-reputation blocking via CIDR feeds and auto-blacklisting of suspicious hits.
- Brute-force guessing of the admin token via lockout.
- Unbounded local audit growth via retention pruning.
- Common automated scanners via user-agent screening and rate limiting.

### Known limitations

- **No system is risk free.** Strict defaults reduce common risks but cannot
  guarantee safety for arbitrary user content.
- **VPN/proxy detection is heuristic.** Local CIDR lists go stale; residential
  VPNs and mobile networks can be indistinguishable from ordinary clients.
- **The script blocker is markup filtering, not a sandbox.** It strips common
  executable HTML and serves a strict CSP, but you should still review imported
  content with `python -m siteguard check`.
- **Rate limits and admin lockouts are per process.** Multiple workers each keep
  their own counters; use an external limiter if you scale out.
- **The admin token is a bearer credential.** Keep it out of logs, shell history
  and browser storage, use a long random value, and terminate TLS in front of the app.
- **TLS is not built in.** Bind locally by default (`127.0.0.1`) and use a
  reverse proxy for HTTPS. Enable `strict_transport_security` only after HTTPS works.
- **Regex moderation rules are operator-supplied.** Invalid regexes are reported by
  `doctor`; avoid pathological patterns that backtrack heavily.

## Deployment checklist

1. Generate a random token (32+ bytes) and keep it in the environment, never in git.
2. Run `python -m siteguard doctor` and resolve every `FAIL`.
3. Refresh the free CIDR list with `python -m siteguard update-vpn-list`.
4. Run `python -m siteguard check` on your site files.
5. Bind to `127.0.0.1` and serve the public site through an HTTPS reverse proxy.
6. Only set `trust_proxy_headers: true` when the proxy is the sole path to the app.
7. Restrict OS permissions on `data/` and the admin token; keep backups of SQLite data.
8. Monitor `/_siteguard/api/audit` and review flagged items in the moderation queue.

See [SETUP.md](SETUP.md) for concrete systemd and Nginx examples.

## Safe-handling guarantees

- ZIP imports reject traversal, absolute paths, symlinks, hidden/duplicate names,
  encrypted entries and suspicious compression ratios, and roll back partial writes.
- All SQL uses bound parameters.
- Admin authentication uses constant-time token comparison and lockout.
- File serving resolves paths and confirms they stay inside the site directory.
