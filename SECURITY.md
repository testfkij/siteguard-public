# Security policy

## Reporting a vulnerability

Please use GitHub's private vulnerability reporting for this repository
(`Security` → `Report a vulnerability`). Do not open a public issue for an
exploitable bug. Include reproduction steps and the affected version.

## Supported versions

Only the latest tagged release receives fixes.

## Threat model and limitations

SiteGuard is a local static-site server with defensive defaults. It is **not** a
complete security product:

- **No system is risk free.** Strict defaults reduce common attacks but cannot
  guarantee safety for arbitrary user content.
- **VPN/proxy detection is heuristic.** Local CIDR lists go stale; residential
  VPNs and mobile networks can be indistinguishable from ordinary clients.
- **The script blocker is markup filtering, not a sandbox.** It strips common
  executable HTML and serves a strict CSP, but you should still review imported
  content with `python -m siteguard check`.
- **Rate limits are per process.** Multiple workers each keep their own window;
  use an external limiter if you scale out.
- **The admin token is a bearer credential.** Keep it out of logs and browser
  storage, use a long random value, and terminate TLS in front of the app.
- **Bind locally by default.** The default host is `127.0.0.1`. If you expose the
  service, put it behind a trusted reverse proxy and set
  `trust_proxy_headers: true` only for that proxy.

## Safe-handling guarantees

- ZIP imports reject traversal, absolute paths, symlinks, encrypted entries and
  suspicious compression ratios.
- All SQL uses bound parameters.
- Admin authentication uses constant-time token comparison.
- File serving resolves paths and confirms they stay inside the site directory.
