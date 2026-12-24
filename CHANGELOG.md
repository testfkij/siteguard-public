# Changelog

All notable changes are documented here.

## 0.2.0

- Added `SETUP.md` with step-by-step install, systemd, HTTPS proxy and troubleshooting guides.
- Added `python -m siteguard doctor` and `/_siteguard/api/doctor` pre-flight checks, plus a "Run doctor" button in the admin UI.
- Added admin token brute-force lockout (`admin_max_failures`, `admin_lockout_minutes`).
- Added config validation on startup, HSTS option (`strict_transport_security`), additional security headers and `no-store` on all admin API responses.
- Added audit retention pruning and expired-ban cleanup on startup.
- Moderation now supports configurable regex `blocked_patterns` and excessive-link detection.
- Script blocker now removes inline `<style>`, `<noscript>`, frames and marquee elements and detects script-creation patterns.
- ZIP import now rejects hidden files, duplicate/case-conflicting names, enforces `max_total_extracted_bytes` during extraction and rolls back partial imports.
- Expanded `SECURITY.md` with a threat model, limitations and deployment checklist.
- Added a release workflow that builds and attaches `siteguard-kit.zip` on version tags.

## 0.1.0

- Initial downloadable kit: FastAPI server, strict CSP and HTML script blocker.
- Anti-VPN CIDR/header screening and optional free public list updater.
- Automatic IP blacklist, rate limiting and local audit log.
- Rule-based moderation with a review queue and redaction.
- Safe ZIP site importer and `siteguard check`.
- Token-protected admin dashboard and API.
