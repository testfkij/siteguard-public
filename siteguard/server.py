"""FastAPI application: guarded site serving plus a small admin API."""

from __future__ import annotations

import hmac
import logging
import mimetypes
from pathlib import Path

from fastapi import Depends, FastAPI, HTTPException, Request, UploadFile
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse

from . import __version__
from .blocker import audit_site, sanitize
from .config import Config
from .db import Store
from .doctor import run_doctor
from .hardening import AdminGuard, prune_audit, prune_expired_bans, validate_config
from .moderation import Moderator
from .security import (
    RateLimiter,
    Verdict,
    classify,
    client_ip,
    load_cidrs,
    parse_ip,
    security_headers,
    suspicious_path,
)
from .storage import UnsafeArchive, import_zip

STATIC = Path(__file__).parent / "static"
LOG = logging.getLogger("siteguard")


def _json(status: int, body: dict, config: Config, admin: bool = False) -> JSONResponse:
    response = JSONResponse(body, status_code=status)
    for key, value in security_headers(config, admin=admin).items():
        response.headers[key] = value
    return response


def create_app(config: Config) -> FastAPI:
    site_dir, data_dir = config.paths()
    site_dir.mkdir(parents=True, exist_ok=True)
    data_dir.mkdir(parents=True, exist_ok=True)

    for problem in validate_config(config):
        LOG.warning("configuration problem: %s", problem)

    store = Store(data_dir / "siteguard.sqlite3")
    prune_audit(store, config.audit_retention_days)
    prune_expired_bans(store)

    limiter = RateLimiter(config.rate_limit_per_minute)
    admin_guard = AdminGuard(config.admin_max_failures, config.admin_lockout_minutes)
    moderator = Moderator(config)
    networks = load_cidrs(config)
    allowed = {item.lower() for item in config.allowed_extensions}

    app = FastAPI(title="SiteGuard", version=__version__, docs_url=None, redoc_url=None)

    def is_admin_route(path: str) -> bool:
        return path.startswith("/_siteguard/admin") or path.startswith("/_siteguard/api")

    def reject(ip: str, verdict: Verdict, event: str, admin: bool = False) -> JSONResponse:
        store.audit(ip, event, verdict.reason)
        store.add_hit(ip, verdict.reason, config.ban_after_hits, config.ban_minutes)
        return _json(verdict.status, {"error": verdict.reason, "blocked": True}, config, admin)

    @app.middleware("http")
    async def guard(request: Request, call_next):
        path = request.url.path
        admin_route = is_admin_route(path)
        ip = client_ip(request, config)

        if not path.startswith("/_siteguard/health"):
            if suspicious_path(path):
                return reject(ip, Verdict(False, "suspicious request path", 403), "path_blocked", admin_route)
            verdict = classify(ip, request.headers, config, networks)
            if not verdict.ok:
                return reject(ip, verdict, "request_blocked", admin_route)
            verdict = limiter.check(ip)
            if not verdict.ok:
                return reject(ip, verdict, "rate_limited", admin_route)

        response = await call_next(request)
        for key, value in security_headers(config, admin=admin_route).items():
            response.headers[key] = value
        return response

    def require_admin(request: Request) -> None:
        expected = config.admin_token
        if not expected:
            raise HTTPException(503, "admin API disabled: set SITEGUARD_ADMIN_TOKEN")
        ip = client_ip(request, config)
        if admin_guard.is_locked(ip):
            remaining = admin_guard.seconds_remaining(ip)
            store.audit(ip, "admin_locked", f"{remaining}s remaining")
            raise HTTPException(429, f"too many failed admin attempts; retry in {remaining}s")

        supplied = request.headers.get("x-siteguard-token", "")
        authorization = request.headers.get("authorization", "")
        if authorization.lower().startswith("bearer "):
            supplied = authorization[7:].strip()
        if not hmac.compare_digest(supplied, expected):
            locked = admin_guard.record_failure(ip)
            store.audit(ip, "admin_auth_failed", "locked" if locked else "invalid token")
            store.add_hit(ip, "invalid admin token", config.ban_after_hits, config.ban_minutes)
            if locked:
                raise HTTPException(429, "too many failed admin attempts")
            raise HTTPException(401, "invalid admin token")
        admin_guard.clear(ip)

    @app.get("/_siteguard/health")
    def health() -> dict:
        return {
            "status": "ok",
            "version": __version__,
            "counts": store.counts(),
            "vpn_ranges": len(networks),
        }

    @app.get("/_siteguard/admin", response_class=HTMLResponse)
    def admin_page() -> HTMLResponse:
        return HTMLResponse((STATIC / "admin.html").read_text(encoding="utf-8"))

    @app.get("/_siteguard/admin.js")
    def admin_js() -> FileResponse:
        return FileResponse(STATIC / "admin.js", media_type="application/javascript")

    @app.get("/_siteguard/admin.css")
    def admin_css() -> FileResponse:
        return FileResponse(STATIC / "admin.css", media_type="text/css")

    @app.get("/_siteguard/api/stats")
    def stats(_: None = Depends(require_admin)) -> dict:
        return store.counts()

    @app.get("/_siteguard/api/doctor")
    def doctor(_: None = Depends(require_admin)) -> list[dict]:
        return run_doctor(config)

    @app.get("/_siteguard/api/blacklist")
    def list_bans(_: None = Depends(require_admin)) -> list[dict]:
        return store.list_bans()

    @app.post("/_siteguard/api/blacklist")
    async def add_ban(payload: dict, _: None = Depends(require_admin)) -> dict:
        ip = str(payload.get("ip", "")).strip()
        if parse_ip(ip) is None:
            raise HTTPException(400, "invalid IP address")
        minutes = payload.get("minutes")
        duration = int(minutes) if minutes else None
        reason = str(payload.get("reason", "manual ban"))[:200]
        store.ban(ip, reason, duration)
        store.audit(ip, "manual_ban", reason)
        return {"ip": ip, "banned": True}

    @app.delete("/_siteguard/api/blacklist/{ip}")
    def remove_ban(ip: str, _: None = Depends(require_admin)) -> dict:
        return {"ip": ip, "removed": store.unban(ip)}

    @app.post("/_siteguard/api/moderation")
    async def moderate(payload: dict, _: None = Depends(require_admin)) -> dict:
        text = str(payload.get("text", ""))
        review = moderator.review(text)
        queued = None
        if review.verdict != "allow":
            queued = store.queue("api", ", ".join(review.reasons), review.redacted)
        return {**review.__dict__, "queued_id": queued}

    @app.get("/_siteguard/api/moderation")
    def list_moderation(status: str | None = None, _: None = Depends(require_admin)) -> list[dict]:
        return store.list_moderation(status)

    @app.post("/_siteguard/api/moderation/{item_id}/decide")
    def decide(item_id: int, payload: dict, _: None = Depends(require_admin)) -> dict:
        decision = str(payload.get("decision", ""))
        if decision not in ("approve", "reject"):
            raise HTTPException(400, "decision must be approve or reject")
        if not store.decide(item_id, decision, str(payload.get("note", ""))):
            raise HTTPException(404, "no pending moderation item with that id")
        return {"id": item_id, "status": decision}

    @app.get("/_siteguard/api/audit")
    def audit(limit: int = 100, _: None = Depends(require_admin)) -> list[dict]:
        return store.list_audit(limit)

    @app.post("/_siteguard/api/scan")
    def scan(_: None = Depends(require_admin)) -> dict:
        findings = audit_site(site_dir, config)
        return {"files": len(findings), "findings": findings}

    @app.post("/_siteguard/api/import")
    async def upload(file: UploadFile, _: None = Depends(require_admin)) -> dict:
        payload = await file.read(config.max_upload_bytes + 1)
        try:
            written = import_zip(payload, config, site_dir)
        except UnsafeArchive as exc:
            raise HTTPException(400, str(exc)) from exc
        store.audit("admin", "zip_imported", f"{len(written)} files")
        return {"imported": written, "scan": audit_site(site_dir, config)}

    @app.get("/{requested_path:path}")
    def serve_site(requested_path: str):
        relative = Path(requested_path or "index.html")
        if relative.is_absolute() or ".." in relative.parts:
            raise HTTPException(404, "not found")
        target = (site_dir / relative).resolve()
        if site_dir not in target.parents or not target.is_file():
            raise HTTPException(404, "not found")
        if relative.suffix.lower() not in allowed:
            raise HTTPException(403, "file type not allowed")
        if relative.suffix.lower() in (".html", ".htm"):
            text = target.read_text(encoding="utf-8", errors="replace")
            result = sanitize(text)
            if result.findings:
                store.audit("site", "script_blocked", f"{relative}: {len(result.findings)}")
            return HTMLResponse(result.html)
        media_type = mimetypes.guess_type(str(target))[0] or "application/octet-stream"
        return FileResponse(target, media_type=media_type)

    return app
