"""Small SQLite store for bans, moderation decisions and the audit log."""

from __future__ import annotations

import sqlite3
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

SCHEMA = """
CREATE TABLE IF NOT EXISTS blacklist (
    ip         TEXT PRIMARY KEY,
    reason     TEXT NOT NULL,
    hits       INTEGER NOT NULL DEFAULT 1,
    created_at REAL NOT NULL,
    expires_at REAL
);
CREATE TABLE IF NOT EXISTS audit (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    ts         REAL NOT NULL,
    ip         TEXT NOT NULL,
    event      TEXT NOT NULL,
    detail     TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS moderation (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    ts          REAL NOT NULL,
    source      TEXT NOT NULL,
    reason      TEXT NOT NULL,
    content     TEXT NOT NULL,
    status      TEXT NOT NULL DEFAULT 'pending',
    decision    TEXT NOT NULL DEFAULT '',
    note        TEXT NOT NULL DEFAULT '',
    decided_at  REAL
);
CREATE INDEX IF NOT EXISTS audit_ts ON audit(ts DESC);
CREATE INDEX IF NOT EXISTS moderation_status ON moderation(status);
"""


class Store:
    """Every query is parameterised; no user text is ever interpolated into SQL."""

    def __init__(self, db_path: str | Path):
        path = Path(db_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        self.path = str(path)
        with self.connect() as conn:
            conn.executescript(SCHEMA)

    @contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self.path, timeout=10)
        conn.row_factory = sqlite3.Row
        try:
            yield conn
            conn.commit()
        finally:
            conn.close()

    def is_blocked(self, ip: str) -> bool:
        now = time.time()
        with self.connect() as conn:
            row = conn.execute("SELECT expires_at FROM blacklist WHERE ip = ?", (ip,)).fetchone()
            if row is None:
                return False
            if row["expires_at"] is not None and row["expires_at"] < now:
                conn.execute("DELETE FROM blacklist WHERE ip = ?", (ip,))
                return False
            return True

    def add_hit(self, ip: str, reason: str, threshold: int, ban_minutes: int) -> bool:
        """Record one suspicious hit. Returns True when this hit caused a ban."""
        now = time.time()
        expires = now + ban_minutes * 60 if threshold <= 1 else None
        with self.connect() as conn:
            row = conn.execute(
                "SELECT hits FROM blacklist WHERE ip = ?", (ip,)
            ).fetchone()
            if row is None:
                hits = 1
                conn.execute(
                    "INSERT INTO blacklist (ip, reason, hits, created_at, expires_at) "
                    "VALUES (?, ?, ?, ?, ?)",
                    (ip, reason, hits, now, expires),
                )
            else:
                hits = int(row["hits"]) + 1
                conn.execute(
                    "UPDATE blacklist SET hits = ?, reason = ? WHERE ip = ?",
                    (hits, reason, ip),
                )
        if hits >= threshold:
            self.ban(ip, reason, ban_minutes)
            return True
        return False

    def ban(self, ip: str, reason: str, minutes: int | None = None) -> None:
        now = time.time()
        expires = now + minutes * 60 if minutes else None
        with self.connect() as conn:
            conn.execute(
                "INSERT INTO blacklist (ip, reason, hits, created_at, expires_at) "
                "VALUES (?, ?, ?, ?, ?) "
                "ON CONFLICT(ip) DO UPDATE SET reason = excluded.reason, "
                "expires_at = excluded.expires_at",
                (ip, reason, max(1, self._hits(conn, ip)), now, expires),
            )

    @staticmethod
    def _hits(conn: sqlite3.Connection, ip: str) -> int:
        row = conn.execute("SELECT hits FROM blacklist WHERE ip = ?", (ip,)).fetchone()
        return int(row["hits"]) if row else 1

    def unban(self, ip: str) -> bool:
        with self.connect() as conn:
            cursor = conn.execute("DELETE FROM blacklist WHERE ip = ?", (ip,))
            return cursor.rowcount > 0

    def list_bans(self) -> list[dict]:
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT ip, reason, hits, created_at, expires_at "
                "FROM blacklist ORDER BY created_at DESC"
            ).fetchall()
        return [dict(row) for row in rows]

    def audit(self, ip: str, event: str, detail: str = "") -> None:
        with self.connect() as conn:
            conn.execute(
                "INSERT INTO audit (ts, ip, event, detail) VALUES (?, ?, ?, ?)",
                (time.time(), ip, event, detail[:500]),
            )

    def list_audit(self, limit: int = 100) -> list[dict]:
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT ts, ip, event, detail FROM audit ORDER BY id DESC LIMIT ?",
                (max(1, min(int(limit), 500)),),
            ).fetchall()
        return [dict(row) for row in rows]

    def queue(self, source: str, reason: str, content: str) -> int:
        with self.connect() as conn:
            cursor = conn.execute(
                "INSERT INTO moderation (ts, source, reason, content) VALUES (?, ?, ?, ?)",
                (time.time(), source, reason, content[:20_000]),
            )
            return int(cursor.lastrowid)

    def list_moderation(self, status: str | None = None) -> list[dict]:
        with self.connect() as conn:
            if status:
                rows = conn.execute(
                    "SELECT * FROM moderation WHERE status = ? ORDER BY id DESC",
                    (status,),
                ).fetchall()
            else:
                rows = conn.execute("SELECT * FROM moderation ORDER BY id DESC").fetchall()
        return [dict(row) for row in rows]

    def decide(self, item_id: int, decision: str, note: str = "") -> bool:
        with self.connect() as conn:
            cursor = conn.execute(
                "UPDATE moderation SET status = ?, decision = ?, note = ?, decided_at = ? "
                "WHERE id = ? AND status = 'pending'",
                (decision, decision, note[:500], time.time(), int(item_id)),
            )
            return cursor.rowcount > 0

    def counts(self) -> dict:
        with self.connect() as conn:
            bans = conn.execute("SELECT COUNT(*) FROM blacklist").fetchone()[0]
            pending = conn.execute(
                "SELECT COUNT(*) FROM moderation WHERE status = 'pending'"
            ).fetchone()[0]
            events = conn.execute("SELECT COUNT(*) FROM audit").fetchone()[0]
        return {"bans": bans, "pending_moderation": pending, "audit_events": events}
