"""Minimal SQLite persistent scan history repository for PhishGuard X.

Stores ONLY redacted URLs, keyed HMAC URL fingerprints, sanitized scan metadata,
report JSON, and insights JSON. Never writes raw submitted URLs containing query
tokens or userinfo credentials to disk.
"""

from __future__ import annotations

import json
import logging
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

SCHEMA_VERSION = 1
DEFAULT_SCAN_HISTORY_DB = Path(__file__).resolve().parent / "data" / "scan_history.sqlite3"
DEFAULT_MAX_PERSISTENT_SCANS = 2000

_MIGRATIONS: list[tuple[int, str]] = [
    (
        1,
        """
        CREATE TABLE IF NOT EXISTS schema_migrations (
            version INTEGER PRIMARY KEY,
            applied_at REAL NOT NULL
        );

        CREATE TABLE IF NOT EXISTS scans (
            scan_id TEXT PRIMARY KEY,
            url TEXT NOT NULL,
            canonical_url TEXT NOT NULL,
            url_fingerprint TEXT NOT NULL,
            fingerprint_key_id TEXT NOT NULL DEFAULT '',
            registrable_domain TEXT NOT NULL DEFAULT '',
            use_browser INTEGER NOT NULL DEFAULT 0,
            scan_mode TEXT NOT NULL DEFAULT 'standard',
            status TEXT NOT NULL,
            partial INTEGER NOT NULL DEFAULT 0,
            is_rescan INTEGER NOT NULL DEFAULT 0,
            previous_scan_id TEXT,
            current_stage TEXT NOT NULL DEFAULT 'validation',
            stages_json TEXT NOT NULL DEFAULT '[]',
            verdict_title TEXT NOT NULL DEFAULT '',
            verdict_badge TEXT NOT NULL DEFAULT '',
            verdict_tone TEXT NOT NULL DEFAULT 'incomplete',
            assessment_level TEXT NOT NULL DEFAULT '',
            ml_probability_pct REAL,
            risk_band TEXT NOT NULL DEFAULT '',
            browser_status TEXT NOT NULL DEFAULT 'unknown',
            error_code TEXT,
            error_message TEXT,
            report_json TEXT,
            insights_json TEXT,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            completed_at TEXT,
            created_epoch REAL NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_scans_fingerprint_created
            ON scans (url_fingerprint, created_epoch DESC);

        CREATE INDEX IF NOT EXISTS idx_scans_created_desc
            ON scans (created_epoch DESC);
        """,
    ),
]


class ScanHistoryStore:
    """Thread-safe SQLite store for redacted scan status, reports, and insights."""

    def __init__(
        self,
        db_path: Path | str = DEFAULT_SCAN_HISTORY_DB,
        *,
        max_rows: int = DEFAULT_MAX_PERSISTENT_SCANS,
    ) -> None:
        self._is_memory = str(db_path) == ":memory:"
        self.db_path: str | Path = ":memory:" if self._is_memory else Path(db_path)
        self._max_rows = max(10, int(max_rows))
        self._lock = threading.Lock()
        self._shared_mem_conn: sqlite3.Connection | None = None

        if not self._is_memory:
            Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        self._initialize_schema()

    @property
    def is_persistent_file(self) -> bool:
        return not self._is_memory

    def _connect(self) -> sqlite3.Connection:
        if self._is_memory:
            if self._shared_mem_conn is None:
                self._shared_mem_conn = sqlite3.connect(":memory:", check_same_thread=False)
                self._shared_mem_conn.row_factory = sqlite3.Row
            return self._shared_mem_conn
        conn = sqlite3.connect(str(self.db_path), timeout=10.0, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        return conn

    def _close_conn(self, conn: sqlite3.Connection) -> None:
        if not self._is_memory:
            conn.close()

    def close(self) -> None:
        with self._lock:
            if self._shared_mem_conn is not None:
                try:
                    self._shared_mem_conn.close()
                except Exception:
                    pass
                self._shared_mem_conn = None

    def _initialize_schema(self) -> None:
        with self._lock:
            conn = self._connect()
            try:
                cur_ver = int(conn.execute("PRAGMA user_version;").fetchone()[0])
                for version, ddl in _MIGRATIONS:
                    if cur_ver < version:
                        conn.executescript(ddl)
                        conn.execute(
                            "INSERT OR IGNORE INTO schema_migrations(version, applied_at) VALUES (?, ?);",
                            (version, time.time()),
                        )
                        conn.execute(f"PRAGMA user_version = {version};")
                conn.commit()
            finally:
                self._close_conn(conn)

    def save_scan(self, record: dict[str, Any]) -> None:
        """Upsert one scan snapshot using strictly redacted URLs and JSON payloads."""
        report_obj = record.get("report")
        insights_obj = record.get("insights")
        verdict = (report_obj or {}).get("verdict") or {}
        ml = (report_obj or {}).get("ml") or {}
        browser = (report_obj or {}).get("browser") or {}
        target = (report_obj or {}).get("target") or {}

        stages_json = json.dumps(record.get("stages") or [], ensure_ascii=False)
        report_json = json.dumps(report_obj, ensure_ascii=False) if report_obj is not None else None
        insights_json = json.dumps(insights_obj, ensure_ascii=False) if insights_obj is not None else None

        with self._lock:
            conn = self._connect()
            try:
                conn.execute(
                    """
                    INSERT INTO scans (
                        scan_id, url, canonical_url, url_fingerprint, fingerprint_key_id,
                        registrable_domain, use_browser, scan_mode, status, partial,
                        is_rescan, previous_scan_id, current_stage, stages_json,
                        verdict_title, verdict_badge, verdict_tone, assessment_level,
                        ml_probability_pct, risk_band, browser_status,
                        error_code, error_message, report_json, insights_json,
                        created_at, updated_at, completed_at, created_epoch
                    ) VALUES (
                        ?, ?, ?, ?, ?,
                        ?, ?, ?, ?, ?,
                        ?, ?, ?, ?,
                        ?, ?, ?, ?,
                        ?, ?, ?,
                        ?, ?, ?, ?,
                        ?, ?, ?, ?
                    )
                    ON CONFLICT(scan_id) DO UPDATE SET
                        status = excluded.status,
                        partial = excluded.partial,
                        current_stage = excluded.current_stage,
                        stages_json = excluded.stages_json,
                        verdict_title = excluded.verdict_title,
                        verdict_badge = excluded.verdict_badge,
                        verdict_tone = excluded.verdict_tone,
                        assessment_level = excluded.assessment_level,
                        ml_probability_pct = excluded.ml_probability_pct,
                        risk_band = excluded.risk_band,
                        browser_status = excluded.browser_status,
                        error_code = excluded.error_code,
                        error_message = excluded.error_message,
                        report_json = excluded.report_json,
                        insights_json = excluded.insights_json,
                        updated_at = excluded.updated_at,
                        completed_at = excluded.completed_at;
                    """,
                    (
                        str(record["scan_id"]),
                        str(record["url"]),
                        str(record.get("canonical_url") or record["url"]),
                        str(record.get("url_fingerprint") or ""),
                        str(record.get("fingerprint_key_id") or ""),
                        str(target.get("registrable_domain") or record.get("registrable_domain") or ""),
                        1 if record.get("use_browser") else 0,
                        "deep_inspection" if record.get("use_browser") else "standard",
                        str(record["status"]),
                        1 if record.get("partial") else 0,
                        1 if record.get("is_rescan") else 0,
                        record.get("previous_scan_id"),
                        str(record.get("current_stage") or "validation"),
                        stages_json,
                        str(verdict.get("title") or record["status"]),
                        str(verdict.get("badge") or record["status"]),
                        str(verdict.get("tone") or "incomplete"),
                        str(verdict.get("assessment_level") or ""),
                        ml.get("phishing_probability_pct"),
                        str(ml.get("risk_band") or ""),
                        str(
                            browser.get(
                                "status",
                                "not_requested" if not record.get("use_browser") else "unknown",
                            )
                        ),
                        record.get("error_code"),
                        record.get("error_message"),
                        report_json,
                        insights_json,
                        str(record["created_at"]),
                        str(record["updated_at"]),
                        record.get("completed_at"),
                        float(record.get("created_epoch") or time.time()),
                    ),
                )
                # Keep table size safely bounded
                conn.execute(
                    """
                    DELETE FROM scans WHERE scan_id IN (
                        SELECT scan_id FROM scans ORDER BY created_epoch DESC, rowid DESC LIMIT -1 OFFSET ?
                    );
                    """,
                    (self._max_rows,),
                )
                conn.commit()
            finally:
                self._close_conn(conn)

    @staticmethod
    def _row_to_record(row: sqlite3.Row) -> dict[str, Any]:
        def _safe_json(text: str | None, fallback: Any) -> Any:
            if not text:
                return fallback
            try:
                return json.loads(text)
            except json.JSONDecodeError:
                return fallback

        return {
            "scan_id": row["scan_id"],
            "url": row["url"],
            "canonical_url": row["canonical_url"],
            "url_fingerprint": row["url_fingerprint"],
            "fingerprint_key_id": row["fingerprint_key_id"],
            "registrable_domain": row["registrable_domain"],
            "use_browser": bool(row["use_browser"]),
            "scan_mode": row["scan_mode"],
            "status": row["status"],
            "partial": bool(row["partial"]),
            "is_rescan": bool(row["is_rescan"]),
            "previous_scan_id": row["previous_scan_id"],
            "current_stage": row["current_stage"],
            "stages": _safe_json(row["stages_json"], []),
            "verdict_title": row["verdict_title"],
            "verdict_badge": row["verdict_badge"],
            "verdict_tone": row["verdict_tone"],
            "assessment_level": row["assessment_level"],
            "ml_probability_pct": row["ml_probability_pct"],
            "risk_band": row["risk_band"],
            "browser_status": row["browser_status"],
            "error_code": row["error_code"],
            "error_message": row["error_message"],
            "report": _safe_json(row["report_json"], None),
            "insights": _safe_json(row["insights_json"], None),
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
            "completed_at": row["completed_at"],
            "created_epoch": float(row["created_epoch"]),
        }

    def get_scan(self, scan_id: str) -> dict[str, Any] | None:
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute(
                    "SELECT * FROM scans WHERE scan_id = ? LIMIT 1;",
                    (scan_id,),
                ).fetchone()
                return self._row_to_record(row) if row is not None else None
            finally:
                self._close_conn(conn)

    def find_by_fingerprints(self, fingerprints: list[str], *, limit: int = 25) -> list[dict[str, Any]]:
        clean_fps = [fp for fp in fingerprints if fp]
        if not clean_fps:
            return []
        placeholders = ",".join("?" for _ in clean_fps)
        with self._lock:
            conn = self._connect()
            try:
                rows = conn.execute(
                    f"""
                    SELECT * FROM scans
                    WHERE url_fingerprint IN ({placeholders})
                    ORDER BY created_epoch DESC, rowid DESC
                    LIMIT ?;
                    """,
                    (*clean_fps, max(1, int(limit))),
                ).fetchall()
                return [self._row_to_record(r) for r in rows]
            finally:
                self._close_conn(conn)

    def list_scans(self, *, limit: int = 200) -> list[dict[str, Any]]:
        with self._lock:
            conn = self._connect()
            try:
                rows = conn.execute(
                    """
                    SELECT * FROM scans
                    ORDER BY created_epoch DESC, rowid DESC
                    LIMIT ?;
                    """,
                    (max(1, min(int(limit), self._max_rows)),),
                ).fetchall()
                return [self._row_to_record(r) for r in rows]
            finally:
                self._close_conn(conn)

    def count_scans(self) -> int:
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute("SELECT COUNT(*) FROM scans;").fetchone()
                return int(row[0]) if row else 0
            finally:
                self._close_conn(conn)

    def delete_scan(self, scan_id: str) -> bool:
        with self._lock:
            conn = self._connect()
            try:
                cur = conn.execute("DELETE FROM scans WHERE scan_id = ?;", (scan_id,))
                conn.commit()
                return cur.rowcount > 0
            finally:
                self._close_conn(conn)

    def clear_scans(self) -> int:
        with self._lock:
            conn = self._connect()
            try:
                cur = conn.execute("DELETE FROM scans;")
                conn.commit()
                return int(cur.rowcount or 0)
            finally:
                self._close_conn(conn)

    def mark_interrupted_scans_failed(self) -> int:
        """On restart, mark any lingering non-terminal persisted rows as FAILED cleanly."""
        with self._lock:
            conn = self._connect()
            try:
                cur = conn.execute(
                    """
                    UPDATE scans
                    SET status = 'FAILED',
                        error_code = COALESCE(error_code, 'interrupted_by_restart'),
                        error_message = COALESCE(error_message, 'Scan interrupted when backend restarted.')
                    WHERE status IN ('SUBMITTED', 'VALIDATION', 'ANALYSIS', 'BROWSER_INSPECTION', 'REPORT_GENERATION');
                    """
                )
                conn.commit()
                return int(cur.rowcount or 0)
            finally:
                self._close_conn(conn)
