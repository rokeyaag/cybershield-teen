"""Privacy-preserving SQLite metrics store for CyberShield Teen.

Stores ONLY anonymized aggregate safety statistics (category, severity, numeric score,
count of PII types masked). Message text, URLs, IP addresses, and user IDs are NEVER stored.
"""

from __future__ import annotations

import os
import sqlite3
from contextlib import closing
from pathlib import Path

from app.models import ImpactStatsResponse


def get_db_path() -> Path:
    """Return configured SQLite file path and ensure its parent directory exists."""
    raw = os.getenv("CYBERSHIELD_DB_PATH", "").strip()
    if not raw:
        raw = "/tmp/cybershield_metrics.db" if os.getenv("VERCEL") else "data/cybershield_metrics.db"
    path = Path(raw)
    path.parent.mkdir(parents=True, exist_ok=True)
    return path


def init_db(db_path: Path | None = None) -> None:
    """Create the anonymized scan_events table if it does not already exist."""
    target = db_path or get_db_path()
    with closing(sqlite3.connect(target)) as conn:
        with conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS scan_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    primary_category TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    risk_score INTEGER NOT NULL,
                    pii_redacted_count INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL DEFAULT (date('now'))
                )
                """
            )


def record_anonymized_scan(
    primary_category: str,
    severity: str,
    risk_score: int,
    pii_redacted_count: int,
    db_path: Path | None = None,
) -> None:
    """Record a single anonymized scan event without any user or message data."""
    target = db_path or get_db_path()
    init_db(target)
    with closing(sqlite3.connect(target)) as conn:
        with conn:
            conn.execute(
                """
                INSERT INTO scan_events (primary_category, severity, risk_score, pii_redacted_count)
                VALUES (?, ?, ?, ?)
                """,
                (primary_category, severity, int(risk_score), int(pii_redacted_count)),
            )


def get_impact_stats(db_path: Path | None = None) -> ImpactStatsResponse:
    """Compute aggregate community impact metrics from SQLite."""
    target = db_path or get_db_path()
    init_db(target)
    with closing(sqlite3.connect(target)) as conn:
        row = conn.execute(
            """
            SELECT
                COUNT(*),
                COALESCE(SUM(CASE WHEN risk_score >= 30 THEN 1 ELSE 0 END), 0),
                COALESCE(AVG(risk_score), 0.0),
                COALESCE(SUM(pii_redacted_count), 0)
            FROM scan_events
            """
        ).fetchone()

        cat_rows = conn.execute(
            "SELECT primary_category, COUNT(*) FROM scan_events GROUP BY primary_category"
        ).fetchall()
        sev_rows = conn.execute(
            "SELECT severity, COUNT(*) FROM scan_events GROUP BY severity"
        ).fetchall()

    return ImpactStatsResponse(
        total_scans=int(row[0]),
        threats_flagged=int(row[1]),
        average_risk_score=round(float(row[2]), 1),
        pii_protections_triggered=int(row[3]),
        category_counts={str(k): int(v) for k, v in cat_rows},
        severity_counts={str(k): int(v) for k, v in sev_rows},
    )
