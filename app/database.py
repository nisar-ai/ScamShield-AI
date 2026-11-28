
"""SQLite database operations for ScamShield AI."""

import sqlite3
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path

from flask import current_app


ALLOWED_ANALYSIS_TYPES = {"message", "url", "qr"}

ALLOWED_RISK_LEVELS = {
    "Low",
    "Moderate",
    "High",
    "Unknown",
}

DATABASE_TIMEOUT = 10


def _get_database_path(app=None):
    """Return the configured database path."""

    if app is not None:
        database_path = app.config["DATABASE_PATH"]
    else:
        database_path = current_app.config["DATABASE_PATH"]

    return Path(database_path)


def get_db_connection():
    """Create a connection to the configured SQLite database."""

    database_path = _get_database_path()
    database_path.parent.mkdir(parents=True, exist_ok=True)

    connection = sqlite3.connect(
        str(database_path),
        timeout=DATABASE_TIMEOUT,
    )

    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")

    return connection


def initialize_database(app):
    """Create database tables and indexes without deleting data."""

    database_path = _get_database_path(app)
    database_path.parent.mkdir(parents=True, exist_ok=True)

    connection = sqlite3.connect(
        str(database_path),
        timeout=DATABASE_TIMEOUT,
    )

    try:
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS analysis_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,

                analysis_type TEXT NOT NULL
                    CHECK (
                        analysis_type IN ('message', 'url', 'qr')
                    ),

                risk_level TEXT NOT NULL
                    CHECK (
                        risk_level IN (
                            'Low',
                            'Moderate',
                            'High',
                            'Unknown'
                        )
                    ),

                risk_score INTEGER NOT NULL DEFAULT 0
                    CHECK (risk_score >= 0),

                warning_count INTEGER NOT NULL DEFAULT 0
                    CHECK (warning_count >= 0),

                result_summary TEXT NOT NULL DEFAULT '',

                created_at TEXT NOT NULL DEFAULT (
                    CURRENT_TIMESTAMP
                )
            )
            """
        )

        connection.execute(
            """
            CREATE INDEX IF NOT EXISTS
            idx_analysis_history_created_at
            ON analysis_history(created_at)
            """
        )

        connection.execute(
            """
            CREATE INDEX IF NOT EXISTS
            idx_analysis_history_type
            ON analysis_history(analysis_type)
            """
        )

        connection.execute(
            """
            CREATE INDEX IF NOT EXISTS
            idx_analysis_history_risk
            ON analysis_history(risk_level)
            """
        )

        connection.commit()

    except sqlite3.Error:
        connection.rollback()
        raise

    finally:
        connection.close()


def record_analysis(
    analysis_type,
    risk_level,
    risk_score=0,
    warning_count=0,
    result_summary="",
):
    """Save analysis metadata without storing the original input."""

    if analysis_type not in ALLOWED_ANALYSIS_TYPES:
        raise ValueError("Invalid analysis type.")

    if risk_level not in ALLOWED_RISK_LEVELS:
        raise ValueError("Invalid risk level.")

    if (
        isinstance(risk_score, bool)
        or not isinstance(risk_score, int)
        or risk_score < 0
    ):
        raise ValueError(
            "Risk score must be a non-negative integer."
        )

    if (
        isinstance(warning_count, bool)
        or not isinstance(warning_count, int)
        or warning_count < 0
    ):
        raise ValueError(
            "Warning count must be a non-negative integer."
        )

    if not isinstance(result_summary, str):
        raise ValueError("Result summary must be text.")

    with closing(get_db_connection()) as connection:
        with connection:
            connection.execute(
                """
                INSERT INTO analysis_history (
                    analysis_type,
                    risk_level,
                    risk_score,
                    warning_count,
                    result_summary
                )
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    analysis_type,
                    risk_level,
                    risk_score,
                    warning_count,
                    result_summary[:300],
                ),
            )


def get_dashboard_stats():
    """Return total analyses and risk statistics."""

    with closing(get_db_connection()) as connection:
        row = connection.execute(
            """
            SELECT
                COUNT(*) AS total_analyses,

                SUM(
                    CASE WHEN analysis_type = 'message'
                    THEN 1 ELSE 0 END
                ) AS message_analyses,

                SUM(
                    CASE WHEN analysis_type = 'url'
                    THEN 1 ELSE 0 END
                ) AS url_analyses,

                SUM(
                    CASE WHEN analysis_type = 'qr'
                    THEN 1 ELSE 0 END
                ) AS qr_analyses,

                SUM(
                    CASE WHEN risk_level = 'Low'
                    THEN 1 ELSE 0 END
                ) AS low_risk,

                SUM(
                    CASE WHEN risk_level = 'Moderate'
                    THEN 1 ELSE 0 END
                ) AS moderate_risk,

                SUM(
                    CASE WHEN risk_level = 'High'
                    THEN 1 ELSE 0 END
                ) AS high_risk

            FROM analysis_history
            """
        ).fetchone()

    return {
        key: row[key] or 0
        for key in (
            "total_analyses",
            "message_analyses",
            "url_analyses",
            "qr_analyses",
            "low_risk",
            "moderate_risk",
            "high_risk",
        )
    }


def get_recent_analyses(limit=10):
    """Return the most recent analysis records."""

    if (
        isinstance(limit, bool)
        or not isinstance(limit, int)
        or limit < 1
    ):
        raise ValueError("Limit must be a positive integer.")

    limit = min(limit, 100)

    with closing(get_db_connection()) as connection:
        rows = connection.execute(
            """
            SELECT
                id,
                analysis_type,
                risk_level,
                risk_score,
                warning_count,
                result_summary,
                created_at
            FROM analysis_history
            ORDER BY id DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()

    return [dict(row) for row in rows]


def get_activity_trend(days=7):
    """Return daily message, URL, and QR analysis counts."""

    if (
        isinstance(days, bool)
        or not isinstance(days, int)
        or days < 1
        or days > 31
    ):
        raise ValueError(
            "Days must be an integer between 1 and 31."
        )

    today = datetime.now(timezone.utc).date()
    start_date = today - timedelta(days=days - 1)

    with closing(get_db_connection()) as connection:
        rows = connection.execute(
            """
            SELECT
                DATE(created_at) AS activity_date,

                SUM(
                    CASE WHEN analysis_type = 'message'
                    THEN 1 ELSE 0 END
                ) AS message_analyses,

                SUM(
                    CASE WHEN analysis_type = 'url'
                    THEN 1 ELSE 0 END
                ) AS url_analyses,

                SUM(
                    CASE WHEN analysis_type = 'qr'
                    THEN 1 ELSE 0 END
                ) AS qr_analyses

            FROM analysis_history

            WHERE DATE(created_at) BETWEEN ? AND ?

            GROUP BY DATE(created_at)

            ORDER BY activity_date ASC
            """,
            (
                start_date.isoformat(),
                today.isoformat(),
            ),
        ).fetchall()

    daily_data = {
        row["activity_date"]: dict(row)
        for row in rows
    }

    trend = []

    for offset in range(days):
        current_date = start_date + timedelta(days=offset)
        date_key = current_date.isoformat()

        day_data = daily_data.get(date_key, {})

        trend.append({
            "date": date_key,
            "label": current_date.strftime("%b %d"),
            "message_analyses": day_data.get(
                "message_analyses", 0
            ) or 0,
            "url_analyses": day_data.get(
                "url_analyses", 0
            ) or 0,
            "qr_analyses": day_data.get(
                "qr_analyses", 0
            ) or 0,
        })

    return trend
