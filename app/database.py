"""Database operations for ScamShield AI.

Supports:
- SQLite for local development.
- PostgreSQL for Render and Neon deployment.
"""

import sqlite3
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path


from flask import current_app


ALLOWED_ANALYSIS_TYPES = {"message", "url", "qr"}
ALLOWED_RISK_LEVELS = {"Low", "Moderate", "High", "Unknown"}

DATABASE_TIMEOUT = 10


def _get_database_url(app=None):
    """Return the configured PostgreSQL connection URL."""

    if app is not None:
        return app.config.get("DATABASE_URL")

    return current_app.config.get("DATABASE_URL")


def _uses_postgres(app=None):
    """Check whether PostgreSQL is configured."""

    return bool(_get_database_url(app))


def _get_database_path(app=None):
    """Return the configured SQLite database path."""

    if app is not None:
        database_path = app.config.get("DATABASE_PATH")
    else:
        database_path = current_app.config.get("DATABASE_PATH")

    return Path(database_path)


def get_db_connection():
    """Create a connection to the configured database."""

    database_url = _get_database_url()

    # PostgreSQL is used only when a connection URL is configured.
    if database_url is not None and database_url.strip():

        import psycopg
        from psycopg.rows import dict_row

        if database_url.startswith("postgres://"):
            database_url = database_url.replace(
                "postgres://",
                "postgresql://",
                1,
            )

        return psycopg.connect(
            database_url,
            connect_timeout=DATABASE_TIMEOUT,
            row_factory=dict_row,
        )

    # Otherwise, use the local SQLite database.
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
    """Create database tables and indexes if they do not exist."""

    if _uses_postgres(app):
        create_postgres_schema(app)
    else:
        create_sqlite_schema(app)


def create_sqlite_schema(app):
    """Create the SQLite database schema."""

    database_path = _get_database_path(app)
    database_path.parent.mkdir(parents=True, exist_ok=True)

    with closing(
        sqlite3.connect(
            str(database_path),
            timeout=DATABASE_TIMEOUT,
        )
    ) as connection:

        with connection:
            connection.execute("PRAGMA foreign_keys = ON")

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

                    created_at TEXT NOT NULL
                        DEFAULT CURRENT_TIMESTAMP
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


def create_postgres_schema(app):
    """Create the PostgreSQL database schema."""
    import psycopg
    database_url = _get_database_url(app)

    if database_url.startswith("postgres://"):
        database_url = database_url.replace(
            "postgres://",
            "postgresql://",
            1,
        )

    with closing(
        psycopg.connect(
            database_url,
            connect_timeout=DATABASE_TIMEOUT,
        )
    ) as connection:

        with connection:
            with connection.cursor() as cursor:

                cursor.execute(
                    """
                    CREATE TABLE IF NOT EXISTS analysis_history (
                        id BIGINT GENERATED BY DEFAULT AS IDENTITY
                            PRIMARY KEY,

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

                        created_at TIMESTAMP WITHOUT TIME ZONE
                            NOT NULL DEFAULT CURRENT_TIMESTAMP
                    )
                    """
                )

                cursor.execute(
                    """
                    CREATE INDEX IF NOT EXISTS
                    idx_analysis_history_created_at
                    ON analysis_history(created_at)
                    """
                )

                cursor.execute(
                    """
                    CREATE INDEX IF NOT EXISTS
                    idx_analysis_history_type
                    ON analysis_history(analysis_type)
                    """
                )

                cursor.execute(
                    """
                    CREATE INDEX IF NOT EXISTS
                    idx_analysis_history_risk
                    ON analysis_history(risk_level)
                    """
                )


def record_analysis(
    analysis_type,
    risk_level,
    risk_score=0,
    warning_count=0,
    result_summary="",
):
    """Save analysis metadata without storing the original message or URL."""

    if analysis_type not in ALLOWED_ANALYSIS_TYPES:
        raise ValueError("Invalid analysis type.")

    if risk_level not in ALLOWED_RISK_LEVELS:
        raise ValueError("Invalid risk level.")

    if (
        not isinstance(risk_score, int)
        or isinstance(risk_score, bool)
        or risk_score < 0
    ):
        raise ValueError("Risk score must be a non-negative integer.")

    if (
        not isinstance(warning_count, int)
        or isinstance(warning_count, bool)
        or warning_count < 0
    ):
        raise ValueError("Warning count must be a non-negative integer.")

    if not isinstance(result_summary, str):
        raise ValueError("Result summary must be text.")

    result_summary = result_summary[:300]

    with closing(get_db_connection()) as connection:

        with connection:
            with connection.cursor() if _uses_postgres() else _sqlite_cursor(connection) as cursor:

                if _uses_postgres():
                    cursor.execute(
                        """
                        INSERT INTO analysis_history (
                            analysis_type,
                            risk_level,
                            risk_score,
                            warning_count,
                            result_summary
                        )
                        VALUES (%s, %s, %s, %s, %s)
                        RETURNING id
                        """,
                        (
                            analysis_type,
                            risk_level,
                            risk_score,
                            warning_count,
                            result_summary,
                        ),
                    )

                    return cursor.fetchone()["id"]

                cursor.execute(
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
                        result_summary,
                    ),
                )

                return cursor.lastrowid


class _sqlite_cursor:
    """Small context manager that closes a SQLite cursor."""

    def __init__(self, connection):
        self.connection = connection
        self.cursor = None

    def __enter__(self):
        self.cursor = self.connection.cursor()
        return self.cursor

    def __exit__(self, exc_type, exc_value, traceback):
        self.cursor.close()


def get_dashboard_stats():
    """Return aggregate dashboard statistics."""

    query = """
        SELECT
            COUNT(*) AS total_analyses,

            SUM(CASE WHEN analysis_type = 'message'
                THEN 1 ELSE 0 END) AS message_analyses,

            SUM(CASE WHEN analysis_type = 'url'
                THEN 1 ELSE 0 END) AS url_analyses,

            SUM(CASE WHEN analysis_type = 'qr'
                THEN 1 ELSE 0 END) AS qr_analyses,

            SUM(CASE WHEN risk_level = 'Low'
                THEN 1 ELSE 0 END) AS low_risk,

            SUM(CASE WHEN risk_level = 'Moderate'
                THEN 1 ELSE 0 END) AS moderate_risk,

            SUM(CASE WHEN risk_level = 'High'
                THEN 1 ELSE 0 END) AS high_risk

        FROM analysis_history
    """

    with closing(get_db_connection()) as connection:
        with connection:
            with connection.cursor() if _uses_postgres() else _sqlite_cursor(connection) as cursor:
                cursor.execute(query)
                row = cursor.fetchone()

    keys = [
        "total_analyses",
        "message_analyses",
        "url_analyses",
        "qr_analyses",
        "low_risk",
        "moderate_risk",
        "high_risk",
    ]

    return {
        key: int(row[key] or 0)
        for key in keys
    }


def get_recent_analyses(limit=10):
    """Return the most recent analysis records."""

    if (
        not isinstance(limit, int)
        or isinstance(limit, bool)
        or limit <= 0
    ):
        raise ValueError("Limit must be a positive integer.")

    limit = min(limit, 100)

    if _uses_postgres():
        query = """
            SELECT
                id,
                analysis_type,
                risk_level,
                risk_score,
                warning_count,
                result_summary,
                TO_CHAR(
                    created_at,
                    'YYYY-MM-DD HH24:MI:SS'
                ) AS created_at
            FROM analysis_history
            ORDER BY id DESC
            LIMIT %s
        """
    else:
        query = """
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
        """

    with closing(get_db_connection()) as connection:
        with connection:
            with connection.cursor() if _uses_postgres() else _sqlite_cursor(connection) as cursor:
                cursor.execute(query, (limit,))
                rows = cursor.fetchall()

    return [dict(row) for row in rows]


def get_activity_trend(days=7):
    """Return daily message, URL and QR analysis counts."""

    if (
        not isinstance(days, int)
        or isinstance(days, bool)
        or not 1 <= days <= 31
    ):
        raise ValueError("Days must be an integer between 1 and 31.")

    today = datetime.now(timezone.utc).date()
    start_date = today - timedelta(days=days - 1)

    query = """
        SELECT
            DATE(created_at) AS activity_date,

            SUM(CASE WHEN analysis_type = 'message'
                THEN 1 ELSE 0 END) AS message_analyses,

            SUM(CASE WHEN analysis_type = 'url'
                THEN 1 ELSE 0 END) AS url_analyses,

            SUM(CASE WHEN analysis_type = 'qr'
                THEN 1 ELSE 0 END) AS qr_analyses

        FROM analysis_history

        WHERE DATE(created_at) BETWEEN ? AND ?

        GROUP BY DATE(created_at)
        ORDER BY DATE(created_at)
    """

    if _uses_postgres():
     query = query.replace("?", "%s::date")

    with closing(get_db_connection()) as connection:
        with connection:
            with connection.cursor() if _uses_postgres() else _sqlite_cursor(connection) as cursor:
                cursor.execute(
                    query,
                    (start_date.isoformat(), today.isoformat()),
                )
                rows = cursor.fetchall()

    daily_data = {}

    for row in rows:
        date_key = str(row["activity_date"])

        daily_data[date_key] = {
            "message_analyses": int(row["message_analyses"] or 0),
            "url_analyses": int(row["url_analyses"] or 0),
            "qr_analyses": int(row["qr_analyses"] or 0),
        }

    trend = []

    for day_number in range(days):
        current_date = start_date + timedelta(days=day_number)
        date_key = current_date.isoformat()

        counts = daily_data.get(
            date_key,
            {
                "message_analyses": 0,
                "url_analyses": 0,
                "qr_analyses": 0,
            },
        )

        trend.append(
            {
                "date": date_key,
                "label": current_date.strftime("%b %d"),
                **counts,
            }
        )

    return trend