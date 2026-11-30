
"""Unit tests for ScamShield AI database operations."""

import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from app import create_app
from scamshield.database import (
    get_dashboard_stats,
    get_db_connection,
    get_recent_analyses,
    initialize_database,
    record_analysis,
)


class DatabaseTests(unittest.TestCase):

    def setUp(self):
        """Create a separate temporary database for each test."""

        self.temp_directory = tempfile.TemporaryDirectory()

        database_path = (
            Path(self.temp_directory.name) / "test_scamshield.db"
        )

        class TestConfig:
            TESTING = True
            SECRET_KEY = "test-secret-key"
            DATABASE_PATH = str(database_path)

        self.app = create_app(TestConfig)

        self.app_context = self.app.app_context()
        self.app_context.push()

    def tearDown(self):
        """Close the application context and remove temporary database."""

        self.app_context.pop()
        self.temp_directory.cleanup()

    def test_database_tables_are_created(self):
        """Verify that the analysis history table exists."""

        with closing(get_db_connection()) as connection:
            result = connection.execute(
                """
                SELECT name
                FROM sqlite_master
                WHERE type = 'table'
                  AND name = 'analysis_history'
                """
            ).fetchone()

        self.assertIsNotNone(result)

    def test_database_initialization_is_safe_to_repeat(self):
        """Initializing an existing database must not delete records."""

        record_analysis(
            analysis_type="message",
            risk_level="High",
            risk_score=5,
            warning_count=3,
            result_summary="Test suspicious message",
        )

        initialize_database(self.app)

        stats = get_dashboard_stats()

        self.assertEqual(stats["total_analyses"], 1)
        self.assertEqual(stats["high_risk"], 1)

    def test_message_analysis_is_saved(self):
        """Verify that message analysis is stored correctly."""

        record_analysis(
            analysis_type="message",
            risk_level="High",
            risk_score=5,
            warning_count=3,
            result_summary="Suspicious message detected",
        )

        recent = get_recent_analyses()

        self.assertEqual(len(recent), 1)
        self.assertEqual(recent[0]["analysis_type"], "message")
        self.assertEqual(recent[0]["risk_level"], "High")
        self.assertEqual(recent[0]["risk_score"], 5)
        self.assertEqual(recent[0]["warning_count"], 3)

    def test_url_analysis_is_saved(self):
        """Verify that URL analysis is stored correctly."""

        record_analysis(
            analysis_type="url",
            risk_level="Moderate",
            risk_score=2,
            warning_count=1,
            result_summary="Suspicious URL structure",
        )

        recent = get_recent_analyses()

        self.assertEqual(recent[0]["analysis_type"], "url")
        self.assertEqual(recent[0]["risk_level"], "Moderate")

    def test_qr_analysis_is_saved(self):
        """Verify that QR analysis is stored correctly."""

        record_analysis(
            analysis_type="qr",
            risk_level="Low",
            risk_score=0,
            warning_count=0,
            result_summary="QR code analyzed",
        )

        recent = get_recent_analyses()

        self.assertEqual(recent[0]["analysis_type"], "qr")
        self.assertEqual(recent[0]["risk_level"], "Low")

    def test_dashboard_statistics_are_correct(self):
        """Verify analysis totals and risk-level statistics."""

        record_analysis("message", "High", 5, 3, "Message result")
        record_analysis("message", "Moderate", 2, 1, "Message result")
        record_analysis("url", "Low", 0, 0, "URL result")
        record_analysis("qr", "Unknown", 0, 0, "QR result")

        stats = get_dashboard_stats()

        self.assertEqual(stats["total_analyses"], 4)
        self.assertEqual(stats["message_analyses"], 2)
        self.assertEqual(stats["url_analyses"], 1)
        self.assertEqual(stats["qr_analyses"], 1)

        self.assertEqual(stats["high_risk"], 1)
        self.assertEqual(stats["moderate_risk"], 1)
        self.assertEqual(stats["low_risk"], 1)

    def test_recent_analyses_returns_newest_first(self):
        """Verify recent records are ordered newest first."""

        record_analysis("message", "Low", 0, 0, "First result")
        record_analysis("url", "Moderate", 2, 1, "Second result")
        record_analysis("qr", "High", 5, 3, "Third result")

        recent = get_recent_analyses()

        self.assertEqual(len(recent), 3)
        self.assertEqual(
            recent[0]["result_summary"],
            "Third result",
        )
        self.assertEqual(
            recent[1]["result_summary"],
            "Second result",
        )

    def test_recent_analyses_respects_limit(self):
        """Verify that the requested number of records is returned."""

        for number in range(5):
            record_analysis(
                "message",
                "Low",
                0,
                0,
                f"Test result {number}",
            )

        recent = get_recent_analyses(limit=2)

        self.assertEqual(len(recent), 2)

    def test_recent_analyses_rejects_invalid_limit(self):
        """Verify that invalid history limits are rejected."""

        for invalid_limit in (0, -1, True, 1.5, "10"):
            with self.subTest(limit=invalid_limit):
                with self.assertRaises(ValueError):
                    get_recent_analyses(limit=invalid_limit)

    def test_invalid_analysis_type_is_rejected(self):
        """Verify that unsupported analysis types cannot be saved."""

        with self.assertRaises(ValueError):
            record_analysis(
                "email",
                "High",
                5,
                3,
                "Invalid analysis type",
            )

    def test_invalid_risk_level_is_rejected(self):
        """Verify that unsupported risk levels cannot be saved."""

        with self.assertRaises(ValueError):
            record_analysis(
                "message",
                "Critical",
                5,
                3,
                "Invalid risk level",
            )

    def test_negative_score_is_rejected(self):
        """Verify that negative scores cannot be saved."""

        with self.assertRaises(ValueError):
            record_analysis(
                "message",
                "High",
                -1,
                3,
                "Invalid score",
            )

    def test_boolean_score_is_rejected(self):
        """Verify that Boolean values cannot be used as scores."""

        with self.assertRaises(ValueError):
            record_analysis(
                "message",
                "High",
                True,
                3,
                "Invalid Boolean score",
            )

    def test_negative_warning_count_is_rejected(self):
        """Verify that negative warning counts cannot be saved."""

        with self.assertRaises(ValueError):
            record_analysis(
                "message",
                "High",
                5,
                -1,
                "Invalid warning count",
            )

    def test_boolean_warning_count_is_rejected(self):
        """Verify that Boolean values cannot be used as warning counts."""

        with self.assertRaises(ValueError):
            record_analysis(
                "message",
                "High",
                5,
                True,
                "Invalid Boolean warning count",
            )

    def test_non_text_summary_is_rejected(self):
        """Verify that result summaries must be strings."""

        with self.assertRaises(ValueError):
            record_analysis(
                "message",
                "Low",
                0,
                0,
                123,
            )

    def test_summary_is_limited_to_300_characters(self):
        """Verify that stored summaries are limited to 300 characters."""

        long_summary = "A" * 500

        record_analysis(
            "message",
            "Low",
            0,
            0,
            long_summary,
        )

        recent = get_recent_analyses()

        self.assertEqual(
            len(recent[0]["result_summary"]),
            300,
        )

    def test_original_message_is_not_stored(self):
        """Verify that only the supplied summary is stored."""

        private_message = (
            "My private OTP is 123456. "
            "Please do not store this original message."
        )

        record_analysis(
            "message",
            "High",
            5,
            3,
            "Suspicious OTP request detected",
        )

        recent = get_recent_analyses()

        self.assertNotIn(
            private_message,
            recent[0]["result_summary"],
        )

        self.assertEqual(
            recent[0]["result_summary"],
            "Suspicious OTP request detected",
        )

    def test_database_records_persist_after_reconnection(self):
        """Verify that saved records remain available after reconnecting."""

        record_analysis(
            "url",
            "High",
            4,
            2,
            "Suspicious URL detected",
        )

        with closing(get_db_connection()) as connection:
            result = connection.execute(
                """
                SELECT COUNT(*) AS total
                FROM analysis_history
                """
            ).fetchone()

        self.assertEqual(result["total"], 1)

        stats = get_dashboard_stats()

        self.assertEqual(stats["total_analyses"], 1)
        self.assertEqual(stats["url_analyses"], 1)


if __name__ == "__main__":
    unittest.main()
