
"""Tests for the prototype message analyzer and its page."""

import unittest

from app import create_app
from scamshield.message_analyzer import AnalysisError, analyze_message


OTP_MESSAGE = "Your bank account will be blocked. Send your OTP immediately."

ROMAN_URDU_MESSAGE = (
    "Apka account band ho jayega, foran OTP bhejein warna account block ho jayega."
)

PRIZE_MESSAGE = (
    "Congratulations! You won a prize. Click the link to claim your reward."
)

NORMAL_MESSAGE = "Meeting has been moved to 3 PM. Please arrive on time."

HTML_MESSAGE = "<script>alert('test')</script>"


class AnalyzerTests(unittest.TestCase):

    def test_suspicious_otp_message_is_high(self):
        result = analyze_message(OTP_MESSAGE)

        self.assertEqual(result.risk_level, "High")
        self.assertGreaterEqual(result.indicator_count, 2)
        self.assertIn("secret_request", self._ids(result))
        self.assertIn("urgency", self._ids(result))
        self.assertIn("not proof of a scam", result.summary)
        self.assertIn("prototype", result.disclaimer.lower())

    def test_roman_urdu_message_is_high(self):
        result = analyze_message(ROMAN_URDU_MESSAGE)

        self.assertEqual(result.risk_level, "High")
        self.assertIn("secret_request", self._ids(result))
        self.assertIn("urgency", self._ids(result))
        self.assertTrue(result.combinations)

    def test_prize_message_is_high(self):
        result = analyze_message(PRIZE_MESSAGE)

        self.assertEqual(result.risk_level, "High")
        self.assertIn("prize", self._ids(result))
        self.assertIn("suspicious_link", self._ids(result))

    def test_normal_message_is_low_but_not_called_safe(self):
        result = analyze_message(NORMAL_MESSAGE)

        self.assertEqual(result.risk_level, "Low")
        self.assertEqual(result.indicator_count, 0)
        self.assertEqual(result.heuristic_score, 0)
        self.assertIn("does not mean the message is safe", result.summary)
        self.assertFalse(result.indicators)

    def test_one_warning_sign_stays_moderate(self):
        result = analyze_message(
            "Please verify your account when you have time."
        )

        self.assertEqual(result.risk_level, "Moderate")
        self.assertEqual(self._ids(result), {"verification"})
        self.assertIn("not proof of a scam", result.summary)

    def test_empty_input_is_rejected(self):
        with self.assertRaises(AnalysisError) as caught:
            analyze_message("   ")

        self.assertIn("Paste a message", str(caught.exception))

    def test_very_long_input_is_rejected(self):
        with self.assertRaises(AnalysisError) as caught:
            analyze_message("a" * 4001)

        self.assertIn("4000", str(caught.exception))
        self.assertIn("Shorten it", str(caught.exception))

    def test_html_like_input_stays_plain_text(self):
        result = analyze_message(HTML_MESSAGE)

        self.assertEqual(result.message, HTML_MESSAGE)
        self.assertEqual(result.risk_level, "Low")
        self.assertNotIn("<script>", result.summary)

    def _ids(self, result):
        return {indicator.id for indicator in result.indicators}



class MessageAnalyzerPageTests(unittest.TestCase):

    def setUp(self):
        self.app = create_app()
        self.client = self.app.test_client()

    def test_page_loads(self):
        response = self.client.get("/message-analyzer")

        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Analyze Message", response.data)

    def test_dashboard_still_loads_and_links_to_the_analyzer(self):
        response = self.client.get("/")

        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Message Analyzer", response.data)
        self.assertIn(b"/message-analyzer", response.data)

    def test_empty_form_shows_an_error(self):
        response = self.client.post(
            "/message-analyzer",
            data={"message": "  "},
        )

        self.assertEqual(response.status_code, 400)
        self.assertIn(
            b"Paste a message before analyzing it.",
            response.data,
        )

    def test_very_long_form_shows_an_error(self):
        response = self.client.post(
            "/message-analyzer",
            data={"message": "a" * 4001},
        )

        self.assertEqual(response.status_code, 400)
        self.assertIn(b"The limit is 4000", response.data)

    def test_html_like_input_is_escaped(self):
        response = self.client.post(
            "/message-analyzer",
            data={"message": HTML_MESSAGE},
        )

        self.assertEqual(response.status_code, 200)

        self.assertIn(
            b"&lt;script&gt;alert(&#39;test&#39;)&lt;/script&gt;",
            response.data,
        )

    def test_health_check_is_unchanged(self):
        response = self.client.get("/health")

        self.assertEqual(response.status_code, 200)
        self.assertIsNotNone(response.get_json())

    
def test_html_like_input_is_escaped(self):
    response = self.client.post(
        "/message-analyzer",
        data={"message": HTML_MESSAGE},
    )

    self.assertEqual(response.status_code, 200)

    self.assertIn(
        b"&lt;script&gt;alert(&#39;test&#39;)&lt;/script&gt;",
        response.data,
    )


    def test_health_check_is_unchanged(self):
        response = self.client.get("/health")

        self.assertEqual(
            response.get_json(),
            {"status": "ok", "service": "ScamShield AI"},
        )

    def test_dashboard_still_loads_and_links_to_the_analyzer(self):
        response = self.client.get("/")

        self.assertEqual(response.status_code, 200)

        self.assertIn(b"Open Message Analyzer", response.data)
        self.assertIn(b"Message Analyzer", response.data)
        self.assertIn(b"URL Scanner", response.data)
        self.assertIn(b"QR Scanner", response.data)
        self.assertIn(b"AI Cybersecurity Assistant", response.data)


if __name__ == "__main__":
    unittest.main()
