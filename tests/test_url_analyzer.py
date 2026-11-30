
import unittest

from scamshield.url_analyzer import URLAnalysisError, analyze_url


class URLAnalyzerTests(unittest.TestCase):

    def test_empty_url_is_rejected(self):
        with self.assertRaises(URLAnalysisError):
            analyze_url("")

    def test_missing_scheme_is_rejected(self):
        with self.assertRaises(URLAnalysisError):
            analyze_url("example.com")

    def test_ftp_scheme_is_rejected(self):
        with self.assertRaises(URLAnalysisError):
            analyze_url("ftp://example.com")

    def test_long_url_is_rejected(self):
        with self.assertRaises(URLAnalysisError):
            analyze_url("https://example.com/" + "a" * 2100)

    def test_normal_https_url_has_low_risk(self):
        result = analyze_url("https://example.com")
        self.assertEqual(result["risk_level"], "Low")
        self.assertEqual(result["score"], 0)

    def test_http_url_gets_warning(self):
        result = analyze_url("http://example.com")
        self.assertEqual(result["score"], 1)

    def test_login_word_is_detected(self):
        result = analyze_url("https://example.com/login")
        self.assertTrue(
            any(
                item["title"] == "Sensitive or promotional wording"
                for item in result["indicators"]
            )
        )

    def test_ip_address_is_detected(self):
        result = analyze_url("http://192.0.2.10/login")
        self.assertEqual(result["risk_level"], "High")
        self.assertEqual(result["score"], 4)

    def test_user_information_is_detected(self):
        result = analyze_url("http://user@example.com")
        self.assertTrue(
            any(
                item["title"] == "Unusual @ or user-information structure"
                for item in result["indicators"]
            )
        )

    def test_html_like_input_is_not_executed(self):
        result = analyze_url(
            "https://example.com/<script>alert(1)</script>"
        )
        self.assertIn("<script>", result["url"])


if __name__ == "__main__":
    unittest.main()
