
"""Automated tests for the QR analyzer."""

import unittest
from types import SimpleNamespace
from unittest.mock import patch

import numpy as np

from scamshield.qr_analyzer import (
    MAX_IMAGE_BYTES,
    MAX_IMAGE_PIXELS,
    QRAnalysisError,
    analyze_qr_image,
)


class TestQRAnalyzer(unittest.TestCase):

    @patch("scamshield.qr_analyzer.cv2.imdecode")
    def test_empty_image_is_rejected(self, mock_decode):
        with self.assertRaises(QRAnalysisError):
            analyze_qr_image(b"")

        mock_decode.assert_not_called()

    @patch("scamshield.qr_analyzer.cv2.imdecode")
    def test_oversized_image_is_rejected(self, mock_decode):
        image_bytes = b"x" * (MAX_IMAGE_BYTES + 1)

        with self.assertRaises(QRAnalysisError):
            analyze_qr_image(image_bytes)

        mock_decode.assert_not_called()

    @patch("scamshield.qr_analyzer.cv2.imdecode", return_value=None)
    def test_invalid_image_is_rejected(self, mock_decode):
        with self.assertRaises(QRAnalysisError):
            analyze_qr_image(b"not-an-image")

    @patch("scamshield.qr_analyzer.cv2.imdecode")
    def test_image_with_too_many_pixels_is_rejected(self, mock_decode):
        fake_image = SimpleNamespace(
            shape=(
                MAX_IMAGE_PIXELS + 1,
                1,
                3,
            )
        )
        mock_decode.return_value = fake_image

        with self.assertRaises(QRAnalysisError):
            analyze_qr_image(b"valid-image-bytes")

    @patch("scamshield.qr_analyzer.cv2.QRCodeDetector")
    @patch("scamshield.qr_analyzer.cv2.imdecode")
    def test_plain_text_qr_is_decoded(
        self, mock_decode, mock_detector
    ):
        mock_decode.return_value = np.zeros((100, 100, 3), dtype=np.uint8)

        mock_detector.return_value.detectAndDecode.return_value = (
            "Welcome to ScamShield AI!",
            None,
            None,
        )

        result = analyze_qr_image(b"fake-image")

        self.assertEqual(result["content_type"], "text")
        self.assertEqual(
            result["decoded_text"],
            "Welcome to ScamShield AI!",
        )
        self.assertIsNone(result["url_analysis"])

    @patch("scamshield.qr_analyzer.analyze_url")
    @patch("scamshield.qr_analyzer.cv2.QRCodeDetector")
    @patch("scamshield.qr_analyzer.cv2.imdecode")
    def test_url_qr_is_sent_to_url_analyzer(
        self, mock_decode, mock_detector, mock_analyze_url
    ):
        mock_decode.return_value = np.zeros((100, 100, 3), dtype=np.uint8)

        mock_detector.return_value.detectAndDecode.return_value = (
            "https://example.com",
            None,
            None,
        )

        mock_analyze_url.return_value = {
            "url": "https://example.com",
            "risk_level": "Low",
            "score": 0,
            "indicator_count": 0,
            "indicators": [],
            "recommendations": [],
            "summary": "No configured warning patterns were detected.",
            "disclaimer": "This result does not guarantee safety.",
        }

        result = analyze_qr_image(b"fake-image")

        self.assertEqual(result["content_type"], "url")
        self.assertEqual(result["url_analysis"]["risk_level"], "Low")
        mock_analyze_url.assert_called_once_with("https://example.com")

    @patch("scamshield.qr_analyzer.cv2.QRCodeDetector")
    @patch("scamshield.qr_analyzer.cv2.imdecode")
    def test_unreadable_qr_is_rejected(
        self, mock_decode, mock_detector
    ):
        mock_decode.return_value = np.zeros((100, 100, 3), dtype=np.uint8)

        mock_detector.return_value.detectAndDecode.return_value = (
            "",
            None,
            None,
        )

        with self.assertRaises(QRAnalysisError):
            analyze_qr_image(b"fake-image")


if __name__ == "__main__":
    unittest.main()
