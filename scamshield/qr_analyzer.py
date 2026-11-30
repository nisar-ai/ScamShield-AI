
"""Local QR image decoding and optional URL inspection."""

import cv2
import numpy as np

from scamshield.url_analyzer import URLAnalysisError, analyze_url

MAX_IMAGE_BYTES = 5 * 1024 * 1024
MAX_IMAGE_PIXELS = 25_000_000


class QRAnalysisError(ValueError):
    """Raised when a QR image cannot be processed."""


def analyze_qr_image(image_bytes):
    """Decode one QR code from image bytes without opening its destination."""

    if not image_bytes:
        raise QRAnalysisError("Please upload a QR code image.")

    if len(image_bytes) > MAX_IMAGE_BYTES:
        raise QRAnalysisError("The image is too large. Maximum size is 5 MB.")

    try:
        image_array = np.frombuffer(image_bytes, dtype=np.uint8)
        image = cv2.imdecode(image_array, cv2.IMREAD_COLOR)
    except (cv2.error, ValueError):
        image = None

    if image is None:
        raise QRAnalysisError(
            "The uploaded file is not a supported image. Please use PNG or JPG."
        )

    height, width = image.shape[:2]

    if height * width > MAX_IMAGE_PIXELS:
        raise QRAnalysisError(
            "The image dimensions are too large. Please upload a smaller image."
        )

    detector = cv2.QRCodeDetector()

    try:
        decoded_text, points, _ = detector.detectAndDecode(image)
    except cv2.error:
        raise QRAnalysisError(
            "The QR code could not be processed. Try another image."
        ) from None

    if not decoded_text:
        raise QRAnalysisError(
            "No readable QR code was found. Make sure the image is clear."
        )

    decoded_text = decoded_text.strip()

    result = {
        "decoded_text": decoded_text,
        "content_type": "text",
        "url_analysis": None,
        "url_error": None,
        "message": (
            "The QR code contains text. Review it carefully before taking action."
        ),
    }

    if decoded_text.lower().startswith(("http://", "https://")):
        result["content_type"] = "url"

        try:
            result["url_analysis"] = analyze_url(decoded_text)
            result["message"] = (
                "The QR code contains a web address. Its URL structure has "
                "been inspected without visiting the website."
            )
        except URLAnalysisError as exc:
            result["url_error"] = str(exc)
            result["message"] = (
                "A web address was decoded, but it could not be analyzed "
                "by the URL scanner."
            )

    return result
