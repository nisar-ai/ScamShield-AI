
"""Passive URL inspection using local heuristic rules.

This module never visits the submitted website or follows redirects.
"""

import ipaddress
import re
from urllib.parse import urlsplit

MAX_URL_LENGTH = 2048

SUSPICIOUS_TERMS = (
    "login",
    "verify",
    "verification",
    "password",
    "account",
    "secure",
    "bonus",
    "prize",
    "claim",
    "wallet",
    "otp",
    "update",
)

class URLAnalysisError(ValueError):
    """Raised when a URL cannot be analyzed."""


def analyze_url(value, max_length=MAX_URL_LENGTH):
    """Inspect URL structure and return explainable warning indicators."""

    if not isinstance(value, str) or not value.strip():
        raise URLAnalysisError("Please enter a URL.")

    url = value.strip()

    if len(url) > max_length:
        raise URLAnalysisError(
            f"The URL is too long. Maximum length is {max_length} characters."
        )

    if any(ord(char) < 32 for char in url):
        raise URLAnalysisError("The URL contains invalid control characters.")

    try:
        parsed = urlsplit(url)
        hostname = parsed.hostname
        scheme = parsed.scheme.lower()
        # Accessing port also validates malformed port numbers.
        _ = parsed.port
    except ValueError:
        raise URLAnalysisError("The URL format is invalid.") from None

    if scheme not in ("http", "https") or not hostname:
        raise URLAnalysisError(
            "Enter a complete URL beginning with http:// or https://."
        )

    indicators = []
    score = 0

    def add_indicator(title, description, matched_text, weight):
        nonlocal score
        indicators.append({
            "title": title,
            "description": description,
            "matched_text": matched_text,
        })
        score += weight

    # HTTPS is useful, but does not prove a website is legitimate.
    if scheme != "https":
        add_indicator(
            "No HTTPS encryption",
            "The URL uses HTTP rather than HTTPS. Information sent to the "
            "website may not be encrypted.",
            scheme,
            1,
        )

    # Check for an IP address instead of a normal domain.
    try:
        ipaddress.ip_address(hostname)
        is_ip = True
    except ValueError:
        is_ip = False

    if is_ip:
        add_indicator(
            "Direct IP address",
            "The URL uses an IP address instead of a conventional domain name. "
            "This deserves extra scrutiny.",
            hostname,
            2,
        )

    # Check for username/password-like information before the host.
    if parsed.username is not None or parsed.password is not None:
        add_indicator(
            "Unusual @ or user-information structure",
            "The URL contains user information before the hostname. "
            "This structure can be used to make a misleading address.",
            parsed.netloc,
            3,
        )

    # Look for potentially deceptive words in the URL.
    searchable = f"{hostname}{parsed.path}{parsed.query}".lower()
    matched_terms = [
        term for term in SUSPICIOUS_TERMS
        if re.search(rf"(?<![a-z0-9]){re.escape(term)}(?![a-z0-9])", searchable)
    ]

    if matched_terms:
        add_indicator(
            "Sensitive or promotional wording",
            "The URL contains words often used in account-verification, "
            "login, reward, or payment-related lures. These words alone "
            "do not prove malicious intent.",
            ", ".join(matched_terms),
            1,
        )

    # Check unusually long URLs.
    if len(url) > 200:
        add_indicator(
            "Unusually long URL",
            "Very long URLs can hide confusing paths or tracking parameters.",
            f"{len(url)} characters",
            1,
        )

    # Count domain labels before the public suffix (approximate heuristic).
    labels = hostname.rstrip(".").split(".")
    if not is_ip and len(labels) >= 5:
        add_indicator(
            "Many subdomain levels",
            "This hostname has several dot-separated labels. Check the actual "
            "registered domain carefully.",
            hostname,
            1,
        )

    if score >= 4:
        risk_level = "High"
        summary = (
            "Several warning signs were found together. Do not open this link "
            "unless you independently verify its destination."
        )
    elif score >= 2:
        risk_level = "Moderate"
        summary = (
            "Some warning signs were found. Verify the website independently "
            "before entering information."
        )
    else:
        risk_level = "Low"
        summary = (
            "Few structural warning signs were found. This does not establish "
            "that the website is safe."
        )

    recommendations = [
        "Do not enter passwords, OTPs, PINs, or payment details unless you "
        "have independently verified the website.",
        "Check the actual domain name carefully, not just the words appearing "
        "before it.",
        "If the link claims to be from a bank or service, open its official "
        "app or type its known website address yourself.",
    ]

    return {
        "url": url,
        "risk_level": risk_level,
        "score": score,
        "indicator_count": len(indicators),
        "indicators": indicators,
        "summary": summary,
        "recommendations": recommendations,
        "disclaimer": (
            "This educational scanner uses local URL-pattern rules. It does "
            "not visit the website, check its live reputation, or guarantee "
            "that a URL is safe or malicious."
        ),
    }
