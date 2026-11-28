"""Prototype message checks for ScamShield AI.

This module looks for warning phrases in plain text. It is not an AI model.
It does not open links, and it does not send the message anywhere.

A match is a possible warning sign, not proof that a message is a scam.
No matches is not proof that a message is safe.
"""

import re
from dataclasses import dataclass


# Pasted SMS, email, and chat messages longer than this are rejected.
DEFAULT_MAX_MESSAGE_LENGTH = 4000

DISCLAIMER = (
    "This is an educational prototype. It uses pattern rules, not a connected "
    "AI model. Results can be wrong: a flagged message may be legitimate, and "
    "a message with no warning signs may still be a scam."
)

EXAMPLE_MESSAGE = (
    "Your bank account will be blocked. Send your OTP immediately "
    "to keep it open."
)


class AnalysisError(Exception):
    """The message could not be analyzed."""


@dataclass(frozen=True)
class Indicator:
    """One warning sign found in the message."""

    id: str
    title: str
    weight: int
    explanation: str
    advice: str
    matched_text: str


@dataclass(frozen=True)
class Combination:
    """Two warning signs that are more serious together."""

    id: str
    title: str
    explanation: str


@dataclass(frozen=True)
class Analysis:
    """The full prototype result for one message."""

    message: str
    risk_level: str
    heuristic_score: int
    indicator_count: int
    indicators: list
    combinations: list
    recommendations: list
    summary: str
    disclaimer: str


@dataclass(frozen=True)
class _Rule:
    id: str
    title: str
    weight: int
    explanation: str
    advice: str
    pattern: re.Pattern


def _rule(rule_id, title, weight, explanation, advice, expressions):
    """Compile one indicator from a list of regular expressions."""
    combined = "|".join(f"(?:{expression})" for expression in expressions)
    return _Rule(
        id=rule_id,
        title=title,
        weight=weight,
        explanation=explanation,
        advice=advice,
        pattern=re.compile(combined, re.IGNORECASE),
    )


# Each rule can match only once. Weights are a rough ranking, not a probability.
RULES = (
    _rule(
        "secret_request",
        "Request for a code or password",
        2,
        "The message asks for a one-time code, PIN, or password. "
        "Sharing that code can let someone else into an account.",
        "Do not send the OTP, password, or PIN to anyone. If you requested "
        "a code yourself, type it only on the official website or app.",
        (
            r"\botp\b",
            r"\bone[ -]?time (?:password|passcode|pin|code)\b",
            r"\bverification code\b",
            r"\bpasswords?\b",
            r"\b(?:your pin|pin code|atm pin)\b",
            r"\botp\s+bhej\w*",
            r"او\s*ٹی\s*پی",
        ),
    ),
    _rule(
        "urgency",
        "Pressure or a threat to block an account",
        2,
        "The message pushes you to act quickly or says an account will be "
        "blocked. Pressure is a common warning sign, including phrases such "
        "as “foran” and “account band ho jayega”.",
        "Pause if the message tells you to act immediately or threatens to "
        "block an account. Check through an official app or a number you "
        "already know.",
        (
            r"\bimmediately\b",
            r"\burgent(?:ly)?\b",
            r"\bact now\b",
            r"\bright now\b",
            r"\b(?:will be|get) (?:blocked|suspended|closed)\b",
            r"\baccount (?:is |has been |will be )?(?:blocked|suspended|closed)\b",
            r"\bsuspend(?:ed|s)?\b",
            r"\blast (?:warning|chance)\b",
            r"\bwithin \d+ hours?\b",
            r"\b(?:foran|fauran)\b",
            r"\baccount band\b",
            r"\bband ho ja(?:ye)? ?ga\b",
            r"\baccount block\b",
            r"اکاؤنٹ بند",
            r"فوراً",
            r"فوری",
        ),
    ),
    _rule(
        "prize",
        "Prize, lottery, or reward claim",
        2,
        "The message mentions a prize, lottery, or reward. Unexpected winnings "
        "are a common lure, including Roman Urdu such as “inaam jeeta”.",
        "Ignore an unexpected prize or reward if you did not enter a contest.",
        (
            r"\byou(?:'ve| have)? won\b",
            r"\bprizes?\b",
            r"\blottery\b",
            r"\brewards?\b",
            r"\bjackpot\b",
            r"\blucky (?:winner|draw)\b",
            r"\binaa?m jeet\w*",
            r"انعام",
        ),
    ),
    _rule(
        "money",
        "Request for money or financial details",
        2,
        "The message asks for money, a transfer, or payment details. "
        "Roman Urdu examples include “paisay transfer karein”.",
        "Do not transfer money or share card, wallet, or account numbers "
        "because of this message.",
        (
            r"\b(?:send|transfer|wire) (?:me )?(?:the )?money\b",
            r"\bbank details\b",
            r"\b(?:credit|debit) card\b",
            r"\bcvv\b",
            r"\baccount number\b",
            r"\bpais(?:ay|e|a|y)\s+(?:transfer|bhej\w*|send)\b",
            r"\b(?:transfer|send|bhej\w*)\s+pais(?:ay|e|a|y)\b",
            r"پیسے",
        ),
    ),
    _rule(
        "suspicious_link",
        "Request to open a link",
        1,
        "The message asks you to open a link or contains a web address. "
        "This check does not visit the link. Roman Urdu examples include "
        "“link par click karein”.",
        "Do not open a link from this message. If you need to check an "
        "account, type the official address yourself.",
        (
            r"\bclick (?:the |this )?(?:link|here)\b",
            r"\bclick here\b",
            r"\btap (?:the |this )?link\b",
            r"\bopen (?:the |this )?link\b",
            r"\blink (?:par|pe) click\b",
            r"https?://",
            r"\bwww\.",
            r"لنک پر کلک",
        ),
    ),
    _rule(
        "verification",
        "Account verification request",
        1,
        "The message tells you to verify an account or identity. A real "
        "request can look the same as a fake one, so the wording alone is "
        "only a warning sign. Roman Urdu examples include “foran verify karein”.",
        "Do not verify an account from a message you were not expecting. "
        "Use the official app or website instead.",
        (
            r"\bverify (?:your )?account\b",
            r"\baccount verification\b",
            r"\bconfirm your identity\b",
            r"\bverify kar(?:ein|ain|en|o)\b",
            r"\bkyc\b",
            r"تصدیق",
        ),
    ),
    _rule(
        "impersonation",
        "A well-known organization is named",
        1,
        "The message names a bank, wallet, or agency. Naming an organization "
        "does not mean that organization sent the message.",
        "Contact the organization through a phone number, app, or website "
        "you already trust, not through details in this message.",
        (
            r"\byour bank\b",
            r"\bbank security\b",
            r"\b(?:jazzcash|easypaisa|sadapay|nayapay)\b",
            r"\b(?:nadra|fbr|paypal)\b",
            r"\bwhatsapp support\b",
            r"\bwe are (?:calling|contacting) from\b",
        ),
    ),
)

# These pairs raise the category to High. They still are not proof of fraud.
STRONG_COMBINATIONS = (
    (
        ("secret_request", "urgency"),
        "Pressure to share a code",
        "A request for a code or password is paired with a threat or a rush "
        "to act. That combination is a common scam pattern.",
    ),
    (
        ("secret_request", "suspicious_link"),
        "A code request with a link",
        "The message asks for a secret code and also asks you to open a link.",
    ),
    (
        ("secret_request", "verification"),
        "Verification that asks for a secret code",
        "An account check that also asks you to share a code or password is risky.",
    ),
    (
        ("prize", "suspicious_link"),
        "A prize that depends on a link",
        "A reward message that also asks you to open a link is a common lure.",
    ),
    (
        ("prize", "money"),
        "A prize that asks for money",
        "A reward that also asks for money or payment details is a common lure.",
    ),
    (
        ("money", "urgency"),
        "Pressure to pay",
        "A request for money is paired with pressure to act quickly.",
    ),
    (
        ("money", "suspicious_link"),
        "A payment request with a link",
        "The message asks for money or financial details and also asks you to open a link.",
    ),
    (
        ("money", "impersonation"),
        "A named organization asking for money",
        "A bank, wallet, or agency is named in the same message as a payment request.",
    ),
    (
        ("verification", "urgency"),
        "Pressure to verify",
        "The message tells you to verify an account and also rushes or threatens you.",
    ),
    (
        ("verification", "suspicious_link"),
        "Verification through a link in the message",
        "The message tells you to verify an account by opening its link.",
    ),
    (
        ("impersonation", "secret_request"),
        "A named organization asking for a code",
        "A bank, wallet, or agency is named in the same message as a request for a code or password.",
    ),
    (
        ("impersonation", "suspicious_link"),
        "A named organization with a link",
        "A well-known name plus a link is only a warning sign. The link was not opened.",
    ),
    (
        ("impersonation", "urgency"),
        "A named organization creating pressure",
        "A well-known name is used together with a threat or a rush to act.",
    ),
)

ALWAYS_ADVICE = (
    "Before you reply, pay, or share information, check with the person or "
    "company through a number or website you already know."
)

LOW_ADVICE = (
    "No warning sign was found by these rules. That is not a verdict that "
    "the message is safe."
)

SUMMARIES = {
    "Low": (
        "These rules did not find a warning sign. That does not mean the "
        "message is safe."
    ),
    "Moderate": (
        "These rules found a possible warning sign. This is not proof of a "
        "scam. Pause before you reply, pay, or share a code."
    ),
    "High": (
        "These rules found warning signs that are more serious together. "
        "This is not proof of a scam, but avoid acting on the message until "
        "you verify it another way."
    ),
}


def analyze_message(text, max_length=DEFAULT_MAX_MESSAGE_LENGTH):
    """Return an Analysis, or raise AnalysisError for empty or oversized text."""
    if not isinstance(text, str):
        raise AnalysisError("Paste a message before analyzing it.")

    # Keep the text plain. Remove null characters that can confuse a display.
    cleaned = text.replace("\x00", "").strip()
    if not cleaned:
        raise AnalysisError("Paste a message before analyzing it.")
    if len(cleaned) > max_length:
        raise AnalysisError(
            f"This message is {len(cleaned)} characters. "
            f"The limit is {max_length}. Shorten it and try again."
        )

    indicators = _find_indicators(cleaned)
    matched_ids = {indicator.id for indicator in indicators}
    combinations = _find_combinations(matched_ids)
    score = sum(indicator.weight for indicator in indicators)
    risk_level = _risk_level(score, combinations)

    return Analysis(
        message=cleaned,
        risk_level=risk_level,
        heuristic_score=score,
        indicator_count=len(indicators),
        indicators=indicators,
        combinations=combinations,
        recommendations=_recommendations(indicators, risk_level),
        summary=SUMMARIES[risk_level],
        disclaimer=DISCLAIMER,
    )


def _find_indicators(text):
    """Return each rule that matches, with a short sample of the match."""
    found = []
    for rule in RULES:
        match = rule.pattern.search(text)
        if match is None:
            continue
        found.append(
            Indicator(
                id=rule.id,
                title=rule.title,
                weight=rule.weight,
                explanation=rule.explanation,
                advice=rule.advice,
                matched_text=match.group(0)[:80],
            )
        )
    return found


def _find_combinations(matched_ids):
    """Return strong pairs whose warning signs are both present."""
    found = []
    for rule_ids, title, explanation in STRONG_COMBINATIONS:
        if set(rule_ids).issubset(matched_ids):
            found.append(
                Combination(
                    id="+".join(rule_ids),
                    title=title,
                    explanation=explanation,
                )
            )
    return found


def _risk_level(score, combinations):
    """Map the heuristic score and any strong pair to Low, Moderate, or High."""
    if combinations or score >= 4:
        return "High"
    if score >= 1:
        return "Moderate"
    return "Low"


def _recommendations(indicators, risk_level):
    """Build practical next steps from the warning signs that matched."""
    advice = []
    if risk_level == "Low":
        advice.append(LOW_ADVICE)
    for indicator in indicators:
        if indicator.advice not in advice:
            advice.append(indicator.advice)
    advice.append(ALWAYS_ADVICE)
    return advice
