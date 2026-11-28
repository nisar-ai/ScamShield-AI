
"""Context-aware guided cybersecurity assistant.

This local prototype uses predefined rules and safety guidance.
It does not call a generative AI model.
"""

import re

MAX_QUESTION_LENGTH = 1000


class AssistantError(ValueError):
    """Raised when an assistant question is invalid."""


def _normalize(text):
    text = text.casefold()
    text = re.sub(r"\s+", " ", text)
    return text.strip()


def _contains_any(text, keywords):
    return any(keyword in text for keyword in keywords)


def _has_word(text, words):
    """Match complete words rather than accidental substrings."""
    return any(
        re.search(r"\b" + re.escape(word) + r"\b", text)
        for word in words
    )


def _make_response(category, title, answer, steps, incident_context=None):
    response = {
        "category": category,
        "title": title,
        "answer": answer,
        "steps": steps,
    }

    if incident_context:
        response["incident_context"] = incident_context

    return response


def _valid_question(question):
    if not isinstance(question, str) or not question.strip():
        raise AssistantError("Please enter a question.")

    question = question.strip()

    if len(question) > MAX_QUESTION_LENGTH:
        raise AssistantError(
            f"Your question is too long. Maximum length is "
            f"{MAX_QUESTION_LENGTH} characters."
        )

    return question


def _otp_was_shared(text):
    """Recognize OTP disclosure in English and Roman Urdu."""

    patterns = (
        r"\b(?:shared|gave|sent|told)\b.{0,70}"
        r"\b(?:my\s+)?(?:otp|one[- ]time password|verification code)\b",

        r"\b(?:otp|one[- ]time password|verification code)\b"
        r".{0,50}\b(?:share[d]?|gave|sent|told|de diya|bata diya)\b",

        r"\b(?:otp|code)\b.{0,35}\b(?:share kar diya|bata diya|de diya)\b",

        r"\b(?:otp|code)\s+(?:share|send|bata|de)\s+kar\s+diya\b",

        r"\bpassword\b.{0,35}\b(?:share[d]?|gave|sent|de diya|bata diya)\b",
    )

    if any(re.search(pattern, text) for pattern in patterns):
        return True

    roman_urdu_patterns = (
        "otp share kar diya",
        "otp bata diya",
        "otp de diya",
        "code share kar diya",
        "code bata diya",
        "code de diya",
        "password share kar diya",
        "password bata diya",
    )

    return _contains_any(text, roman_urdu_patterns)


def _extract_payment_provider(text):
    providers = (
        (("easypaisa", "easy paisa"), "Easypaisa"),
        (("jazzcash", "jazz cash"), "JazzCash"),
        (("nayapay", "naya pay"), "NayaPay"),
        (("sadapay", "sada pay"), "SadaPay"),
    )

    for keywords, provider in providers:
        if _contains_any(text, keywords):
            return provider

    if _contains_any(text, ("bank transfer", "bank account", "my bank")):
        return "your bank"

    return None


def _otp_response(text):
    shared = _otp_was_shared(text)
    provider = _extract_payment_provider(text)

    if shared:
        steps = []

        if provider:
            steps.append(
                f"Contact {provider} immediately through its official "
                "app or verified support channel."
            )
        else:
            steps.append(
                "Contact your bank or service provider immediately "
                "through its official app or verified contact details."
            )

        steps.extend([
            "Tell the provider that you disclosed an OTP and ask them "
            "to secure your account.",
            "Ask whether your account needs to be temporarily restricted.",
            "Change your account PIN or password through the official "
            "service, if applicable.",
            "Check recent transactions and report anything you did "
            "not authorize.",
            "Reject unexpected login or payment approvals.",
            "Do not share another OTP, PIN, or password with anyone.",
        ])

        return _make_response(
            "OTP and Password Safety",
            "Act quickly to protect your account",
            (
                "You said that you shared your OTP with someone. "
                "This creates a risk that they could access your account "
                "or approve a transaction. It does not prove that they "
                "have succeeded, but you should secure your account now."
            ),
            steps,
            {
                "incident": "otp_shared",
                "provider": provider,
                "otp_shared": True,
            },
        )

    return _make_response(
        "OTP and Password Safety",
        "Never share your OTP or password",
        (
            "An OTP, PIN, or password is private. Someone asking you "
            "to read out a verification code may be trying to access "
            "your account or approve a transaction."
        ),
        [
            "Never share your OTP, password, or banking PIN.",
            "Do not approve unexpected login or payment requests.",
            "Verify requests through the official app or a trusted number.",
            "If you already shared a code, contact the service provider "
            "immediately.",
            "One question: Have you already shared the OTP, or is someone "
            "only asking you to share it?",
        ],
        {
            "incident": "otp_question",
            "provider": provider,
            "otp_shared": False,
        },
    )


def _clicked_link_response(text):
    entered_password = _contains_any(
        text,
        (
            "entered my password",
            "typed my password",
            "entered password",
            "password enter kiya",
            "password daal diya",
        ),
    )

    entered_bank_details = _contains_any(
        text,
        (
            "entered my bank details",
            "entered card details",
            "entered my card",
            "shared my card details",
            "card details enter",
            "bank details enter",
        ),
    )

    entered_phone = _contains_any(
        text,
        (
            "entered my phone number",
            "entered phone number",
            "shared my phone number",
            "phone number enter",
            "number enter kiya",
        ),
    )

    downloaded_file = _contains_any(
        text,
        (
            "downloaded a file",
            "downloaded an app",
            "installed an app",
            "installed application",
            "app install ki",
            "file download ki",
        ),
    )

    if entered_bank_details:
        answer = (
            "You entered payment or banking information on a suspicious "
            "website. This creates a risk of unauthorized transactions. "
            "Contact your bank immediately."
        )
        steps = [
            "Contact your bank through its official app or verified number.",
            "Explain that you entered banking or card details on a "
            "suspicious website.",
            "Ask whether your card or account needs to be blocked or monitored.",
            "Review recent transactions and report unauthorized activity.",
            "Do not respond to follow-up requests for OTPs.",
        ]

    elif entered_password:
        answer = (
            "Entering your password on a suspicious website may expose "
            "your account. Secure it through the genuine service."
        )
        steps = [
            "Open the official website or app directly.",
            "Change the exposed password immediately.",
            "Sign out of other active sessions if possible.",
            "Enable multi-factor authentication.",
            "Change the same password on other accounts if you reused it.",
        ]

    elif downloaded_file:
        answer = (
            "Downloading or installing a file from a suspicious link "
            "can create a device security risk."
        )
        steps = [
            "Do not open the downloaded file again.",
            "Remove an unfamiliar installed application if you can "
            "do so safely.",
            "Run a security scan using a trusted security application.",
            "Review unusual device permissions and recent activity.",
            "Secure any accounts whose information you entered.",
        ]

    elif entered_phone:
        answer = (
            "Entering your phone number on a suspicious website does "
            "not automatically mean your accounts are compromised. "
            "However, you may receive targeted scam calls or messages."
        )
        steps = [
            "Close the suspicious website.",
            "Never share unexpected OTPs.",
            "Be cautious of calls claiming to represent your bank.",
            "Do not provide additional personal or payment information.",
            "Contact the relevant provider if you notice unauthorized activity.",
        ]

    else:
        answer = (
            "Opening a suspicious link does not automatically mean your "
            "device or account has been compromised. The important thing "
            "is whether you entered information, downloaded a file, "
            "or approved an action."
        )
        steps = [
            "Close the page and do not interact with it further.",
            "Do not enter passwords, OTPs, or payment information.",
            "Do not download files or applications from the website.",
            "Secure any account whose sensitive information you entered.",
            "One question: Did you only open the link, or did you also "
            "enter information or download something?",
        ]

    return _make_response(
        "Suspicious Link Safety",
        "Let's check what happened after you opened the link",
        answer,
        steps,
        {"incident": "suspicious_link"},
    )


def _job_scam_response(text):
    paid = _contains_any(
        text,
        (
            "paid the fee",
            "already paid",
            "sent money",
            "transferred money",
            "payment kar di",
            "paise de diye",
            "fee jama karwa di",
            "paisa transfer kar diya",
        ),
    )

    if paid:
        answer = (
            "You may have encountered an advance-fee scam. Since you "
            "have already paid, focus on limiting any further loss."
        )
        steps = [
            "Do not send any additional money.",
            "Save payment receipts, account details, phone numbers, "
            "messages, and screenshots.",
            "Contact your bank or payment provider immediately and ask "
            "whether the transaction can be investigated or disputed.",
            "Verify the employer independently.",
            "Report suspected fraud to the relevant authorities.",
        ]
    else:
        answer = (
            "A job offer that requires an upfront registration, training, "
            "or security fee can be an advance-fee scam warning sign."
        )
        steps = [
            "Do not pay a registration or processing fee yet.",
            "Verify the employer using independently found contact details.",
            "Check whether the job appears on the company's official "
            "careers page.",
            "Be cautious if they pressure you to pay immediately.",
            "Do not share identity or banking information before verification.",
            "One question: Have you already paid them?",
        ]

    return _make_response(
        "Job and Investment Scams",
        "Verify the offer before sending money",
        answer,
        steps,
        {"incident": "job_scam", "paid": paid},
    )


def _payment_response(text):
    already_paid = _contains_any(
        text,
        (
            "already paid",
            "sent money",
            "payment kar di",
            "paise bhej diye",
            "paise transfer",
            "paisa transfer",
        ),
    )

    answer = (
        "An unexpected payment request or transaction can be a warning "
        "sign of financial fraud. The safest next step depends on "
        "whether you have already sent money."
    )

    if already_paid:
        answer = (
            "If you have already sent money in a suspicious transaction, "
            "contact your bank or payment provider immediately. They may "
            "be able to investigate, although recovery is not guaranteed."
        )

    return _make_response(
        "Payment and Banking Safety",
        "Protect your money",
        answer,
        [
            "Do not send additional money until the recipient is verified.",
            "Check payment information through your bank's official app.",
            "Never share your banking PIN, OTP, or password.",
            "Save payment receipts and relevant conversations.",
            "If you made an unauthorized payment, contact your bank "
            "immediately.",
            "One question: Have you already transferred money?",
        ],
        {"incident": "payment", "paid": already_paid},
    )


def _public_wifi_response(text):
    return _make_response(
        "Public Wi-Fi Safety",
        "Use public Wi-Fi carefully",
        (
            "Public Wi-Fi is not automatically unsafe, but an unknown "
            "network can expose you to privacy and security risks."
        ),
        [
            "Avoid banking on untrusted public networks.",
            "Confirm the network name with the venue.",
            "Use mobile data for sensitive transactions when possible.",
            "Keep your device, browser, and applications updated.",
            "Disable automatic connection to unknown Wi-Fi networks.",
            "A VPN does not make every website trustworthy.",
        ],
        {"incident": "public_wifi"},
    )


def _account_response(text):
    steps = [
        "Change your password using the official website or app.",
        "Enable multi-factor authentication if available.",
        "Sign out of other sessions or devices.",
        "Review recovery details and recent account activity.",
        "Contact the service provider if you cannot regain control.",
    ]

    if _contains_any(
        text,
        ("money stolen", "unauthorized transaction", "money transferred"),
    ):
        steps.insert(
            0,
            "Contact your bank or payment provider immediately through "
            "a verified channel.",
        )

    return _make_response(
        "Account Security",
        "Secure your account immediately",
        (
            "Unexpected account activity may indicate that someone "
            "else has access. Secure the account using its official "
            "website or application."
        ),
        steps,
        {"incident": "account_security"},
    )


def _phishing_response(text):
    prize = _contains_any(
        text,
        ("prize", "won a", "free iphone", "free gift", "delivery fee"),
    )

    if prize:
        answer = (
            "Unexpected prize messages that ask for a delivery fee or "
            "personal information are common scam warning signs. "
            "Do not pay or provide information until the offer is "
            "independently verified."
        )
    else:
        answer = (
            "Phishing messages try to trick people into sharing "
            "information, sending money, or opening harmful links. "
            "Scammers may pretend to represent banks, delivery services, "
            "employers, or people you know."
        )

    return _make_response(
        "Phishing Awareness",
        "Check the message before trusting it",
        answer,
        [
            "Check the sender's email address or phone number carefully.",
            "Be cautious of urgent threats, prizes, and unexpected offers.",
            "Do not open unexpected links or attachments.",
            "Verify requests using the organisation's official website, "
            "app, or phone number.",
            "Never share an OTP, password, or banking PIN.",
            "Save suspicious messages if you need to report them.",
        ],
        {"incident": "phishing"},
    )


def _general_response():
    return _make_response(
        "General Cybersecurity",
        "Tell me a little more about the situation",
        (
            "I can help you understand common online risks and decide "
            "what to do next. I do not want to assume something is a scam "
            "without understanding what happened."
        ),
        [
            "Do not share passwords, OTPs, or banking PINs.",
            "Avoid opening unexpected links or attachments.",
            "Verify suspicious requests through an official channel.",
            "Describe the message, call, website, or payment request "
            "without including private information.",
            "One question: Are you dealing with a message, phone call, "
            "website, account problem, or payment?",
        ],
    )


def get_assistant_response(question):
    """Classify a new question and return appropriate guidance."""

    question = _valid_question(question)
    text = _normalize(question)

    if _otp_was_shared(text):
        return _otp_response(text)

    clicked_keywords = (
        "clicked a link",
        "clicked the link",
        "click kiya",
        "link khol",
        "link open",
        "opened a link",
        "open a link",
        "suspicious link",
        "unknown link",
        "link par click",
        "link open kiya",
    )

    if _contains_any(text, clicked_keywords):
        return _clicked_link_response(text)

    job_keywords = (
        "job offer",
        "job registration",
        "registration fee",
        "job fee",
        "work from home",
        "online job",
        "fake job",
        "job ke liye",
        "naukri",
        "investment offer",
        "guaranteed profit",
        "double your money",
        "investment scheme",
    )

    if _contains_any(text, job_keywords):
        return _job_scam_response(text)

    payment_keywords = (
        "payment scam",
        "fake payment",
        "money transfer",
        "sent money",
        "transferred money",
        "unauthorized transaction",
        "bank transfer",
        "payment kar di",
        "paise bhej diye",
        "paise transfer",
        "paisa transfer",
        "money stolen",
    )

    if _contains_any(text, payment_keywords):
        return _payment_response(text)

    wifi_keywords = (
        "public wi-fi",
        "public wifi",
        "free wifi",
        "open wifi",
        "public network",
        "cafe wifi",
        "airport wifi",
        "public hotspot",
    )

    if _contains_any(text, wifi_keywords):
        return _public_wifi_response(text)

    account_keywords = (
        "hacked",
        "account hack",
        "account compromised",
        "account chori",
        "account access",
        "unauthorized login",
        "unknown login",
        "unknown device",
        "someone logged in",
        "someone accessed my account",
    )

    if _contains_any(text, account_keywords):
        return _account_response(text)

    otp_keywords = (
        "otp",
        "one time password",
        "verification code",
        "pin code",
        "password",
        "passcode",
        "code maang",
        "code mang",
        "otp maang",
        "otp mang",
        "password maang",
        "password mang",
    )

    if _contains_any(text, otp_keywords):
        return _otp_response(text)

    phishing_keywords = (
        "phishing",
        "fake email",
        "suspicious email",
        "suspicious message",
        "scam message",
        "fake message",
        "fraud message",
        "whatsapp par",
        "unknown number",
        "suspicious sms",
        "fake offer",
        "free iphone",
        "delivery fee",
        "prize",
    )

    if _contains_any(text, phishing_keywords):
        return _phishing_response(text)

    return _general_response()


def _is_new_subject(text):
    """Detect a clearly different cybersecurity topic."""

    new_subject_keywords = (
        # Prize and phishing scams
        "free iphone",
        "free gift",
        "delivery fee",
        "won a",
        "i won",
        "prize",
        "phishing",
        "fake email",
        "suspicious email",
        "suspicious message",
        "scam message",

        # Job and investment scams
        "job offer",
        "job registration",
        "registration fee",
        "work from home",
        "online job",
        "investment scheme",
        "guaranteed profit",

        # Suspicious links
        "clicked a link",
        "opened a link",
        "suspicious link",
        "unknown link",

        # Public Wi-Fi
        "public wifi",
        "public wi-fi",
        "public hotspot",
    )

    return _contains_any(text, new_subject_keywords)


def _is_clear_negative_reply(text):
    """Recognize an actual negative answer, not words like 'know'."""

    return bool(
        re.fullmatch(
            r"(?:no|nope|not yet|not at all|"
            r"no i did not|no i haven't|no i have not|"
            r"i did not|i haven't|i have not|"
            r"nahi|nahin|abhi nahi|"
            r"nahi kiya|nahin kiya)",
            text.strip(" .!?"),
        )
    )


def _otp_incident_follow_up(text, context):
    """Continue an incident where an OTP has already been disclosed."""

    provider = context.get("provider") or _extract_payment_provider(text)

    updated_context = {
        "incident": "otp_shared",
        "provider": provider,
        "otp_shared": True,
    }

    # Phone-number questions
    if _contains_any(
        text,
        (
            "phone number",
            "my number",
            "mobile number",
            "sim number",
            "phone no",
            "mera number",
            "mobile number bhi",
        ),
    ):
        return _make_response(
            "OTP and Password Safety",
            "Your phone number alone does not give them your money",
            (
                "Knowing your phone number alone does not normally let "
                "someone access your account or steal your money. "
                "However, because you already shared an OTP, there is "
                "a risk that the caller could use it to access your "
                "account or approve an action. Treat this as urgent."
            ),
            [
                "Contact your payment provider immediately and ask it "
                "to secure your account.",
                "Ask the provider to check for unauthorized access "
                "and transactions.",
                "Change your account PIN through the official service "
                "if it is safe to do so.",
                "Never share another OTP, PIN, or password with the caller.",
                "If your mobile service suddenly stops working, contact "
                "your mobile network operator through its official channel.",
            ],
            updated_context,
        )

    # English and Roman Urdu: what should I do first?
    first_action_phrases = (
        "what should i do first",
        "what do i do first",
        "what first",
        "first step",
        "what should i do now",
        "what do i do now",
        "ab pehle kya karun",
        "sab se pehle",
        "pehle kya karun",
        "ab mujhe kya karna chahiye",
        "ab kya karun",
        "mujhe pehle kya karna chahiye",
        "ab main kya karun",
        "sab se pehle kya karun",
    )

    if _contains_any(text, first_action_phrases):
        first_action = (
            f"Contact {provider} immediately through its official "
            "app or verified support channel."
            if provider
            else "Contact the relevant bank or service provider "
                 "immediately through its official app or verified number."
        )

        return _make_response(
            "OTP and Password Safety",
            "First, secure the account linked to that OTP",
            (
                "Because you already shared the OTP with someone "
                "pretending to be bank staff, your first priority is "
                "to prevent unauthorized access or transactions. "
                "Do not call the suspicious number back."
            ),
            [
                first_action,
                "Tell the provider that you disclosed an OTP to a caller "
                "claiming to represent a bank.",
                "Ask them to secure or temporarily restrict the account "
                "if necessary.",
                "Check your recent transactions and report anything "
                "you do not recognize.",
                "Change your account PIN through the official service "
                "when advised or when you can do so securely.",
                "Save the caller's number and any messages as evidence.",
            ],
            updated_context,
        )

    # Actual money-related questions: use complete word matching.
    if _has_word(
        text,
        ("money", "steal", "stolen", "balance", "paise", "paisa", "account"),
    ):
        return _make_response(
            "OTP and Password Safety",
            "There is a risk, so secure your account now",
            (
                "A phone number by itself is not enough to access most "
                "payment accounts. But because you shared an OTP, the "
                "caller may be able to use that code depending on what "
                "it was issued for. Contact your provider immediately "
                "and check your account activity."
            ),
            [
                "Contact the payment provider through its official "
                "support channel immediately.",
                "Ask it to check for unauthorized logins or transactions.",
                "Ask whether your account should be temporarily restricted.",
                "Change your PIN through the official service if appropriate.",
                "Do not share further OTPs or approve unexpected requests.",
            ],
            updated_context,
        )

    if _is_clear_negative_reply(text):
        return _make_response(
            "OTP and Password Safety",
            "You did the right thing by not sharing the code",
            (
                "If you have not shared the OTP, the caller cannot use "
                "that particular code. Keep it private and end the "
                "suspicious conversation."
            ),
            [
                "Do not share the OTP, PIN, or password.",
                "End the suspicious call.",
                "Contact the organisation through its official channel "
                "if you are concerned.",
                "Reject unexpected login or payment approvals.",
            ],
            updated_context,
        )

    return _make_response(
        "OTP and Password Safety",
        "Let's continue securing your account",
        (
            "I understand that you are describing the same OTP incident. "
            "Since the code was shared, contact the relevant provider "
            "and ask it to secure your account."
        ),
        [
            "Contact your bank or payment provider through its official channel.",
            "Check for transactions or account activity you do not recognize.",
            "Do not share any more verification codes.",
            "Tell me which service issued the OTP so I can tailor the next steps.",
        ],
        updated_context,
    )



def get_contextual_response(question, previous_response=None):
    """Answer follow-up questions while preserving the active incident."""

    question = _valid_question(question)
    text = _normalize(question)

    if not previous_response:
        return get_assistant_response(question)

    context = previous_response.get("incident_context", {})
    category = previous_response.get("category", "")

    # Support older conversation entries.
    if not context and category == "OTP and Password Safety":
        context = {
            "incident": "otp_question",
            "provider": None,
            "otp_shared": False,
        }

    incident = context.get("incident")

    # Switch to a clearly different topic before continuing an old incident.
    if _is_new_subject(text):
        return get_assistant_response(question)

    # Handle a negative answer when someone is asking for an OTP,
    # but the user has not shared it.
    if incident == "otp_question" and _is_clear_negative_reply(text):
        updated_context = {
            "incident": "otp_question",
            "provider": context.get("provider"),
            "otp_shared": False,
        }

        return _make_response(
            "OTP and Password Safety",
            "You did the right thing by not sharing the code",
            (
                "If you have not shared the OTP, the caller cannot use "
                "that particular code. Keep it private and end the "
                "suspicious conversation."
            ),
            [
                "Do not share the OTP, PIN, or password.",
                "End the suspicious call.",
                "Contact the organisation through its official channel "
                "if you are concerned.",
                "Reject unexpected login or payment approvals.",
            ],
            updated_context,
        )

    # Preserve an OTP incident where the user has already shared the code.
    if incident == "otp_shared" or (
        category == "OTP and Password Safety"
        and context.get("otp_shared")
    ):
        return _otp_incident_follow_up(text, context)

    # Job scam payment-provider follow-up.
    if incident == "job_scam":
        provider = _extract_payment_provider(text)

        if provider:
            updated_context = {
                "incident": "job_scam",
                "paid": True,
                "provider": provider,
            }

            return _make_response(
                "Job Scam Follow-up",
                "Contact your payment provider promptly",
                (
                    f"Since you used {provider}, contact its official "
                    "support channel and explain that you may have been "
                    "tricked into paying a job registration fee. Ask "
                    "whether the transaction can be investigated or "
                    "disputed. Recovery is not guaranteed."
                ),
                [
                    f"Contact {provider} using its official app or "
                    "verified contact details.",
                    "Provide the transaction ID, date, amount, and "
                    "recipient details through the official channel.",
                    "Ask whether the payment can be investigated or disputed.",
                    "Save receipts, screenshots, messages, and phone numbers.",
                    "Do not send additional money.",
                    "Never share your PIN, password, or OTP with anyone "
                    "claiming they can recover your money.",
                ],
                updated_context,
            )

    # Suspicious-link follow-up.
    if incident == "suspicious_link":
        only_opened = _contains_any(
            text,
            (
                "only opened",
                "just opened",
                "only clicked",
                "just clicked",
                "did not enter",
                "didn't enter",
                "kuch enter nahi",
                "sirf open",
                "sirf click",
            ),
        )

        if only_opened:
            return _make_response(
                "Suspicious Link Safety",
                "Opening a link does not automatically mean you were hacked",
                (
                    "If you only opened the page and did not enter "
                    "information, download a file, or approve anything, "
                    "that alone does not establish that your account "
                    "or device was compromised."
                ),
                [
                    "Close the page and do not revisit it.",
                    "Do not download files or allow unexpected permissions.",
                    "Keep your browser and device updated.",
                    "Watch for unusual account or device activity.",
                ],
                context,
            )

    # Classify other questions normally.
    return get_assistant_response(question)
