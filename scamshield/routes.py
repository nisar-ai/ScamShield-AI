
"""Page routes for the ScamShield AI application."""

from flask import (
    Blueprint,
    current_app,
    jsonify,
    render_template,
    request,
    session,
    redirect,
    url_for,
)
from scamshield.database import (
    record_analysis,
    get_activity_trend,
)

from scamshield.message_analyzer import (
    EXAMPLE_MESSAGE,
    AnalysisError,
    analyze_message,
)

from scamshield.url_analyzer import (
    MAX_URL_LENGTH,
    URLAnalysisError,
    analyze_url,
)

from scamshield.qr_analyzer import (
    MAX_IMAGE_BYTES,
    QRAnalysisError,
    analyze_qr_image,
)

from scamshield.assistant import (
    AssistantError,
    get_contextual_response,
)


# Create the blueprint before defining any routes.
main = Blueprint("main", __name__)
@main.route("/robots.txt")
def robots_txt():
    return (
        "User-agent: *\n"
        "Allow: /\n"
        "Sitemap: https://scam-shield-ai-tawny.vercel.app/sitemap.xml\n"
    ), 200, {"Content-Type": "text/plain; charset=utf-8"}


@main.route("/sitemap.xml")
def sitemap_xml():
    sitemap = """<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
    <url>
        <loc>https://scam-shield-ai-tawny.vercel.app/</loc>
    </url>
</urlset>
"""
    return sitemap, 200, {"Content-Type": "application/xml; charset=utf-8"}


# Dashboard cards
TOOLS = [
    {
        "name": "Message Analyzer",
        "icon": "bi-chat-square-text",
        "summary": (
            "Paste an SMS, email, WhatsApp, or other message. A prototype "
            "rule engine looks for warning signs in English and Roman Urdu."
        ),
        "endpoint": "main.message_analyzer",
    },
    {
        "name": "URL Scanner",
        "icon": "bi-link-45deg",
        "summary": (
            "Inspect suspicious URLs locally without visiting the website."
        ),
        "endpoint": "main.url_scanner",
    },
    {
        "name": "QR Scanner",
        "icon": "bi-qr-code",
        "summary": (
            "Decode QR code images and inspect embedded links without opening them."
        ),
        "endpoint": "main.qr_scanner",
    },
    {
        "name": "AI Cybersecurity Assistant",
        "icon": "bi-chat-dots",
        "summary": (
            "Ask cybersecurity questions and receive practical "
            "safety guidance in a simple format."
        ),
        "endpoint": "main.cybersecurity_assistant",
    },
]




@main.route("/")
def index():
    """Show the dashboard with live analysis statistics."""

    from scamshield.database import (
        get_dashboard_stats,
        get_recent_analyses,
        get_activity_trend,
    )

    stats = get_dashboard_stats()
    recent_analyses = get_recent_analyses(limit=10)
    activity_trend = get_activity_trend(days=7)

    return render_template(
        "index.html",
        tools=TOOLS,
        stats=stats,
        recent_analyses=recent_analyses,
        activity_trend=activity_trend,
    )



@main.route("/message-analyzer", methods=["GET", "POST"])
def message_analyzer():
    """Show the analyzer, or check and record a pasted message."""

    error = None
    analysis = None
    message = ""
    status_code = 200
    max_length = current_app.config["MAX_MESSAGE_LENGTH"]

    if request.method == "POST":
        submitted = request.form.get("message", "")

        if not isinstance(submitted, str):
            submitted = ""

        try:
            analysis = analyze_message(
                submitted,
                max_length=max_length,
            )
            message = analysis.message

            # Save the result, not the original message.
            record_analysis(
                analysis_type="message",
                risk_level=analysis.risk_level,
                risk_score=analysis.heuristic_score,
                warning_count=analysis.indicator_count,
                result_summary=analysis.summary,
            )

        except AnalysisError as exc:
            error = str(exc)
            status_code = 400
            message = submitted.replace("\x00", "").strip()

            if len(message) > max_length:
                message = ""

    return render_template(
        "message_analyzer.html",
        error=error,
        analysis=analysis,
        message=message,
        example_message=EXAMPLE_MESSAGE,
        max_length=max_length,
    ), status_code


@main.route("/url-scanner", methods=["GET", "POST"])
def url_scanner():
    """Inspect a submitted URL without visiting the destination."""

    error = None
    analysis = None
    submitted_url = ""
    status_code = 200

    if request.method == "POST":
        submitted_url = request.form.get("url", "")

        try:
            analysis = analyze_url(
                submitted_url,
                max_length=MAX_URL_LENGTH,
            )

            submitted_url = analysis["url"]

            # Save the analysis result without storing the submitted URL.
            record_analysis(
                analysis_type="url",
                risk_level=analysis["risk_level"],
                risk_score=analysis["score"],
                warning_count=analysis["indicator_count"],
                result_summary=analysis["summary"],
            )

        except URLAnalysisError as exc:
            error = str(exc)
            status_code = 400
            submitted_url = submitted_url.strip()

            if len(submitted_url) > MAX_URL_LENGTH:
                submitted_url = ""

    return render_template(
        "url_scanner.html",
        analysis=analysis,
        error=error,
        submitted_url=submitted_url,
    ), status_code



@main.route("/qr-scanner", methods=["GET", "POST"])
def qr_scanner():
    """Decode an uploaded QR image and inspect embedded web addresses."""

    error = None
    analysis = None
    status_code = 200

    if request.method == "POST":
        uploaded_file = request.files.get("qr_image")

        if uploaded_file is None or not uploaded_file.filename:
            error = "Please select a QR code image."
            status_code = 400

        else:
            image_bytes = uploaded_file.read(MAX_IMAGE_BYTES + 1)

            try:
                analysis = analyze_qr_image(image_bytes)

                # Default values for QR codes containing ordinary text
                # or URLs that could not be analyzed.
                risk_level = "Unknown"
                risk_score = 0
                warning_count = 0

                url_analysis = analysis.get("url_analysis")

                if url_analysis is not None:
                    risk_level = url_analysis["risk_level"]
                    risk_score = url_analysis["score"]
                    warning_count = url_analysis["indicator_count"]

                # Save analysis metadata only.
                # Never store the decoded text or original URL.
                record_analysis(
                    analysis_type="qr",
                    risk_level=risk_level,
                    risk_score=risk_score,
                    warning_count=warning_count,
                    result_summary=analysis["message"],
                )

            except QRAnalysisError as exc:
                error = str(exc)
                status_code = 400

    return render_template(
        "qr_scanner.html",
        analysis=analysis,
        error=error,
    ), status_code


@main.route("/assistant", methods=["GET", "POST"])
def cybersecurity_assistant():
    """Provide a multi-turn cybersecurity conversation."""

    error = None
    conversation = session.get("assistant_conversation", [])

    if request.method == "POST":
        question = request.form.get("question", "")

        if not isinstance(question, str):
            question = ""

        previous_response = None

        # Find the most recent assistant response.
        for message in reversed(conversation):
            if message.get("role") == "assistant":
                previous_response = message.get("response")
                break

        try:
            response = get_contextual_response(
                question,
                previous_response,
            )

            conversation.append({
                "role": "user",
                "content": question.strip(),
            })

            conversation.append({
                "role": "assistant",
                "response": response,
            })

            # Retain only the latest six exchanges.
            conversation = conversation[-12:]

            session["assistant_conversation"] = conversation
            session.modified = True

        except AssistantError as exc:
            error = str(exc)

    return render_template(
        "assistant.html",
        conversation=conversation,
        error=error,
    )


@main.route("/assistant/new", methods=["POST"])
def new_assistant_conversation():
    """Clear the current assistant conversation."""

    session.pop("assistant_conversation", None)

    return redirect(url_for("main.cybersecurity_assistant"))


@main.route("/health")
def health():
    """Report that the web app process is responding."""

    return jsonify(
        status="ok",
        service="ScamShield AI",
    )
