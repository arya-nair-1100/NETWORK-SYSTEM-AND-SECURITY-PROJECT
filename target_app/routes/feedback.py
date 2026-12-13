"""Feedback routes - vulnerable to Reflected/Stored XSS."""

from flask import Blueprint, request, jsonify, render_template_string
from models import add_feedback, get_all_feedback

feedback_bp = Blueprint("feedback", __name__)


@feedback_bp.route("/api/feedback", methods=["POST"])
def submit_feedback():
    """
    Submit feedback - VULNERABLE TO STORED XSS

    User input stored and later rendered without sanitization.
    Exploit: message: <script>alert('XSS')</script>
    """
    data = request.get_json() or {}
    name = data.get("name", "Anonymous")
    message = data.get("message", "")

    if not message:
        return jsonify({"success": False, "message": "Message required"}), 400

    # VULNERABILITY: No input sanitization - stored as-is
    entry = add_feedback(name, message)

    return jsonify({
        "success": True,
        "message": "Feedback submitted",
        "entry": entry
    }), 201


@feedback_bp.route("/api/feedback", methods=["GET"])
def list_feedback():
    """
    List all feedback - VULNERABLE TO STORED XSS

    Returns raw user input that will be rendered by frontend.
    """
    entries = get_all_feedback()
    return jsonify({
        "success": True,
        "feedback": entries
    }), 200


@feedback_bp.route("/feedback/view", methods=["GET"])
def view_feedback_page():
    """
    Render feedback page - VULNERABLE TO REFLECTED XSS

    Uses render_template_string with unsanitized user input.
    Exploit: /feedback/view?message=<script>alert('Reflected XSS')</script>
    """
    message = request.args.get("message", "")

    # VULNERABILITY: render_template_string with user input
    template = f"""
    <html>
    <head><title>Feedback View</title></head>
    <body>
        <h1>Feedback Message</h1>
        <div>{message}</div>
        <a href="/">Back to Home</a>
    </body>
    </html>
    """
    return render_template_string(template)


@feedback_bp.route("/api/search", methods=["GET"])
def search():
    """
    Search endpoint - VULNERABLE TO REFLECTED XSS

    Reflects search query in response without escaping.
    Exploit: /api/search?q=<script>alert('XSS')</script>
    """
    query = request.args.get("q", "")

    # VULNERABILITY: Direct reflection of user input
    return jsonify({
        "success": True,
        "query": query,
        "results": [],
        "message": f"Search results for: {query}"
    }), 200