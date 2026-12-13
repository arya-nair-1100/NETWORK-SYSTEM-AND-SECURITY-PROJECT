"""Main Flask application - Vulnerable Campus Portal API."""

from flask import Flask, jsonify, render_template
from routes import auth_bp, users_bp, feedback_bp, admin_bp

app = Flask(__name__)

# Register blueprints
app.register_blueprint(auth_bp)
app.register_blueprint(users_bp)
app.register_blueprint(feedback_bp)
app.register_blueprint(admin_bp)


@app.route("/")
def index():
    """Serve the minimal web frontend."""
    return render_template("index.html")


@app.route("/health")
def health():
    """Health check endpoint."""
    return jsonify({"status": "healthy", "service": "target_app"}), 200


@app.route("/api/docs")
def api_docs():
    """API documentation endpoint (exposed in developer mode)."""
    return jsonify({
        "service": "Campus Portal API",
        "version": "1.0.0",
        "endpoints": {
            "POST /api/login": "User login (vulnerable to SQLi)",
            "POST /api/register": "User registration",
            "GET /api/users/<id>/profile": "User profile (vulnerable to IDOR)",
            "GET /api/users": "List all users",
            "POST /api/feedback": "Submit feedback (vulnerable to Stored XSS)",
            "GET /api/feedback": "List all feedback",
            "GET /feedback/view?message=<xss>": "View feedback (vulnerable to Reflected XSS)",
            "GET /api/search?q=<xss>": "Search (vulnerable to Reflected XSS)",
            "GET /api/admin/stats": "Admin stats (UNPROTECTED)",
            "GET /api/admin/users": "Admin users list (UNPROTECTED)",
            "GET /api/admin/debug": "Debug info (UNPROTECTED)",
        },
        "vulnerabilities": [
            "SQL Injection on /api/login",
            "Stored XSS on /api/feedback",
            "Reflected XSS on /feedback/view and /api/search",
            "IDOR on /api/users/<id>/profile",
            "Missing security headers",
            "Unprotected admin endpoints",
            "No rate limiting on /api/login"
        ]
    }), 200


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)