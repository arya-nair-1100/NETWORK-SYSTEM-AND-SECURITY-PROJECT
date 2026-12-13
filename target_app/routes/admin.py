"""Admin routes - unprotected admin endpoint."""

from flask import Blueprint, jsonify
from models import get_admin_stats

admin_bp = Blueprint("admin", __name__)


@admin_bp.route("/api/admin/stats", methods=["GET"])
def admin_stats():
    """
    Admin statistics - UNPROTECTED ADMIN ENDPOINT

    No authentication, no authorization, no role check.
    Anyone can access sensitive system information.

    Exploit: GET /api/admin/stats -> returns admin data
    """
    stats = get_admin_stats()

    return jsonify({
        "success": True,
        "message": "Admin statistics (UNPROTECTED!)",
        "stats": stats
    }), 200


@admin_bp.route("/api/admin/users", methods=["GET"])
def admin_users():
    """List all users with full details - also unprotected."""
    from models import USERS
    return jsonify({
        "success": True,
        "users": list(USERS.values())
    }), 200


@admin_bp.route("/api/admin/debug", methods=["GET"])
def admin_debug():
    """Debug endpoint with verbose information - unprotected."""
    import sys
    import flask

    return jsonify({
        "success": True,
        "debug_info": {
            "python_version": sys.version,
            "flask_version": flask.__version__,
            "environment": "development",
            "secret_key": "dev-secret-key-123",  # Hardcoded secret!
            "database_url": "sqlite:///campus.db",
        }
    }), 200