"""User routes - vulnerable to IDOR (Broken Object Level Authorization)."""

from flask import Blueprint, request, jsonify
from models import get_user_by_id

users_bp = Blueprint("users", __name__)


@users_bp.route("/api/users/<int:user_id>/profile", methods=["GET"])
def get_user_profile(user_id: int):
    """
    Get user profile - VULNERABLE TO IDOR

    No authorization check - any user can access any other user's profile
    by simply changing the user_id in the URL.

    Exploit: GET /api/users/1/profile (as user 2) -> returns user 1's data
    """
    user = get_user_by_id(user_id)

    if not user:
        return jsonify({"success": False, "message": "User not found"}), 404

    # VULNERABILITY: No check that requesting user owns this profile
    # No session/token validation
    # No role-based access control

    return jsonify({
        "success": True,
        "user": {
            "id": user["id"],
            "username": user["username"],
            "email": user["email"],
            "role": user["role"]
        }
    }), 200


@users_bp.route("/api/users", methods=["GET"])
def list_users():
    """List all users (admin only in a real app, but unprotected here)."""
    from models import USERS
    return jsonify({
        "success": True,
        "users": [
            {"id": u["id"], "username": u["username"], "role": u["role"]}
            for u in USERS.values()
        ]
    }), 200