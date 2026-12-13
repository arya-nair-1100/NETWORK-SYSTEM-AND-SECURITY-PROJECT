"""Authentication routes - vulnerable to SQL Injection and no rate limiting."""

from flask import Blueprint, request, jsonify
from models import get_user_by_credentials

auth_bp = Blueprint("auth", __name__)


@auth_bp.route("/api/login", methods=["POST"])
def login():
    """
    Login endpoint - VULNERABLE TO SQL INJECTION

    This simulates a raw SQL query concatenation:
    query = f"SELECT * FROM users WHERE username='{username}' AND password='{password}'"

    Exploit: username: admin' --
    """
    data = request.get_json() or {}
    username = data.get("username", "")
    password = data.get("password", "")

    # Simulate vulnerable SQL query construction (for demonstration)
    # In a real app, this would be: cursor.execute(f"SELECT * FROM users WHERE username='{username}' AND password='{password}'")
    vulnerable_query = f"SELECT * FROM users WHERE username='{username}' AND password='{password}'"

    # Actual authentication (still vulnerable in logic)
    user = get_user_by_credentials(username, password)

    if user:
        return jsonify({
            "success": True,
            "message": "Login successful",
            "user": {"id": user["id"], "username": user["username"], "role": user["role"]},
            "debug_query": vulnerable_query  # Leaks query for demonstration
        }), 200
    else:
        return jsonify({
            "success": False,
            "message": "Invalid credentials",
            "debug_query": vulnerable_query  # Leaks query for demonstration
        }), 401


@auth_bp.route("/api/register", methods=["POST"])
def register():
    """Simple registration endpoint."""
    data = request.get_json() or {}
    username = data.get("username", "")
    password = data.get("password", "")
    email = data.get("email", "")

    if not username or not password:
        return jsonify({"success": False, "message": "Username and password required"}), 400

    # Check if user exists
    for user in __import__("models").USERS.values():
        if user["username"] == username:
            return jsonify({"success": False, "message": "User already exists"}), 409

    # Add new user (in memory only)
    new_id = max(__import__("models").USERS.keys()) + 1
    __import__("models").USERS[new_id] = {
        "id": new_id,
        "username": username,
        "password": password,
        "role": "student",
        "email": email
    }

    return jsonify({"success": True, "message": "Registration successful", "user_id": new_id}), 201