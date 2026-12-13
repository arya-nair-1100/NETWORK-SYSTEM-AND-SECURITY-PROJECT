"""In-memory data models for the vulnerable target application."""

# Simulated user database
USERS = {
    1: {"id": 1, "username": "alice", "password": "password123", "role": "student", "email": "alice@campus.edu"},
    2: {"id": 2, "username": "bob", "password": "secret456", "role": "student", "email": "bob@campus.edu"},
    3: {"id": 3, "username": "charlie", "password": "qwerty789", "role": "teacher", "email": "charlie@campus.edu"},
    4: {"id": 4, "username": "admin", "password": "admin123", "role": "admin", "email": "admin@campus.edu"},
}

# Simulated feedback storage (vulnerable to XSS)
FEEDBACK_ENTRIES = []

# Admin statistics
ADMIN_STATS = {
    "total_users": len(USERS),
    "total_feedback": len(FEEDBACK_ENTRIES),
    "system_uptime": "99.9%",
    "database_size": "42 MB",
}


def get_user_by_id(user_id: int):
    """Get user by ID (vulnerable to IDOR - no auth check)."""
    return USERS.get(user_id)


def get_user_by_credentials(username: str, password: str):
    """Get user by credentials (vulnerable to SQLi simulation)."""
    for user in USERS.values():
        if user["username"] == username and user["password"] == password:
            return user
    return None


def add_feedback(name: str, message: str):
    """Add feedback entry (vulnerable to XSS - no sanitization)."""
    entry = {
        "id": len(FEEDBACK_ENTRIES) + 1,
        "name": name,
        "message": message,
        "timestamp": __import__("datetime").datetime.now().isoformat(),
    }
    FEEDBACK_ENTRIES.append(entry)
    return entry


def get_all_feedback():
    """Get all feedback entries."""
    return FEEDBACK_ENTRIES


def get_admin_stats():
    """Get admin statistics (should be protected)."""
    ADMIN_STATS["total_users"] = len(USERS)
    ADMIN_STATS["total_feedback"] = len(FEEDBACK_ENTRIES)
    return ADMIN_STATS