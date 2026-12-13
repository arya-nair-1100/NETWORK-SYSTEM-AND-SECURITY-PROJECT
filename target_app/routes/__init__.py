"""Routes package initialization."""

from .auth import auth_bp
from .users import users_bp
from .feedback import feedback_bp
from .admin import admin_bp

__all__ = ["auth_bp", "users_bp", "feedback_bp", "admin_bp"]