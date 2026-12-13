"""Structured security event logging."""

import json
import os
import threading
from datetime import datetime
from typing import Dict, Any, Optional
from dataclasses import dataclass, asdict
from pathlib import Path


@dataclass
class SecurityEvent:
    """Security event data structure."""
    timestamp: str
    mode: str
    client_ip: str
    method: str
    path: str
    action: str  # "blocked", "allowed", "rate_limited", "error"
    rule_matched: Optional[str] = None
    severity: Optional[str] = None
    details: Optional[Dict[str, Any]] = None

    def to_json(self) -> str:
        """Convert to JSON string."""
        return json.dumps(asdict(self), separators=(",", ":"))

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "SecurityEvent":
        """Create from dictionary."""
        return cls(**data)


class SecurityEventLogger:
    """Thread-safe security event logger writing JSON Lines."""

    def __init__(self, log_file: str = "/app/logs/security_events.json", enabled: bool = True):
        self.log_file = Path(log_file)
        self.enabled = enabled
        self._lock = threading.Lock()

        # Ensure log directory exists
        self.log_file.parent.mkdir(parents=True, exist_ok=True)

    def log(self, event: SecurityEvent):
        """Log security event."""
        if not self.enabled:
            return

        with self._lock:
            with open(self.log_file, "a", encoding="utf-8") as f:
                f.write(event.to_json() + "\n")

    def log_blocked(
        self,
        mode: str,
        client_ip: str,
        method: str,
        path: str,
        rule: str,
        severity: str,
        details: Dict[str, Any] = None
    ):
        """Log blocked request."""
        event = SecurityEvent(
            timestamp=datetime.utcnow().isoformat() + "Z",
            mode=mode,
            client_ip=client_ip,
            method=method,
            path=path,
            action="blocked",
            rule_matched=rule,
            severity=severity,
            details=details
        )
        self.log(event)

    def log_allowed(
        self,
        mode: str,
        client_ip: str,
        method: str,
        path: str,
        details: Dict[str, Any] = None
    ):
        """Log allowed request (for audit trail)."""
        event = SecurityEvent(
            timestamp=datetime.utcnow().isoformat() + "Z",
            mode=mode,
            client_ip=client_ip,
            method=method,
            path=path,
            action="allowed",
            details=details
        )
        self.log(event)

    def log_rate_limited(
        self,
        mode: str,
        client_ip: str,
        method: str,
        path: str,
        retry_after: int
    ):
        """Log rate limited request."""
        event = SecurityEvent(
            timestamp=datetime.utcnow().isoformat() + "Z",
            mode=mode,
            client_ip=client_ip,
            method=method,
            path=path,
            action="rate_limited",
            severity="medium",
            details={"retry_after": retry_after}
        )
        self.log(event)

    def log_error(
        self,
        mode: str,
        client_ip: str,
        method: str,
        path: str,
        error: str
    ):
        """Log proxy error."""
        event = SecurityEvent(
            timestamp=datetime.utcnow().isoformat() + "Z",
            mode=mode,
            client_ip=client_ip,
            method=method,
            path=path,
            action="error",
            severity="high",
            details={"error": error}
        )
        self.log(event)

    def get_recent_events(self, limit: int = 100) -> list:
        """Get recent events from log file."""
        events = []
        try:
            with open(self.log_file, "r", encoding="utf-8") as f:
                lines = f.readlines()
                for line in lines[-limit:]:
                    line = line.strip()
                    if line:
                        try:
                            events.append(json.loads(line))
                        except json.JSONDecodeError:
                            continue
        except FileNotFoundError:
            pass
        return events

    def clear_log(self):
        """Clear the log file."""
        with self._lock:
            self.log_file.write_text("")


# Global logger instance
_security_logger: Optional[SecurityEventLogger] = None
_logger_lock = threading.Lock()


def get_security_logger(log_file: str = None, enabled: bool = True) -> SecurityEventLogger:
    """Get or create global security event logger."""
    global _security_logger
    with _logger_lock:
        if _security_logger is None:
            log_file = log_file or os.getenv("LOG_FILE", "/app/logs/security_events.json")
            _security_logger = SecurityEventLogger(log_file, enabled)
        return _security_logger


def init_security_logger(log_file: str = None, enabled: bool = True) -> SecurityEventLogger:
    """Initialize global security event logger."""
    global _security_logger
    with _logger_lock:
        log_file = log_file or os.getenv("LOG_FILE", "/app/logs/security_events.json")
        _security_logger = SecurityEventLogger(log_file, enabled)
    return _security_logger