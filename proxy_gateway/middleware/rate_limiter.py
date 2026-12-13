"""Rate limiting middleware with token bucket algorithm."""

import time
import threading
from typing import Dict, Tuple, Optional
from dataclasses import dataclass, field
from collections import defaultdict


@dataclass
class TokenBucket:
    """Token bucket for rate limiting."""
    capacity: int
    refill_rate: float  # tokens per second
    tokens: float = field(init=False)
    last_refill: float = field(init=False)
    _lock: threading.Lock = field(default_factory=threading.Lock, init=False)

    def __post_init__(self):
        self.tokens = float(self.capacity)
        self.last_refill = time.time()

    def consume(self, tokens: int = 1) -> bool:
        """Try to consume tokens. Returns True if successful."""
        with self._lock:
            now = time.time()
            # Refill tokens based on elapsed time
            elapsed = now - self.last_refill
            self.tokens = min(self.capacity, self.tokens + elapsed * self.refill_rate)
            self.last_refill = now

            if self.tokens >= tokens:
                self.tokens -= tokens
                return True
            return False

    def get_retry_after(self) -> int:
        """Get seconds until next token available."""
        with self._lock:
            if self.tokens >= 1:
                return 0
            return int((1 - self.tokens) / self.refill_rate) + 1


class RateLimiter:
    """In-memory rate limiter with per-key token buckets."""

    def __init__(self, requests: int = 60, window: int = 60):
        """
        Initialize rate limiter.

        Args:
            requests: Maximum requests allowed
            window: Time window in seconds
        """
        self.requests = requests
        self.window = window
        self.refill_rate = requests / window
        self._buckets: Dict[str, TokenBucket] = {}
        self._lock = threading.Lock()

    def _get_bucket(self, key: str) -> TokenBucket:
        """Get or create token bucket for key."""
        with self._lock:
            if key not in self._buckets:
                self._buckets[key] = TokenBucket(self.requests, self.refill_rate)
            return self._buckets[key]

    def check_limit(self, key: str, tokens: int = 1) -> Tuple[bool, Dict]:
        """
        Check if request is within rate limit.

        Returns:
            Tuple of (allowed: bool, info: dict with limit, remaining, reset)
        """
        bucket = self._get_bucket(key)
        allowed = bucket.consume(tokens)

        info = {
            "limit": self.requests,
            "remaining": max(0, int(bucket.tokens)),
            "reset": int(time.time()) + bucket.get_retry_after(),
            "retry_after": bucket.get_retry_after() if not allowed else 0
        }

        return allowed, info

    def get_limit_info(self, key: str) -> Dict:
        """Get current limit info without consuming."""
        bucket = self._get_bucket(key)
        return {
            "limit": self.requests,
            "remaining": max(0, int(bucket.tokens)),
            "reset": int(time.time()) + bucket.get_retry_after()
        }

    def reset(self, key: str = None):
        """Reset bucket(s)."""
        with self._lock:
            if key:
                self._buckets.pop(key, None)
            else:
                self._buckets.clear()


# Global rate limiter instances per configuration
_rate_limiters: Dict[str, RateLimiter] = {}
_rate_limiter_lock = threading.Lock()


def get_rate_limiter(requests: int, window: int) -> RateLimiter:
    """Get or create rate limiter instance."""
    key = f"{requests}:{window}"
    with _rate_limiter_lock:
        if key not in _rate_limiters:
            _rate_limiters[key] = RateLimiter(requests, window)
        return _rate_limiters[key]


class RateLimitConfig:
    """Rate limit configuration per mode."""

    CONFIGS = {
        "student": {"requests": 5, "window": 60},
        "developer": {"requests": 30, "window": 60},
        "teacher": {"requests": 60, "window": 60},
        "cysec_pro": {"requests": 10, "window": 60},
        "passthrough": {"requests": 1000, "window": 60},
    }

    @classmethod
    def get_limiter(cls, mode: str) -> RateLimiter:
        """Get rate limiter for mode."""
        config = cls.CONFIGS.get(mode, cls.CONFIGS["student"])
        return get_rate_limiter(config["requests"], config["window"])

    @classmethod
    def get_config(cls, mode: str) -> Dict:
        """Get rate limit config for mode."""
        return cls.CONFIGS.get(mode, cls.CONFIGS["student"])