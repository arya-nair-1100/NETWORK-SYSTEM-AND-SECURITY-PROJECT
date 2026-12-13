"""Security headers middleware for injecting security headers."""

from typing import Dict, List, Optional


class SecurityHeaders:
    """Security header definitions and injection."""

    # Header configurations per mode
    HEADER_CONFIGS = {
        "student": {
            "Content-Security-Policy": "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'",
            "Strict-Transport-Security": "max-age=31536000; includeSubDomains; preload",
            "X-Frame-Options": "DENY",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "strict-origin-when-cross-origin",
            "Permissions-Policy": "geolocation=(), microphone=(), camera=()",
            "Cross-Origin-Embedder-Policy": "require-corp",
            "Cross-Origin-Opener-Policy": "same-origin",
            "Cross-Origin-Resource-Policy": "same-origin",
        },
        "developer": {
            "Content-Security-Policy": "default-src 'self'; script-src 'self' 'unsafe-inline' 'unsafe-eval'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'",
            "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
            "X-Frame-Options": "SAMEORIGIN",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "strict-origin-when-cross-origin",
        },
        "teacher": {
            "Content-Security-Policy": "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'",
            "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
            "X-Frame-Options": "SAMEORIGIN",
            "X-Content-Type-Options": "nosniff",
        },
        "cysec_pro": {
            "Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'; object-src 'none'",
            "Strict-Transport-Security": "max-age=31536000; includeSubDomains; preload",
            "X-Frame-Options": "DENY",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "no-referrer",
            "Permissions-Policy": "geolocation=(), microphone=(), camera=(), payment=(), usb=()",
            "Cross-Origin-Embedder-Policy": "require-corp",
            "Cross-Origin-Opener-Policy": "same-origin",
            "Cross-Origin-Resource-Policy": "same-origin",
            "Content-Security-Policy-Report-Only": "default-src 'self'; report-uri /csp-report",
        },
    }

    # Headers to remove from proxied responses
    HEADERS_TO_REMOVE = [
        "server",
        "x-powered-by",
        "x-aspnet-version",
        "x-aspnetmvc-version",
        "x-runtime",
        "x-version",
    ]

    def __init__(self, mode: str = "student"):
        self.mode = mode
        self.headers = self.HEADER_CONFIGS.get(mode, self.HEADER_CONFIGS["student"])

    def get_headers(self) -> Dict[str, str]:
        """Get security headers for current mode."""
        return self.headers.copy()

    def apply_to_response(self, response_headers: Dict[str, str]) -> Dict[str, str]:
        """Apply security headers to response, removing unwanted headers."""
        # Remove unwanted headers
        filtered = {k: v for k, v in response_headers.items() if k.lower() not in self.HEADERS_TO_REMOVE}

        # Add security headers
        filtered.update(self.headers)

        return filtered

    @classmethod
    def get_for_mode(cls, mode: str) -> "SecurityHeaders":
        """Get SecurityHeaders instance for mode."""
        return cls(mode)

    @classmethod
    def get_all_configs(cls) -> Dict[str, Dict]:
        """Get all header configurations."""
        return cls.HEADER_CONFIGS.copy()


def inject_security_headers(response_headers: Dict, mode: str) -> Dict:
    """Convenience function to inject security headers."""
    headers = SecurityHeaders.get_for_mode(mode)
    return headers.apply_to_response(response_headers)


def strip_server_header(response_headers: Dict) -> Dict:
    """Remove Server and similar headers."""
    return {k: v for k, v in response_headers.items() if k.lower() not in SecurityHeaders.HEADERS_TO_REMOVE}