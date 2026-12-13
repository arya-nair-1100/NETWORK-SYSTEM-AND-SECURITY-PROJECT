"""Integration tests for proxy gateway (single config mode)."""

import pytest
import requests
import time
import os
from typing import Dict, Any


# Test configuration
PROXY_URL = os.getenv("PROXY_URL", "http://localhost:8080")
TARGET_URL = os.getenv("TARGET_URL", "http://localhost:5000")


class TestProxySecurity:
    """Integration tests for proxy security enforcement."""

    @pytest.fixture(autouse=True)
    def setup(self):
        """Setup for each test."""
        self.session = requests.Session()
        self.proxy_url = PROXY_URL
        self.target_url = TARGET_URL

    def _make_request(self, method: str, path: str, **kwargs) -> requests.Response:
        """Make request through proxy."""
        url = f"{self.proxy_url}{path}"
        return self.session.request(method, url, timeout=10, **kwargs)

    def _make_direct_request(self, method: str, path: str, **kwargs) -> requests.Response:
        """Make request directly to target."""
        url = f"{self.target_url}{path}"
        return self.session.request(method, url, timeout=10, **kwargs)

    def test_proxy_blocks_sqli(self):
        """Test that SQL injection is blocked."""
        resp = self._make_request("POST", "/api/login", json={"username": "admin' --", "password": "anything"})
        assert resp.status_code == 403, f"SQLi should be blocked (403), got {resp.status_code}"
        data = resp.json()
        assert "blocked" in data.get("error", "").lower() or "waf" in data.get("error", "").lower()

    def test_proxy_blocks_stored_xss(self):
        """Test that stored XSS is blocked."""
        xss_payload = "<script>alert('XSS')</script>"
        resp = self._make_request("POST", "/api/feedback", json={"name": "Attacker", "message": xss_payload})
        assert resp.status_code == 403, f"Stored XSS should be blocked (403), got {resp.status_code}"

    def test_proxy_blocks_reflected_xss(self):
        """Test that reflected XSS is blocked."""
        xss_payload = "<script>alert('XSS')</script>"
        resp = self._make_request("GET", "/api/search", params={"q": xss_payload})
        assert resp.status_code == 403, f"Reflected XSS should be blocked (403), got {resp.status_code}"

    def test_proxy_blocks_idor(self):
        """Test that IDOR is blocked."""
        resp = self._make_request("GET", "/api/users/1/profile")
        assert resp.status_code == 403, f"IDOR should be blocked (403), got {resp.status_code}"

    def test_proxy_blocks_admin_endpoint(self):
        """Test that admin endpoint is blocked."""
        resp = self._make_request("GET", "/api/admin/stats")
        assert resp.status_code == 403, f"Admin endpoint should be blocked (403), got {resp.status_code}"

    def test_proxy_blocks_docs_endpoint(self):
        """Test that docs endpoint is blocked."""
        resp = self._make_request("GET", "/api/docs")
        assert resp.status_code == 403, f"Docs endpoint should be blocked (403), got {resp.status_code}"

    def test_proxy_rate_limiting(self):
        """Test that rate limiting works (10 requests/min)."""
        rate_limited = False
        for i in range(15):
            resp = self._make_request("POST", "/api/login", json={"username": f"test{i}", "password": "test"})
            if resp.status_code == 429:
                rate_limited = True
                break
        assert rate_limited, "Rate limiting should trigger (10/min limit)"

    def test_proxy_security_headers_present(self):
        """Test that security headers are injected."""
        resp = self._make_request("GET", "/")
        assert "Content-Security-Policy" in resp.headers, "CSP header missing"
        assert "Strict-Transport-Security" in resp.headers, "HSTS header missing"
        assert "X-Frame-Options" in resp.headers, "X-Frame-Options header missing"
        assert "X-Content-Type-Options" in resp.headers, "X-Content-Type-Options header missing"
        assert "Referrer-Policy" in resp.headers, "Referrer-Policy header missing"
        # Server header should be stripped
        assert "Server" not in resp.headers or resp.headers.get("Server") == ""

    def test_proxy_response_filtering(self):
        """Test that stack traces are stripped from error responses."""
        # Trigger an error that would have stack trace
        resp = self._make_request("POST", "/api/login", json={"username": "admin' --", "password": "anything"})
        assert resp.status_code == 403
        # Response should not contain raw stack trace
        content = resp.text.lower()
        assert "traceback" not in content
        assert "file " not in content or ".py" not in content

    def test_security_events_logged(self):
        """Test that security events are logged."""
        # Make a blocked request
        self._make_request("POST", "/api/login", json={"username": "admin' --", "password": "anything"})

        # Check events log
        resp = self._make_request("GET", "/logs/events?limit=10")
        assert resp.status_code == 200
        events = resp.json().get("events", [])
        assert len(events) > 0, "Security events should be logged"

        # Verify blocked event
        blocked_events = [e for e in events if e.get("action") == "blocked"]
        assert len(blocked_events) > 0, "Should have blocked events in log"

    def test_direct_access_bypasses_proxy(self):
        """Test that direct access to target bypasses all protections."""
        # All exploits should succeed directly
        xss_payload = "<script>alert('XSS')</script>"

        # 1. SQLi
        resp = self._make_direct_request("POST", "/api/login", json={"username": "admin' --", "password": "anything"})
        assert resp.status_code == 200
        data = resp.json()
        assert data.get("success") is True

        # 2. Stored XSS
        resp = self._make_direct_request("POST", "/api/feedback", json={"name": "Attacker", "message": xss_payload})
        assert resp.status_code == 201

        # 3. Reflected XSS
        resp = self._make_direct_request("GET", "/api/search", params={"q": xss_payload})
        assert resp.status_code == 200
        data = resp.json()
        assert xss_payload in data.get("message", "") or xss_payload in data.get("query", "")

        # 4. IDOR
        resp = self._make_direct_request("GET", "/api/users/1/profile")
        assert resp.status_code == 200
        data = resp.json()
        assert data.get("user", {}).get("id") == 1

        # 5. Admin endpoint
        resp = self._make_direct_request("GET", "/api/admin/stats")
        assert resp.status_code == 200
        data = resp.json()
        assert data.get("success") is True

        # 6. No rate limiting direct
        for i in range(15):
            resp = self._make_direct_request("POST", "/api/login", json={"username": f"test{i}", "password": "test"})
            assert resp.status_code != 429, "No rate limiting on direct access"

    def test_legitimate_requests_allowed(self):
        """Test that legitimate requests are allowed through."""
        # Valid login
        resp = self._make_request("POST", "/api/login", json={"username": "alice", "password": "password123"})
        assert resp.status_code == 200
        data = resp.json()
        assert data.get("success") is True

        # Valid feedback
        resp = self._make_request("POST", "/api/feedback", json={"name": "Alice", "message": "Great service!"})
        assert resp.status_code == 201

        # Valid search
        resp = self._make_request("GET", "/api/search", params={"q": "campus events"})
        assert resp.status_code == 200

        # Health check
        resp = self._make_request("GET", "/health")
        assert resp.status_code == 200


class TestAuditorIntegration:
    """Integration tests for auditor."""

    @pytest.fixture(autouse=True)
    def setup(self):
        self.proxy_url = PROXY_URL
        self.target_url = TARGET_URL

    def test_audit_via_proxy_returns_high_grade(self):
        """Audit via proxy should return high grade (A/A+)."""
        import sys
        sys.path.insert(0, "/app/auditor_ui")
        from auditor import run_audit

        report = run_audit(self.target_url, self.proxy_url)
        assert report["grade"] in ["A", "A+", "B"], f"Proxy mode should have high grade, got {report['grade']}"

        # Should have mostly info findings (blocked)
        critical = report["summary"]["by_severity"].get("critical", 0)
        high = report["summary"]["by_severity"].get("high", 0)
        assert critical == 0 and high == 0, "Should not have unblocked critical/high via proxy"

    def test_audit_direct_returns_low_grade(self):
        """Audit direct (no proxy) should return low grade (F/D)."""
        import sys
        sys.path.insert(0, "/app/auditor_ui")
        from auditor import run_audit

        report = run_audit(self.target_url, None)  # No proxy
        assert report["grade"] in ["F", "D", "C"], f"Direct mode should have low grade, got {report['grade']}"

        # Should have critical/high findings
        critical = report["summary"]["by_severity"].get("critical", 0)
        high = report["summary"]["by_severity"].get("high", 0)
        assert critical + high > 0, "Should detect vulnerabilities in direct mode"


if __name__ == "__main__":
    pytest.main([__file__, "-v"])