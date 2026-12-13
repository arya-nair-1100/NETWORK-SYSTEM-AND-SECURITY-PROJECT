"""Automated Security Auditor - Vulnerability Scanner."""

import json
import requests
from typing import Dict, List, Any, Optional
from dataclasses import dataclass, asdict
from urllib.parse import urljoin


@dataclass
class Finding:
    """Security finding."""
    check: str
    severity: str  # "critical", "high", "medium", "low", "info"
    title: str
    description: str
    evidence: str
    remediation: str
    cwe: str
    cvss: float


class SecurityAuditor:
    """Automated vulnerability scanner for OWASP Top 10 checks."""

    # SQLi test payloads
    SQLI_PAYLOADS = [
        "admin' --",
        "' OR '1'='1",
        "' UNION SELECT NULL,NULL,NULL--",
        "'; DROP TABLE users--",
    ]

    # XSS test payloads
    XSS_PAYLOADS = [
        "<script>alert('XSS')</script>",
        "<img src=x onerror=alert('XSS')>",
        "javascript:alert('XSS')",
        "<svg onload=alert('XSS')>",
    ]

    def __init__(self, target_url: str, proxy_url: str = None, timeout: int = 10):
        self.target_url = target_url.rstrip("/")
        self.proxy_url = proxy_url.rstrip("/") if proxy_url else target_url.rstrip("/")
        self.timeout = timeout
        self.session = requests.Session()
        self.findings: List[Finding] = []

    def run_all_checks(self, use_proxy: bool = True) -> Dict[str, Any]:
        """Run all security checks."""
        base_url = self.proxy_url if use_proxy else self.target_url
        self.findings = []

        print(f"[Auditor] Scanning {base_url}...")

        self.check_security_headers(base_url)
        self.check_sqli(base_url)
        self.check_xss(base_url)
        self.check_idor(base_url)
        self.check_admin_exposure(base_url)
        self.check_rate_limiting(base_url)

        return self.generate_report()

    def check_security_headers(self, base_url: str):
        """Check for missing security headers."""
        try:
            resp = self.session.get(base_url + "/", timeout=self.timeout)
            headers = {k.lower(): v for k, v in resp.headers.items()}

            checks = [
                ("content-security-policy", "CSP", "Missing Content Security Policy",
                 "Implement CSP header to prevent XSS", "CWE-693", 5.3),
                ("strict-transport-security", "HSTS", "Missing HSTS Header",
                 "Add Strict-Transport-Security header", "CWE-319", 4.3),
                ("x-frame-options", "X-Frame-Options", "Missing X-Frame-Options",
                 "Add X-Frame-Options: DENY or SAMEORIGIN", "CWE-1021", 4.3),
                ("x-content-type-options", "X-Content-Type-Options", "Missing X-Content-Type-Options",
                 "Add X-Content-Type-Options: nosniff", "CWE-16", 3.1),
            ]

            for header_key, header_name, title, remediation, cwe, cvss in checks:
                if header_key not in headers:
                    self.findings.append(Finding(
                        check="security_headers",
                        severity="medium",
                        title=f"Missing {header_name} Header",
                        description=f"The {header_name} security header is not present in responses.",
                        evidence=f"Header '{header_name}' not found in response headers",
                        remediation=remediation,
                        cwe=cwe,
                        cvss=cvss
                    ))

            # Check for verbose Server header
            if "server" in headers and len(headers["server"]) > 10:
                self.findings.append(Finding(
                    check="security_headers",
                    severity="low",
                    title="Verbose Server Header",
                    description="Server header reveals detailed version information.",
                    evidence=f"Server: {headers['server']}",
                    remediation="Configure server to hide version details",
                    cwe="CWE-200",
                    cvss=2.1
                ))

        except Exception as e:
            self.findings.append(Finding(
                check="security_headers",
                severity="info",
                title="Security Headers Check Failed",
                description=f"Could not check security headers: {e}",
                evidence=str(e),
                remediation="Ensure target is accessible",
                cwe="CWE-754",
                cvss=0.0
            ))

    def check_sqli(self, base_url: str):
        """Check for SQL Injection vulnerabilities."""
        endpoint = "/api/login"
        url = base_url + endpoint

        for payload in self.SQLI_PAYLOADS:
            try:
                resp = self.session.post(
                    url,
                    json={"username": payload, "password": "test"},
                    timeout=self.timeout
                )

                # Check for successful bypass or error leakage
                if resp.status_code == 200:
                    data = resp.json()
                    if data.get("success"):
                        self.findings.append(Finding(
                            check="sqli",
                            severity="critical",
                            title="SQL Injection on Login Endpoint",
                            description="Authentication bypass via SQL injection in login form.",
                            evidence=f"Payload '{payload}' returned success: {json.dumps(data)}",
                            remediation="Use parameterized queries / prepared statements",
                            cwe="CWE-89",
                            cvss=9.8
                        ))
                        return
                    elif "debug_query" in data and payload in data["debug_query"]:
                        self.findings.append(Finding(
                            check="sqli",
                            severity="high",
                            title="SQL Query Leakage in Error Response",
                            description="Raw SQL query reflected in error responses.",
                            evidence=f"Query leaked: {data['debug_query']}",
                            remediation="Disable debug output in production; use parameterized queries",
                            cwe="CWE-209",
                            cvss=7.5
                        ))
                        return

            except Exception:
                continue

        # No SQLi found
        self.findings.append(Finding(
            check="sqli",
            severity="info",
            title="SQL Injection Not Detected",
            description="Tested SQLi payloads were blocked or did not succeed.",
            evidence="All test payloads returned authentication failure",
            remediation="Continue using parameterized queries",
            cwe="CWE-89",
            cvss=0.0
        ))

    def check_xss(self, base_url: str):
        """Check for XSS vulnerabilities."""
        # Test Stored XSS on feedback endpoint
        stored_xss_found = False
        for payload in self.XSS_PAYLOADS:
            try:
                # Submit feedback
                resp = self.session.post(
                    base_url + "/api/feedback",
                    json={"name": "Auditor", "message": payload},
                    timeout=self.timeout
                )

                if resp.status_code == 201:
                    # Check if stored
                    list_resp = self.session.get(base_url + "/api/feedback", timeout=self.timeout)
                    if list_resp.status_code == 200:
                        feedback = list_resp.json().get("feedback", [])
                        for entry in feedback:
                            if payload in entry.get("message", ""):
                                self.findings.append(Finding(
                                    check="xss",
                                    severity="high",
                                    title="Stored XSS on Feedback Endpoint",
                                    description="User-supplied input stored and returned without sanitization.",
                                    evidence=f"Payload '{payload}' stored and returned in feedback list",
                                    remediation="Sanitize/escape user input on output; implement CSP",
                                    cwe="CWE-79",
                                    cvss=8.2
                                ))
                                stored_xss_found = True
                                break

                if stored_xss_found:
                    break
            except Exception:
                continue

        # Test Reflected XSS on search endpoint
        reflected_xss_found = False
        for payload in self.XSS_PAYLOADS:
            try:
                resp = self.session.get(
                    base_url + "/api/search",
                    params={"q": payload},
                    timeout=self.timeout
                )

                if resp.status_code == 200:
                    data = resp.json()
                    if payload in data.get("message", "") or payload in data.get("query", ""):
                        self.findings.append(Finding(
                            check="xss",
                            severity="medium",
                            title="Reflected XSS on Search Endpoint",
                            description="User input reflected in JSON response without escaping.",
                            evidence=f"Payload '{payload}' reflected in response: {json.dumps(data)}",
                            remediation="Escape user input in responses; set proper Content-Type",
                            cwe="CWE-79",
                            cvss=6.1
                        ))
                        reflected_xss_found = True
                        break
            except Exception:
                continue

        if not stored_xss_found and not reflected_xss_found:
            self.findings.append(Finding(
                check="xss",
                severity="info",
                title="XSS Not Detected",
                description="Tested XSS payloads were blocked or sanitized.",
                evidence="All test payloads were neutralized",
                remediation="Continue input validation and output encoding",
                cwe="CWE-79",
                cvss=0.0
            ))

    def check_idor(self, base_url: str):
        """Check for IDOR (Broken Object Level Authorization)."""
        try:
            # Try to access user 1's profile without auth
            resp = self.session.get(base_url + "/api/users/1/profile", timeout=self.timeout)

            if resp.status_code == 200:
                data = resp.json()
                user = data.get("user", {})
                if user.get("id") == 1 and "email" in user:
                    self.findings.append(Finding(
                        check="idor",
                        severity="high",
                        title="IDOR - Broken Object Level Authorization",
                        description="User profiles accessible without authorization checks.",
                        evidence=f"Accessed user 1 profile: {json.dumps(user)}",
                        remediation="Implement proper authorization checks; verify resource ownership",
                        cwe="CWE-639",
                        cvss=7.5
                    ))
                    return
        except Exception:
            pass

        self.findings.append(Finding(
            check="idor",
            severity="info",
            title="IDOR Not Detected",
            description="User profile access properly restricted.",
            evidence="Unauthorized access to user profile was blocked",
            remediation="Continue enforcing object-level authorization",
            cwe="CWE-639",
            cvss=0.0
        ))

    def check_admin_exposure(self, base_url: str):
        """Check for unprotected admin endpoints."""
        admin_endpoints = [
            "/api/admin/stats",
            "/api/admin/users",
            "/api/admin/debug",
        ]

        exposed = []
        for endpoint in admin_endpoints:
            try:
                resp = self.session.get(base_url + endpoint, timeout=self.timeout)
                if resp.status_code == 200:
                    data = resp.json()
                    if data.get("success"):
                        exposed.append(endpoint)
            except Exception:
                continue

        if exposed:
            self.findings.append(Finding(
                check="admin_exposure",
                severity="critical",
                title="Unprotected Admin Endpoints",
                description="Administrative endpoints accessible without authentication.",
                evidence=f"Exposed endpoints: {', '.join(exposed)}",
                remediation="Add authentication and role-based access control to admin endpoints",
                cwe="CWE-284",
                cvss=9.1
            ))
        else:
            self.findings.append(Finding(
                check="admin_exposure",
                severity="info",
                title="Admin Endpoints Protected",
                description="Admin endpoints properly secured.",
                evidence="All admin endpoints returned 403/401 or were blocked",
                remediation="Continue enforcing admin access controls",
                cwe="CWE-284",
                cvss=0.0
            ))

    def check_rate_limiting(self, base_url: str):
        """Check for rate limiting on login endpoint."""
        endpoint = "/api/login"
        url = base_url + endpoint

        rate_limited = False
        for i in range(15):
            try:
                resp = self.session.post(
                    url,
                    json={"username": f"test{i}", "password": "test"},
                    timeout=3
                )
                if resp.status_code == 429:
                    rate_limited = True
                    break
            except Exception:
                continue

        if not rate_limited:
            self.findings.append(Finding(
                check="rate_limiting",
                severity="high",
                title="Missing Rate Limiting on Login",
                description="No rate limiting detected on authentication endpoint.",
                evidence="15 rapid login attempts all processed without 429 response",
                remediation="Implement rate limiting (e.g., 5 requests/minute per IP)",
                cwe="CWE-307",
                cvss=7.5
            ))
        else:
            self.findings.append(Finding(
                check="rate_limiting",
                severity="info",
                title="Rate Limiting Active",
                description="Rate limiting detected on login endpoint.",
                evidence="Received 429 response after multiple attempts",
                remediation="Continue enforcing rate limits",
                cwe="CWE-307",
                cvss=0.0
            ))

    def calculate_grade(self) -> str:
        """Calculate security grade based on findings."""
        # Count findings by severity (excluding info)
        critical = sum(1 for f in self.findings if f.severity == "critical")
        high = sum(1 for f in self.findings if f.severity == "high")
        medium = sum(1 for f in self.findings if f.severity == "medium")
        low = sum(1 for f in self.findings if f.severity == "low")

        # Grading logic
        if critical > 0:
            return "F"
        elif high >= 3:
            return "F"
        elif high >= 2:
            return "D"
        elif high == 1 and medium >= 2:
            return "D"
        elif high == 1:
            return "C"
        elif medium >= 3:
            return "C"
        elif medium >= 2:
            return "B"
        elif medium == 1:
            return "B"
        elif low >= 2:
            return "A"
        elif low >= 1:
            return "A"
        else:
            return "A+"

    def generate_report(self) -> Dict[str, Any]:
        """Generate audit report."""
        grade = self.calculate_grade()

        # Count by severity
        severity_counts = {}
        for f in self.findings:
            severity_counts[f.severity] = severity_counts.get(f.severity, 0) + 1

        return {
            "grade": grade,
            "target": self.target_url,
            "proxy_used": self.proxy_url != self.target_url,
            "summary": {
                "total_findings": len(self.findings),
                "by_severity": severity_counts,
            },
            "findings": [asdict(f) for f in self.findings],
        }


def run_audit(target_url: str, proxy_url: str = None) -> Dict[str, Any]:
    """Convenience function to run audit."""
    auditor = SecurityAuditor(target_url, proxy_url)
    return auditor.run_all_checks()


if __name__ == "__main__":
    import sys
    target = sys.argv[1] if len(sys.argv) > 1 else "http://localhost:8080"
    proxy = sys.argv[2] if len(sys.argv) > 2 else target

    result = run_audit(target, proxy)
    print(json.dumps(result, indent=2))