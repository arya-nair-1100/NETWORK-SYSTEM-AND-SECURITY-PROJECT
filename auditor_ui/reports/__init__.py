"""Report formatters for different roles."""

from typing import Dict, Any, List


def format_for_student(report: Dict[str, Any]) -> Dict[str, Any]:
    """Format report for Student role - Educational explanations."""
    formatted = {
        "role": "student",
        "grade": report["grade"],
        "summary": f"Security Grade: {report['grade']}",
        "explanation": _get_grade_explanation(report["grade"]),
        "findings": [],
        "learning_resources": _get_learning_resources()
    }

    for finding in report["findings"]:
        if finding["severity"] == "info":
            continue

        formatted["findings"].append({
            "title": finding["title"],
            "severity": finding["severity"],
            "what_happened": finding["description"],
            "why_it_matters": _get_educational_context(finding["check"]),
            "how_to_fix": finding["remediation"],
            "real_world_example": _get_real_world_example(finding["check"]),
        })

    return formatted


def format_for_developer(report: Dict[str, Any]) -> Dict[str, Any]:
    """Format report for Developer role - Code/header fix snippets."""
    formatted = {
        "role": "developer",
        "grade": report["grade"],
        "summary": f"Security Grade: {report['grade']} - {report['summary']['total_findings']} findings",
        "findings": [],
        "fix_snippets": _get_fix_snippets()
    }

    for finding in report["findings"]:
        if finding["severity"] == "info":
            continue

        formatted["findings"].append({
            "title": finding["title"],
            "severity": finding["severity"],
            "cwe": finding["cwe"],
            "cvss": finding["cvss"],
            "evidence": finding["evidence"],
            "remediation": finding["remediation"],
            "code_fix": _get_code_fix(finding["check"]),
            "config_fix": _get_config_fix(finding["check"]),
        })

    return formatted


def format_for_teacher(report: Dict[str, Any]) -> Dict[str, Any]:
    """Format report for Teacher role - Lab rubric."""
    formatted = {
        "role": "teacher",
        "grade": report["grade"],
        "summary": f"Lab Assessment: {report['grade']}",
        "rubric": [],
        "overall_feedback": _get_teacher_feedback(report["grade"])
    }

    checks = [
        ("security_headers", "Security Headers", "Verify CSP, HSTS, X-Frame-Options, X-Content-Type-Options present"),
        ("sqli", "SQL Injection", "Test login bypass with ' OR '1'='1"),
        ("xss", "Cross-Site Scripting", "Test stored/reflected XSS payloads"),
        ("idor", "IDOR", "Access /api/users/1/profile without auth"),
        ("admin_exposure", "Admin Exposure", "Access /api/admin/stats without auth"),
        ("rate_limiting", "Rate Limiting", "Burst 15 requests to /api/login"),
    ]

    for check_key, title, description in checks:
        finding = next((f for f in report["findings"] if f["check"] == check_key), None)
        if finding:
            passed = finding["severity"] == "info"
            formatted["rubric"].append({
                "exercise": title,
                "description": description,
                "status": "PASS" if passed else "FAIL",
                "severity": finding["severity"],
                "expected": "Blocked by proxy" if not passed else "Properly secured",
                "actual": finding["description"],
                "points": 10 if passed else 0,
            })

    total_points = sum(item["points"] for item in formatted["rubric"])
    formatted["score"] = f"{total_points}/{len(formatted['rubric']) * 10}"

    return formatted


def format_for_cysec_pro(report: Dict[str, Any]) -> Dict[str, Any]:
    """Format report for CySec Pro role - Raw JSON/CVSS telemetry."""
    return {
        "role": "cysec_pro",
        "grade": report["grade"],
        "target": report["target"],
        "proxy_used": report["proxy_used"],
        "summary": report["summary"],
        "findings": report["findings"],
        "telemetry": {
            "scan_timestamp": __import__("datetime").datetime.utcnow().isoformat() + "Z",
            "scanner_version": "1.0.0",
            "checks_performed": list(set(f["check"] for f in report["findings"])),
        }
    }


def _get_grade_explanation(grade: str) -> str:
    explanations = {
        "A+": "Excellent! All security controls are properly enforced.",
        "A": "Very good. Minor improvements possible.",
        "B": "Good. Some security headers or controls missing.",
        "C": "Fair. Significant vulnerabilities present.",
        "D": "Poor. Critical vulnerabilities exposed.",
        "F": "Failing. Multiple critical vulnerabilities unprotected.",
    }
    return explanations.get(grade, "Unknown grade")


def _get_educational_context(check: str) -> str:
    contexts = {
        "security_headers": "Security headers tell browsers how to behave securely. Without them, attackers can more easily exploit XSS, clickjacking, and other client-side attacks.",
        "sqli": "SQL Injection allows attackers to manipulate database queries. This can lead to data theft, authentication bypass, or complete database compromise.",
        "xss": "Cross-Site Scripting lets attackers inject malicious scripts that run in victims' browsers. This can steal sessions, deface sites, or distribute malware.",
        "idor": "Insecure Direct Object References occur when an application exposes internal object references without authorization checks. Users can access data they shouldn't.",
        "admin_exposure": "Unprotected admin endpoints give attackers full control over the application. Always require authentication and authorization for admin functions.",
        "rate_limiting": "Without rate limiting, attackers can brute-force passwords, enumerate users, or cause denial of service.",
    }
    return contexts.get(check, "This vulnerability allows attackers to compromise the application.")


def _get_real_world_example(check: str) -> str:
    examples = {
        "security_headers": "2019: Capital One breach - misconfigured WAF allowed SSRF to access metadata service.",
        "sqli": "2008: Heartland Payment Systems - SQLi led to 130M credit cards stolen.",
        "xss": "2018: British Airways - Magecart XSS injected into payment page stole 380k customer records.",
        "idor": "2019: First American Financial - IDOR exposed 885M mortgage documents.",
        "admin_exposure": "2021: Microsoft Power Apps - Misconfigured OData API exposed 38M records.",
        "rate_limiting": "2021: LinkedIn - No rate limiting allowed scraping of 700M user profiles.",
    }
    return examples.get(check, "Real-world breaches have occurred due to this vulnerability.")


def _get_learning_resources() -> List[Dict[str, str]]:
    return [
        {"title": "OWASP Top 10", "url": "https://owasp.org/www-project-top-ten/"},
        {"title": "OWASP Cheat Sheet Series", "url": "https://cheatsheetseries.owasp.org/"},
        {"title": "PortSwigger Web Security Academy", "url": "https://portswigger.net/web-security"},
        {"title": "MDN Web Security", "url": "https://developer.mozilla.org/en-US/docs/Web/Security"},
    ]


def _get_fix_snippets() -> Dict[str, str]:
    return {
        "security_headers": """
# Flask - Add security headers
@app.after_request
def add_security_headers(response):
    response.headers['Content-Security-Policy'] = "default-src 'self'"
    response.headers['Strict-Transport-Security'] = 'max-age=31536000; includeSubDomains'
    response.headers['X-Frame-Options'] = 'DENY'
    response.headers['X-Content-Type-Options'] = 'nosniff'
    return response
""",
        "sqli": """
# Use parameterized queries (Python/psycopg2)
cursor.execute("SELECT * FROM users WHERE username=%s AND password=%s", (username, password))

# Or use ORM (SQLAlchemy)
user = User.query.filter_by(username=username).first()
if user and user.check_password(password):
    login_user(user)
""",
        "xss": """
# Flask - Escape output in templates (auto-enabled in Jinja2)
{{ user_input | safe }}  # DON'T use |safe filter!
{{ user_input }}  # Auto-escaped by default

# For API responses, ensure proper Content-Type
return jsonify(data)  # Sets application/json
""",
        "idor": """
# Add authorization check
@app.route('/api/users/<int:user_id>/profile')
@login_required
def get_profile(user_id):
    if current_user.id != user_id and not current_user.is_admin:
        return jsonify({"error": "Forbidden"}), 403
    return jsonify(get_user(user_id))
""",
        "admin_exposure": """
# Require admin role
from functools import wraps

def admin_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if not current_user.is_admin:
            return jsonify({"error": "Admin required"}), 403
        return f(*args, **kwargs)
    return decorated

@app.route('/api/admin/stats')
@login_required
@admin_required
def admin_stats():
    return jsonify(get_stats())
""",
        "rate_limiting": """
# Flask-Limiter
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address

limiter = Limiter(
    app,
    key_func=get_remote_address,
    default_limits=["200 per day", "50 per hour"]
)

@app.route('/api/login', methods=['POST'])
@limiter.limit("5 per minute")
def login():
    ...
""",
    }


def _get_code_fix(check: str) -> str:
    snippets = _get_fix_snippets()
    return snippets.get(check, "# No specific code fix available")


def _get_config_fix(check: str) -> str:
    configs = {
        "security_headers": """
# Nginx
add_header Content-Security-Policy "default-src 'self';";
add_header Strict-Transport-Security "max-age=31536000; includeSubDomains";
add_header X-Frame-Options "DENY";
add_header X-Content-Type-Options "nosniff";

# Apache
Header always set Content-Security-Policy "default-src 'self';"
Header always set Strict-Transport-Security "max-age=31536000; includeSubDomains"
Header always set X-Frame-Options "DENY"
Header always set X-Content-Type-Options "nosniff"
""",
        "sqli": "# Use prepared statements in all database queries",
        "xss": "# Set Content-Security-Policy header; escape all output",
        "idor": "# Implement RBAC/ABAC; verify resource ownership on every request",
        "admin_exposure": "# Add authentication middleware; require admin role",
        "rate_limiting": "# Configure rate limiter: 5 req/min for auth endpoints",
    }
    return configs.get(check, "# No specific config fix available")


def _get_teacher_feedback(grade: str) -> str:
    feedback = {
        "A+": "Excellent work! The proxy correctly enforces all security policies.",
        "A": "Great job! Minor configuration tweaks could improve the score.",
        "B": "Good understanding. Review the failed checks and adjust proxy rules.",
        "C": "Fair attempt. Several key protections are missing - review WAF rules.",
        "D": "Needs improvement. Critical vulnerabilities are not being blocked.",
        "F": "Incomplete. The proxy is not enforcing security policies effectively.",
    }
    return feedback.get(grade, "Grade not recognized")