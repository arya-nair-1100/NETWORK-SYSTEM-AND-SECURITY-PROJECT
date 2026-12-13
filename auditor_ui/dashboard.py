"""Streamlit Dashboard for Security Auditor."""

import streamlit as st
import requests
import json
import time
from datetime import datetime
from typing import Dict, Any, Optional
import sys
import os

# Add parent directory to path for imports
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from auditor import SecurityAuditor, run_audit
from reports import format_for_cysec_pro


# Page configuration
st.set_page_config(
    page_title="Security Auditor Dashboard",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

# Custom CSS
st.markdown("""
<style>
    .grade-box {
        padding: 1rem;
        border-radius: 8px;
        text-align: center;
        font-size: 2.5rem;
        font-weight: bold;
        margin: 1rem 0;
    }
    .grade-A-plus { background: #1b5e20; color: #c8e6c9; }
    .grade-A { background: #2e7d32; color: #c8e6c9; }
    .grade-B { background: #f9a825; color: #fff; }
    .grade-C { background: #f57c00; color: #fff; }
    .grade-D { background: #e65100; color: #fff; }
    .grade-F { background: #b71c1c; color: #fff; }
    .metric-card {
        background: #f5f5f5;
        border-radius: 8px;
        padding: 1rem;
        text-align: center;
    }
    .stButton > button {
        width: 100%;
    }
</style>
""", unsafe_allow_html=True)


# Configuration
TARGET_URL = os.getenv("TARGET_URL", "http://target_app:5000")
PROXY_URL = os.getenv("PROXY_URL", "http://proxy_gateway:8080")


def run_security_audit(use_proxy: bool = True) -> Dict[str, Any]:
    """Run security audit."""
    try:
        auditor = SecurityAuditor(TARGET_URL, PROXY_URL if use_proxy else None)
        return auditor.run_all_checks(use_proxy=use_proxy)
    except Exception as e:
        st.error(f"Audit failed: {e}")
        return {"grade": "F", "findings": [], "summary": {"by_severity": {}}}


def render_grade_badge(grade: str):
    """Render grade badge."""
    grade_class = grade.replace("+", "-plus")
    st.markdown(f'<div class="grade-box grade-{grade_class}">{grade}</div>', unsafe_allow_html=True)


def render_findings_detailed(findings: list):
    """Render findings with full details."""
    for finding in findings:
        severity = finding.get("severity", "info")
        severity_colors = {
            "critical": "🔴", "high": "🟠", "medium": "🟡",
            "low": "🟢", "info": "🔵"
        }
        icon = severity_colors.get(severity, "⚪")

        with st.expander(f"{icon} {finding['title']} [{finding.get('cwe', '')}] CVSS: {finding.get('cvss', 0)}", expanded=severity in ["critical", "high"]):
            col1, col2 = st.columns([2, 1])
            with col1:
                st.markdown(f"**Severity:** {severity.upper()}")
                st.markdown(f"**Description:** {finding['description']}")
                st.markdown(f"**Evidence:** `{finding['evidence']}`")
                st.markdown(f"**Remediation:** {finding['remediation']}")
            with col2:
                st.markdown("**Code Fix:**")
                st.code(_get_code_fix(finding["check"]), language="python")
                st.markdown("**Config Fix:**")
                st.code(_get_config_fix(finding["check"]), language="nginx")


def _get_code_fix(check: str) -> str:
    fixes = {
        "security_headers": """# Flask - Add security headers
@app.after_request
def add_security_headers(response):
    response.headers['Content-Security-Policy'] = "default-src 'self'"
    response.headers['Strict-Transport-Security'] = 'max-age=31536000; includeSubDomains'
    response.headers['X-Frame-Options'] = 'DENY'
    response.headers['X-Content-Type-Options'] = 'nosniff'
    return response""",
        "sqli": """# Use parameterized queries
cursor.execute("SELECT * FROM users WHERE username=%s AND password=%s", (username, password))

# Or ORM
user = User.query.filter_by(username=username).first()
if user and user.check_password(password):
    login_user(user)""",
        "xss": """# Flask - Escape output (auto in Jinja2)
{{ user_input }}  # Safe - auto-escaped
# NOT: {{ user_input | safe }}

# API responses
return jsonify(data)  # Sets application/json""",
        "idor": """# Add authorization check
@app.route('/api/users/<int:user_id>/profile')
@login_required
def get_profile(user_id):
    if current_user.id != user_id and not current_user.is_admin:
        return jsonify({"error": "Forbidden"}), 403
    return jsonify(get_user(user_id))""",
        "admin_exposure": """# Require admin role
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
    return jsonify(get_stats())""",
        "rate_limiting": """# Flask-Limiter
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address

limiter = Limiter(app, key_func=get_remote_address)

@app.route('/api/login', methods=['POST'])
@limiter.limit("5 per minute")
def login(): ...""",
    }
    return fixes.get(check, "# No specific code fix available")


def _get_config_fix(check: str) -> str:
    configs = {
        "security_headers": """# Nginx
add_header Content-Security-Policy "default-src 'self';";
add_header Strict-Transport-Security "max-age=31536000; includeSubDomains";
add_header X-Frame-Options "DENY";
add_header X-Content-Type-Options "nosniff";""",
        "sqli": "# Use prepared statements in all database queries",
        "xss": "# Set CSP header; escape all output",
        "idor": "# Implement RBAC; verify resource ownership",
        "admin_exposure": "# Add auth middleware; require admin role",
        "rate_limiting": "# Configure rate limiter: 5 req/min for auth",
    }
    return configs.get(check, "# No specific config fix available")


def main():
    # Sidebar
    with st.sidebar:
        st.title("🛡️ Security Auditor")
        st.markdown("---")

        # Target info
        st.subheader("Targets")
        st.markdown(f"**Target App:** `{TARGET_URL}`")
        st.markdown(f"**Proxy:** `{PROXY_URL}`")

        # Health checks
        col1, col2 = st.columns(2)
        with col1:
            try:
                resp = requests.get(f"{TARGET_URL}/health", timeout=3)
                st.success("✅ Target App" if resp.status_code == 200 else "❌ Target App")
            except:
                st.error("❌ Target App")
        with col2:
            try:
                resp = requests.get(f"{PROXY_URL}/health", timeout=3)
                st.success("✅ Proxy" if resp.status_code == 200 else "❌ Proxy")
            except:
                st.error("❌ Proxy")

        st.markdown("---")

        # Proxy config
        st.subheader("Proxy Config")
        try:
            resp = requests.get(f"{PROXY_URL}/config", timeout=5)
            if resp.status_code == 200:
                config = resp.json().get("config", {})
                st.markdown(f"**Admin blocked:** {config.get('block_admin')}")
                st.markdown(f"**Docs blocked:** {config.get('block_docs')}")
                st.markdown(f"**Rate limit:** {config.get('rate_limit_requests')}/{config.get('rate_limit_window')}s")
                st.markdown(f"**WAF level:** {config.get('waf_level')}")
                st.markdown(f"**Logging:** {config.get('structured_logging')}")
        except:
            st.caption("Config unavailable")

        st.markdown("---")

        # Security events
        st.subheader("Security Events")
        try:
            resp = requests.get(f"{PROXY_URL}/logs/events?limit=20", timeout=5)
            if resp.status_code == 200:
                events = resp.json().get("events", [])
                st.caption(f"Last {len(events)} events")
                for event in reversed(events[-10:]):
                    action = event.get("action", "")
                    icon = "🔴" if action == "blocked" else "🟢" if action == "allowed" else "🟡"
                    st.markdown(f"{icon} `{event.get('method')} {event.get('path')}` - {action}")
        except:
            st.caption("Events unavailable")

    # Main content
    st.title("🔒 Zero-Trust Security Auditor")
    st.markdown(f"**Target:** `{TARGET_URL}` | **Proxy:** `{PROXY_URL}`")

    # Run audit button
    col1, col2, col3 = st.columns([2, 1, 1])
    with col1:
        run_audit_btn = st.button("🚀 Run Security Audit", type="primary", use_container_width=True)
    with col2:
        use_proxy = st.checkbox("Via Proxy", value=True, help="Scan through proxy (enforced) vs direct")
    with col3:
        if st.button("🔄 Clear Cache", use_container_width=True):
            st.cache_data.clear()
            st.rerun()

    # Run audit
    if run_audit_btn:
        with st.spinner("Running security audit..."):
            report = run_security_audit(use_proxy=use_proxy)
            st.session_state["last_report"] = report
            st.rerun()

    # Display report
    if "last_report" in st.session_state:
        report = st.session_state["last_report"]

        # Grade display
        st.markdown("---")
        col1, col2, col3, col4 = st.columns(4)
        with col1:
            render_grade_badge(report["grade"])
        with col2:
            st.metric("Total Findings", report["summary"]["total_findings"])
        with col3:
            critical = report["summary"]["by_severity"].get("critical", 0)
            high = report["summary"]["by_severity"].get("high", 0)
            st.metric("Critical/High", f"{critical}/{high}")
        with col4:
            st.metric("Scan Mode", "Proxy" if use_proxy else "Direct")

        # Severity breakdown
        st.subheader("📊 Findings by Severity")
        severity_data = report["summary"]["by_severity"]
        sev_cols = st.columns(5)
        severities = ["critical", "high", "medium", "low", "info"]
        colors = ["#b71c1c", "#e65100", "#f57c00", "#f9a825", "#2196f3"]
        for i, (sev, color) in enumerate(zip(severities, colors)):
            with sev_cols[i]:
                count = severity_data.get(sev, 0)
                st.markdown(f"""
                <div class="metric-card" style="border-left: 4px solid {color};">
                    <div style="font-size: 1.5rem; font-weight: bold; color: {color};">{count}</div>
                    <div style="text-transform: capitalize;">{sev}</div>
                </div>
                """, unsafe_allow_html=True)

        # Detailed findings
        st.subheader("🔍 Detailed Findings")
        render_findings_detailed(report["findings"])

        # Download report
        st.markdown("---")
        report_json = json.dumps(report, indent=2)
        st.download_button(
            "📥 Download Full Report (JSON)",
            report_json,
            f"audit_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json",
            "application/json",
            use_container_width=True
        )

    else:
        # Welcome state
        st.markdown("---")
        st.info("Click **Run Security Audit** to scan the target application.")

        st.markdown("""
        ### How it works:

        1. **Run Audit** - Scans the target application for OWASP Top 10 vulnerabilities
        2. **View Results** - Shows security grade (F to A+) and detailed findings
        3. **Compare Modes** - Run once with "Via Proxy" ✅ and once without ❌ to see the difference

        ### What gets checked:
        - **Security Headers** - CSP, HSTS, X-Frame-Options, X-Content-Type-Options
        - **SQL Injection** - Tests login bypass payloads
        - **XSS (Cross-Site Scripting)** - Stored & reflected payload tests
        - **IDOR** - Unauthorized access to user profiles
        - **Admin Exposure** - Unprotected admin endpoints
        - **Rate Limiting** - Brute-force protection on login

        ### Expected Results:
        - **Via Proxy (ON)** → Grade **A/A+** (attacks blocked)
        - **Direct (OFF)** → Grade **F/D** (vulnerabilities exposed)
        """)


if __name__ == "__main__":
    main()