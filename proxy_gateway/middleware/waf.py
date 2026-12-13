"""Web Application Firewall (WAF) middleware for SQLi/XSS detection."""

import re
from typing import Dict, List, Tuple, Optional
from dataclasses import dataclass


@dataclass
class WAFRule:
    """WAF detection rule."""
    name: str
    pattern: str
    severity: str  # "critical", "high", "medium", "low"
    category: str  # "sqli", "xss", "other"


class WAFEngine:
    """WAF Engine with configurable rule sets per security level."""

    # SQL Injection patterns
    SQLI_PATTERNS = [
        WAFRule("sql_tautology", r"('\s*(OR|AND)\s*'1'\s*=\s*'1)", "critical", "sqli"),
        WAFRule("sql_union_select", r"(UNION\s+(ALL\s+)?SELECT)", "critical", "sqli"),
        WAFRule("sql_drop_table", r"(DROP\s+TABLE)", "critical", "sqli"),
        WAFRule("sql_comment", r"(--\s*$|/\*.*\*/)", "high", "sqli"),
        WAFRule("sql_semicolon", r";\s*(DROP|DELETE|INSERT|UPDATE|SELECT)", "high", "sqli"),
        WAFRule("sql_or_true", r"('\s*OR\s*'\w*'\s*=\s*'\w*')", "high", "sqli"),
        WAFRule("sql_sleep", r"(SLEEP\s*\(|WAITFOR\s+DELAY)", "medium", "sqli"),
        WAFRule("sql_benchmark", r"(BENCHMARK\s*\()", "medium", "sqli"),
        WAFRule("sql_info_schema", r"(INFORMATION_SCHEMA)", "medium", "sqli"),
        WAFRule("sql_load_file", r"(LOAD_FILE\s*\()", "high", "sqli"),
        WAFRule("sql_into_outfile", r"(INTO\s+OUTFILE)", "high", "sqli"),
        WAFRule("sql_xp_cmdshell", r"(XP_CMDSHELL)", "critical", "sqli"),
    ]

    # XSS patterns
    XSS_PATTERNS = [
        WAFRule("xss_script_tag", r"(<script[^>]*>.*?</script>)", "critical", "xss"),
        WAFRule("xss_event_handler", r"(on\w+\s*=\s*[\"'][^\"']*[\"'])", "high", "xss"),
        WAFRule("xss_javascript_proto", r"(javascript\s*:)", "high", "xss"),
        WAFRule("xss_alert", r"(alert\s*\()", "medium", "xss"),
        WAFRule("xss_eval", r"(eval\s*\()", "high", "xss"),
        WAFRule("xss_document_cookie", r"(document\.cookie)", "medium", "xss"),
        WAFRule("xss_inner_html", r"(innerHTML\s*=)", "medium", "xss"),
        WAFRule("xss_onerror", r"(onerror\s*=)", "high", "xss"),
        WAFRule("xss_onload", r"(onload\s*=)", "high", "xss"),
        WAFRule("xss_iframe", r"(<iframe[^>]*>)", "medium", "xss"),
        WAFRule("xss_img_onerror", r"(<img[^>]*onerror\s*=)", "high", "xss"),
        WAFRule("xss_svg_onload", r"(<svg[^>]*onload\s*=)", "high", "xss"),
        WAFRule("xss_expression", r"(expression\s*\()", "medium", "xss"),
        WAFRule("xss_vbscript", r"(vbscript\s*:)", "medium", "xss"),
        WAFRule("xss_data_uri", r"(data\s*:\s*text/html)", "medium", "xss"),
    ]

    # Permissive patterns (for teacher mode - only most dangerous)
    PERMISSIVE_SQLI = [
        WAFRule("sql_drop_table", r"(DROP\s+TABLE)", "critical", "sqli"),
        WAFRule("sql_xp_cmdshell", r"(XP_CMDSHELL)", "critical", "sqli"),
        WAFRule("sql_into_outfile", r"(INTO\s+OUTFILE)", "high", "sqli"),
    ]

    PERMISSIVE_XSS = [
        WAFRule("xss_script_tag", r"(<script[^>]*>.*?</script>)", "critical", "xss"),
        WAFRule("xss_event_handler", r"(on\w+\s*=\s*[\"'][^\"']*[\"'])", "high", "xss"),
    ]

    def __init__(self, level: str = "strict"):
        """
        Initialize WAF with security level.

        Args:
            level: "strict", "basic", or "permissive"
        """
        self.level = level
        self.rules = self._get_rules_for_level(level)
        self._compiled_rules = [(rule, re.compile(rule.pattern, re.IGNORECASE | re.DOTALL)) for rule in self.rules]

    def _get_rules_for_level(self, level: str) -> List[WAFRule]:
        """Get rules based on security level."""
        if level == "permissive":
            return self.PERMISSIVE_SQLI + self.PERMISSIVE_XSS
        elif level == "basic":
            # Basic: critical + high SQLi, critical XSS
            basic_rules = [r for r in self.SQLI_PATTERNS if r.severity in ("critical", "high")]
            basic_rules += [r for r in self.XSS_PATTERNS if r.severity == "critical"]
            return basic_rules
        else:  # strict
            return self.SQLI_PATTERNS + self.XSS_PATTERNS

    def scan(self, data: str) -> List[Dict]:
        """
        Scan input data for malicious patterns.

        Returns:
            List of matched rules with details
        """
        matches = []
        for rule, compiled in self._compiled_rules:
            for match in compiled.finditer(data):
                matches.append({
                    "rule": rule.name,
                    "category": rule.category,
                    "severity": rule.severity,
                    "matched_text": match.group()[:100],
                    "position": match.start()
                })
        return matches

    def scan_request(self, method: str, path: str, query_params: Dict, body: str, headers: Dict) -> List[Dict]:
        """Scan entire request for threats."""
        all_matches = []

        # Scan query parameters
        for key, value in query_params.items():
            matches = self.scan(f"{key}={value}")
            for m in matches:
                m["location"] = f"query:{key}"
                all_matches.append(m)

        # Scan body
        if body:
            matches = self.scan(body)
            for m in matches:
                m["location"] = "body"
                all_matches.append(m)

        # Scan headers (for header-based attacks)
        for key, value in headers.items():
            if key.lower() in ("user-agent", "referer", "x-forwarded-for", "x-real-ip"):
                matches = self.scan(value)
                for m in matches:
                    m["location"] = f"header:{key}"
                    all_matches.append(m)

        return all_matches

    def is_malicious(self, data: str) -> Tuple[bool, List[Dict]]:
        """Quick check if data contains malicious patterns."""
        matches = self.scan(data)
        return len(matches) > 0, matches


# Global WAF instances per level
_waf_instances: Dict[str, WAFEngine] = {}


def get_waf(level: str = "strict") -> WAFEngine:
    """Get or create WAF instance for level."""
    if level not in _waf_instances:
        _waf_instances[level] = WAFEngine(level)
    return _waf_instances[level]