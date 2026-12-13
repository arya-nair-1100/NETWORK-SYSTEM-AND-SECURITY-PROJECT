"""Response filtering middleware for sanitizing responses."""

import re
import json
from typing import Dict, Any, Optional


class ResponseFilter:
    """Filters and sanitizes proxied responses."""

    # Patterns for stack traces and sensitive info
    STACK_TRACE_PATTERNS = [
        r'(?i)traceback \(most recent call last\):',
        r'(?i)file ".*", line \d+',
        r'(?i)stack trace:',
        r'(?i)at .*\(.*:\d+\)',
        r'(?i)\.py", line \d+',
        r'Exception in thread',
        r'Error: .* at .*',
    ]

    SENSITIVE_PATTERNS = [
        (r'(?i)(password|passwd|pwd)\s*[:=]\s*\S+', 'password=***'),
        (r'(?i)(api[_-]?key|apikey)\s*[:=]\s*\S+', 'api_key=***'),
        (r'(?i)(secret|token)\s*[:=]\s*\S+', 'secret=***'),
        (r'(?i)(authorization)\s*[:=]\s*\S+', 'authorization=***'),
        (r'(?i)(private[_-]?key)\s*[:=]\s*\S+', 'private_key=***'),
    ]

    def __init__(self, strip_stack_traces: bool = True, sanitize_sensitive: bool = True):
        self.strip_stack_traces = strip_stack_traces
        self.sanitize_sensitive = sanitize_sensitive
        self._stack_trace_regex = re.compile('|'.join(self.STACK_TRACE_PATTERNS), re.MULTILINE | re.DOTALL)
        self._sensitive_regexes = [(re.compile(pattern, re.IGNORECASE), replacement) for pattern, replacement in self.SENSITIVE_PATTERNS]

    def filter_response(self, content: str, content_type: str = "") -> str:
        """Filter response content."""
        if not content:
            return content

        filtered = content

        # Strip stack traces
        if self.strip_stack_traces:
            filtered = self._strip_stack_traces(filtered)

        # Sanitize sensitive data
        if self.sanitize_sensitive:
            filtered = self._sanitize_sensitive(filtered)

        return filtered

    def _strip_stack_traces(self, content: str) -> str:
        """Remove stack traces from response."""
        # Replace stack traces with generic error message
        def replace_trace(match):
            return "[Stack trace removed by security proxy]"

        return self._stack_trace_regex.sub(replace_trace, content)

    def _sanitize_sensitive(self, content: str) -> str:
        """Remove sensitive information from response."""
        filtered = content
        for regex, replacement in self._sensitive_regexes:
            filtered = regex.sub(replacement, filtered)
        return filtered

    def filter_json_response(self, data: Dict[str, Any]) -> Dict[str, Any]:
        """Filter JSON response recursively."""
        def filter_value(obj):
            if isinstance(obj, str):
                return self.filter_response(obj)
            elif isinstance(obj, dict):
                return {k: filter_value(v) for k, v in obj.items()}
            elif isinstance(obj, list):
                return [filter_value(item) for item in obj]
            return obj

        return filter_value(data)


def create_response_filter(mode_config: Dict) -> ResponseFilter:
    """Create response filter based on mode configuration."""
    return ResponseFilter(
        strip_stack_traces=mode_config.get("strip_stack_traces", True),
        sanitize_sensitive=True
    )