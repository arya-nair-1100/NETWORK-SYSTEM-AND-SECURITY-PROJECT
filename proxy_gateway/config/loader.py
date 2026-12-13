"""Policy configuration loader - single config mode."""

import json
import os
from typing import Dict, Any, Optional
from pathlib import Path


class PolicyLoader:
    """Loads and validates security policy from JSON file."""

    def __init__(self, policy_file: str = None):
        self.policy_file = policy_file or os.getenv(
            "POLICY_FILE",
            "/app/config/policies.json"
        )
        self._config: Dict[str, Any] = {}
        self.load()

    def load(self) -> Dict[str, Any]:
        """Load policy from JSON file."""
        try:
            with open(self.policy_file, "r") as f:
                data = json.load(f)

            self._config = data.get("config", {})

            # Validate required fields
            required = ["block_admin", "block_docs", "rate_limit_requests", "rate_limit_window",
                       "strip_stack_traces", "inject_headers", "waf_level", "structured_logging"]
            for field in required:
                if field not in self._config:
                    raise ValueError(f"Required field '{field}' not found in policy config")

            return self._config
        except FileNotFoundError:
            raise FileNotFoundError(f"Policy file not found: {self.policy_file}")
        except json.JSONDecodeError as e:
            raise ValueError(f"Invalid JSON in policy file: {e}")

    def get_config(self) -> Dict[str, Any]:
        """Get the security configuration."""
        return self._config.copy()

    def reload(self) -> Dict[str, Any]:
        """Reload configuration from file."""
        return self.load()


# Global policy loader instance
_policy_loader: Optional[PolicyLoader] = None


def get_policy_loader() -> PolicyLoader:
    """Get global policy loader instance."""
    global _policy_loader
    if _policy_loader is None:
        _policy_loader = PolicyLoader()
    return _policy_loader


def init_policy_loader(policy_file: str = None) -> PolicyLoader:
    """Initialize global policy loader."""
    global _policy_loader
    _policy_loader = PolicyLoader(policy_file)
    return _policy_loader