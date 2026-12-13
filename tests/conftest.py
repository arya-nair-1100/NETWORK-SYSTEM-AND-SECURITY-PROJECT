"""Pytest configuration for integration tests."""

import pytest
import os
import requests
import time


def pytest_configure(config):
    """Configure pytest."""
    config.addinivalue_line("markers", "integration: marks tests as integration tests")
    config.addinivalue_line("markers", "slow: marks tests as slow")


@pytest.fixture(scope="session")
def proxy_url():
    """Proxy URL fixture."""
    return os.getenv("PROXY_URL", "http://localhost:8080")


@pytest.fixture(scope="session")
def target_url():
    """Target app URL fixture."""
    return os.getenv("TARGET_URL", "http://localhost:5000")


@pytest.fixture(scope="session")
def wait_for_services(proxy_url, target_url):
    """Wait for all services to be healthy."""
    services = [
        (f"{target_url}/health", "Target App"),
        (f"{proxy_url}/health", "Proxy Gateway"),
    ]

    for url, name in services:
        for attempt in range(30):
            try:
                resp = requests.get(url, timeout=5)
                if resp.status_code == 200:
                    print(f"{name} is healthy")
                    break
            except Exception:
                pass
            time.sleep(2)
        else:
            pytest.fail(f"{name} did not become healthy")


@pytest.fixture(autouse=True)
def reset_proxy_mode(proxy_url, wait_for_services):
    """Reset proxy mode to student before each test."""
    session = requests.Session()
    session.post(f"{proxy_url}/config/mode", json={"mode": "student"}, timeout=5)
    time.sleep(0.5)
    yield
    # Reset after test
    session.post(f"{proxy_url}/config/mode", json={"mode": "student"}, timeout=5)