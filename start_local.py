#!/usr/bin/env python3
"""
Local startup script for running all services without Docker.
Run each service in a separate terminal, or use this script to start them sequentially.
"""

import subprocess
import sys
import os
import time
import signal
import threading
from pathlib import Path


PROJECT_ROOT = Path(__file__).parent
SERVICES = [
    {
        "name": "target_app",
        "path": PROJECT_ROOT / "target_app",
        "command": [sys.executable, "app.py"],
        "port": 5000,
        "health_url": "http://localhost:5000/health",
    },
    {
        "name": "proxy_gateway",
        "path": PROJECT_ROOT / "proxy_gateway",
        "command": [sys.executable, "main.py"],
        "port": 8080,
        "health_url": "http://localhost:8080/health",
        "env": {
            "TARGET_URL": "http://localhost:5000",
            "POLICY_FILE": str(PROJECT_ROOT / "proxy_gateway" / "config" / "policies.json"),
            "LOG_FILE": str(PROJECT_ROOT / "proxy_gateway" / "logs" / "security_events.json"),
        },
    },
    {
        "name": "auditor_ui",
        "path": PROJECT_ROOT / "auditor_ui",
        "command": [sys.executable, "-m", "streamlit", "run", "dashboard.py", "--server.port=8501", "--server.address=0.0.0.0", "--server.headless=true"],
        "port": 8501,
        "health_url": "http://localhost:8501/_stcore/health",
        "env": {
            "PROXY_URL": "http://localhost:8080",
            "TARGET_URL": "http://localhost:5000",
        },
    },
]


def install_deps(service_path: Path, requirements: str = "requirements.txt"):
    """Install Python dependencies for a service."""
    req_file = service_path / requirements
    if req_file.exists():
        print(f"Installing dependencies for {service_path.name}...")
        subprocess.run([sys.executable, "-m", "pip", "install", "-r", str(req_file)], check=True)


def wait_for_health(url: str, name: str, timeout: int = 60):
    """Wait for service to become healthy."""
    import requests
    print(f"Waiting for {name} at {url}...")
    start = time.time()
    while time.time() - start < timeout:
        try:
            resp = requests.get(url, timeout=3)
            if resp.status_code == 200:
                print(f"✅ {name} is healthy")
                return True
        except Exception:
            pass
        time.sleep(1)
    print(f"❌ {name} did not become healthy in time")
    return False


def run_service(service: dict, install: bool = True):
    """Run a single service."""
    env = os.environ.copy()
    if "env" in service:
        env.update(service["env"])

    # Ensure logs directory exists for proxy
    if service["name"] == "proxy_gateway":
        log_dir = Path(env.get("LOG_FILE", "")).parent
        log_dir.mkdir(parents=True, exist_ok=True)

    if install:
        install_deps(service["path"])

    print(f"\n{'='*60}")
    print(f"Starting {service['name']} on port {service['port']}...")
    print(f"{'='*60}")

    proc = subprocess.Popen(
        service["command"],
        cwd=service["path"],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        bufsize=1,
    )

    # Print output in real-time
    def print_output():
        for line in proc.stdout:
            print(f"[{service['name']}] {line.rstrip()}")

    thread = threading.Thread(target=print_output, daemon=True)
    thread.start()

    return proc


def main():
    import argparse
    parser = argparse.ArgumentParser(description="Start services locally")
    parser.add_argument("--service", choices=["all", "target", "proxy", "auditor"], default="all",
                        help="Which service to start")
    parser.add_argument("--no-install", action="store_true", help="Skip dependency installation")
    args = parser.parse_args()

    services_to_run = []
    if args.service == "all":
        services_to_run = SERVICES
    elif args.service == "target":
        services_to_run = [SERVICES[0]]
    elif args.service == "proxy":
        services_to_run = [SERVICES[1]]
    elif args.service == "auditor":
        services_to_run = [SERVICES[2]]

    processes = []

    try:
        for service in services_to_run:
            proc = run_service(service, install=not args.no_install)
            processes.append((service, proc))

            # Wait for health if not the last service (or if only one)
            if service != services_to_run[-1] or len(services_to_run) == 1:
                if not wait_for_health(service["health_url"], service["name"]):
                    print(f"Failed to start {service['name']}")
                    return 1

        print(f"\n{'='*60}")
        print("All services started successfully!")
        print(f"{'='*60}")
        print("Services:")
        for service, _ in processes:
            print(f"  - {service['name']}: http://localhost:{service['port']}")
        print("\nPress Ctrl+C to stop all services")

        # Keep running
        for _, proc in processes:
            proc.wait()

    except KeyboardInterrupt:
        print("\n\nShutting down...")
    finally:
        for service, proc in processes:
            print(f"Stopping {service['name']}...")
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
        print("All services stopped")


if __name__ == "__main__":
    sys.exit(main())