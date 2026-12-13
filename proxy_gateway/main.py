"""Main FastAPI application - Zero-Trust Reverse Proxy (Single Config Mode)."""

import os
from contextlib import asynccontextmanager
from typing import Dict

from fastapi import FastAPI, Request, Response
from fastapi.responses import JSONResponse
from fastapi.middleware.cors import CORSMiddleware
import uvicorn

from config.loader import init_policy_loader, get_policy_loader
from middleware import (
    get_waf, get_rate_limiter,
    SecurityHeaders, inject_security_headers,
    ResponseFilter, create_response_filter
)
from proxy import get_forwarder, close_forwarder, ProxyError
from audit_logging import init_security_logger, get_security_logger


# Global instances
policy_loader = None
security_logger = None
forwarder = None
rate_limiter = None
waf = None
response_filter = None
security_headers = None


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Application lifespan manager."""
    global policy_loader, security_logger, forwarder, rate_limiter, waf, response_filter, security_headers

    # Initialize configuration
    policy_file = os.getenv("POLICY_FILE", "/app/config/policies.json")
    policy_loader = init_policy_loader(policy_file)
    config = policy_loader.get_config()

    # Initialize security logger
    log_file = os.getenv("LOG_FILE", "/app/logs/security_events.json")
    structured_logging = config.get("structured_logging", True)
    security_logger = init_security_logger(log_file, enabled=structured_logging)

    # Initialize forwarder
    target_url = os.getenv("TARGET_URL", "http://target_app:5000")
    forwarder = await get_forwarder(target_url)

    # Initialize security components with config
    rate_limiter = get_rate_limiter(config["rate_limit_requests"], config["rate_limit_window"])
    waf = get_waf(config["waf_level"])
    response_filter = create_response_filter(config)
    security_headers = SecurityHeaders.get_for_mode("strict")  # Use strict headers

    print(f"Proxy Gateway started")
    print(f"Target: {target_url}")
    print(f"Policy file: {policy_file}")
    print(f"Config: block_admin={config['block_admin']}, block_docs={config['block_docs']}")
    print(f"Rate limit: {config['rate_limit_requests']}/{config['rate_limit_window']}s")
    print(f"WAF level: {config['waf_level']}")
    print(f"Structured logging: {structured_logging}")

    yield

    # Cleanup
    await close_forwarder()
    print("Proxy Gateway shutdown complete")


app = FastAPI(
    title="Zero-Trust Reverse Proxy",
    description="Security proxy for vulnerable applications",
    version="1.0.0",
    lifespan=lifespan
)

# CORS middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


def get_client_ip(request: Request) -> str:
    """Extract client IP from request."""
    forwarded = request.headers.get("x-forwarded-for")
    if forwarded:
        return forwarded.split(",")[0].strip()

    real_ip = request.headers.get("x-real-ip")
    if real_ip:
        return real_ip

    if request.client:
        return request.client.host

    return "unknown"


@app.get("/health")
async def health_check():
    """Health check endpoint."""
    target_healthy = False
    if forwarder:
        try:
            target_healthy = await forwarder.health_check()
        except Exception:
            pass

    return {
        "status": "healthy" if target_healthy else "degraded",
        "service": "proxy_gateway",
        "target_healthy": target_healthy,
    }


@app.get("/config")
async def get_config():
    """Get current security configuration."""
    config = policy_loader.get_config()
    return {"config": config}


@app.api_route("/{path:path}", methods=["GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"])
async def proxy_request(request: Request, path: str):
    """Main proxy endpoint - forwards requests with security enforcement."""

    # Reconstruct full path
    full_path = "/" + path
    if request.url.query:
        full_path += "?" + str(request.url.query)

    # Get client IP
    client_ip = get_client_ip(request)
    config = policy_loader.get_config()

    # Block admin endpoints
    if config.get("block_admin", True) and full_path.startswith("/api/admin"):
        await log_blocked(client_ip, request.method, full_path, "access_control", "high",
                         {"error": "Admin endpoints blocked"})
        return create_error_response(403, "Admin endpoints blocked")

    # Block docs endpoints
    if config.get("block_docs", True) and full_path in ["/api/docs", "/docs"]:
        await log_blocked(client_ip, request.method, full_path, "access_control", "medium",
                         {"error": "Documentation endpoints blocked"})
        return create_error_response(403, "Documentation endpoints blocked")

    # Check rate limit
    rate_key = f"{client_ip}:{full_path}"
    allowed, rate_info = rate_limiter.check_limit(rate_key)

    if not allowed:
        await log_rate_limited(client_ip, request.method, full_path, rate_info["retry_after"])
        return create_rate_limit_response(rate_info)

    # Get request body
    body = await request.body()
    body_str = body.decode("utf-8", errors="replace") if body else ""

    # Get query params
    query_params = dict(request.query_params)
    headers_dict = dict(request.headers)

    # WAF scan
    waf_matches = waf.scan_request(
        method=request.method,
        path=full_path,
        query_params=query_params,
        body=body_str,
        headers=headers_dict
    )

    if waf_matches:
        match = waf_matches[0]
        await log_blocked(client_ip, request.method, full_path, match["rule"], match["severity"],
                         {"all_matches": waf_matches})
        return create_error_response(403, f"Request blocked by WAF: {match['rule']}")

    # Forward to target
    return await forward_to_target(request, full_path, headers_dict, client_ip, rate_info)


async def forward_to_target(
    request: Request,
    path: str,
    headers: Dict,
    client_ip: str,
    rate_info: Dict = None
):
    """Forward request to target application."""
    try:
        query_params = dict(request.query_params)
        body = await request.body()

        proxy_response = await forwarder.forward(
            method=request.method,
            path=path,
            headers=headers,
            query_params=query_params,
            body=body
        )

        # Log allowed request
        await log_allowed(client_ip, request.method, path)

        # Apply response filtering
        filtered_content = response_filter.filter_response(
            proxy_response.text,
            proxy_response.headers.get("content-type", "")
        )

        # Apply security headers
        response_headers = security_headers.apply_to_response(dict(proxy_response.headers))

        # Add rate limit headers
        if rate_info:
            response_headers["X-RateLimit-Limit"] = str(rate_info["limit"])
            response_headers["X-RateLimit-Remaining"] = str(rate_info["remaining"])
            response_headers["X-RateLimit-Reset"] = str(rate_info["reset"])

        return Response(
            content=filtered_content.encode("utf-8"),
            status_code=proxy_response.status_code,
            headers=response_headers,
            media_type=proxy_response.headers.get("content-type")
        )

    except ProxyError as e:
        await log_error(client_ip, request.method, path, e.message)
        return create_error_response(e.status_code, e.message)
    except Exception as e:
        await log_error(client_ip, request.method, path, str(e))
        return create_error_response(502, "Proxy error")


def create_error_response(status_code: int, message: str) -> JSONResponse:
    """Create error response with security headers."""
    filtered_message = response_filter.filter_response(message)
    headers = security_headers.get_headers()

    return JSONResponse(
        status_code=status_code,
        content={"success": False, "error": filtered_message},
        headers=headers
    )


def create_rate_limit_response(rate_info: Dict) -> Response:
    """Create rate limit exceeded response."""
    headers = security_headers.get_headers()
    headers.update({
        "X-RateLimit-Limit": str(rate_info["limit"]),
        "X-RateLimit-Remaining": "0",
        "X-RateLimit-Reset": str(rate_info["reset"]),
        "Retry-After": str(rate_info["retry_after"]),
    })

    return JSONResponse(
        status_code=429,
        content={"success": False, "error": "Rate limit exceeded", "retry_after": rate_info["retry_after"]},
        headers=headers
    )


async def log_blocked(client_ip: str, method: str, path: str, rule: str, severity: str, details: Dict):
    """Log blocked request."""
    if security_logger:
        security_logger.log_blocked("secure", client_ip, method, path, rule, severity, details)


async def log_allowed(client_ip: str, method: str, path: str):
    """Log allowed request."""
    if security_logger:
        security_logger.log_allowed("secure", client_ip, method, path)


async def log_rate_limited(client_ip: str, method: str, path: str, retry_after: int):
    """Log rate limited request."""
    if security_logger:
        security_logger.log_rate_limited("secure", client_ip, method, path, retry_after)


async def log_error(client_ip: str, method: str, path: str, error: str):
    """Log proxy error."""
    if security_logger:
        security_logger.log_error("secure", client_ip, method, path, error)


@app.get("/logs/events")
async def get_security_events(limit: int = 100):
    """Get recent security events."""
    if security_logger:
        events = security_logger.get_recent_events(limit)
        return {"events": events, "count": len(events)}
    return {"events": [], "count": 0, "message": "Structured logging not enabled"}


@app.post("/logs/clear")
async def clear_security_events():
    """Clear security event log."""
    if security_logger:
        security_logger.clear_log()
        return {"success": True, "message": "Log cleared"}
    return {"success": False, "message": "Logger not initialized"}


if __name__ == "__main__":
    uvicorn.run(
        "main:app",
        host="0.0.0.0",
        port=8080,
        reload=False,
        log_level="info"
    )