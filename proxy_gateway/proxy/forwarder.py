"""Async HTTP forwarder for proxying requests to target application."""

import httpx
import asyncio
from typing import Dict, Any, Optional, Tuple
from dataclasses import dataclass


@dataclass
class ProxyResponse:
    """Proxied response container."""
    status_code: int
    headers: Dict[str, str]
    content: bytes
    text: str


class AsyncForwarder:
    """Async HTTP client for forwarding requests to target."""

    def __init__(self, target_url: str, timeout: float = 30.0):
        """
        Initialize forwarder.

        Args:
            target_url: Base URL of target application (e.g., http://target_app:5000)
            timeout: Request timeout in seconds
        """
        self.target_url = target_url.rstrip("/")
        self.timeout = httpx.Timeout(timeout)
        self._client: Optional[httpx.AsyncClient] = None

    async def __aenter__(self):
        self._client = httpx.AsyncClient(
            base_url=self.target_url,
            timeout=self.timeout,
            follow_redirects=True,
        )
        return self

    async def __aexit__(self, exc_type, exc_val, exc_tb):
        if self._client:
            await self._client.aclose()

    async def forward(
        self,
        method: str,
        path: str,
        headers: Dict[str, str],
        query_params: Dict[str, str],
        body: Optional[bytes] = None,
    ) -> ProxyResponse:
        """
        Forward request to target application.

        Args:
            method: HTTP method
            path: Request path
            headers: Request headers (host will be overwritten)
            query_params: Query parameters
            body: Request body

        Returns:
            ProxyResponse with status, headers, content
        """
        if not self._client:
            raise RuntimeError("Forwarder not initialized. Use async context manager.")

        # Prepare headers - remove host and proxy-specific headers
        forward_headers = {
            k: v for k, v in headers.items()
            if k.lower() not in ("host", "content-length", "transfer-encoding")
        }

        # Forward request
        try:
            response = await self._client.request(
                method=method,
                url=path,
                headers=forward_headers,
                params=query_params,
                content=body,
            )

            # Read response
            content = await response.aread()

            # Prepare response headers
            response_headers = dict(response.headers)

            return ProxyResponse(
                status_code=response.status_code,
                headers=response_headers,
                content=content,
                text=content.decode("utf-8", errors="replace")
            )

        except httpx.TimeoutException:
            raise ProxyError("Target request timeout", 504)
        except httpx.ConnectError:
            raise ProxyError("Cannot connect to target", 502)
        except httpx.RequestError as e:
            raise ProxyError(f"Proxy request error: {e}", 502)

    async def health_check(self) -> bool:
        """Check if target is healthy."""
        if not self._client:
            return False
        try:
            resp = await self._client.get("/health", timeout=5.0)
            return resp.status_code == 200
        except Exception:
            return False


class ProxyError(Exception):
    """Proxy-specific error."""

    def __init__(self, message: str, status_code: int = 502):
        self.message = message
        self.status_code = status_code
        super().__init__(message)


# Global forwarder instance
_forwarder: Optional[AsyncForwarder] = None


async def get_forwarder(target_url: str = None) -> AsyncForwarder:
    """Get or create global forwarder instance."""
    global _forwarder
    if _forwarder is None:
        if not target_url:
            target_url = "http://target_app:5000"
        _forwarder = AsyncForwarder(target_url)
        await _forwarder.__aenter__()
    return _forwarder


async def close_forwarder():
    """Close global forwarder."""
    global _forwarder
    if _forwarder:
        await _forwarder.__aexit__(None, None, None)
        _forwarder = None