"""
api_client/base_client.py

Base HTTP client used by all specific API clients.
Handles: sessions, headers, timeouts, response logging.
Think of this as your Postman "collection runner" in Python.
"""

import httpx
import time
from dataclasses import dataclass
from typing import Optional, Any
from utils.logger import get_logger
from utils.config_loader import get_config, get_base_url

logger = get_logger(__name__)


@dataclass
class APIResponse:
    """
    Standardized response object — wraps httpx response.
    Every API call in this project returns this object.
    Steps and ML engine both read from this.
    """

    status_code: int
    body: dict | str
    headers: dict
    response_time_ms: float
    url: str
    method: str
    payload: str = ""
    raw_response: Optional[Any] = None

    @property
    def is_success(self) -> bool:
        return 200 <= self.status_code < 300

    @property
    def is_server_error(self) -> bool:
        return self.status_code >= 500

    @property
    def body_text(self) -> str:
        if isinstance(self.body, dict):
            import json

            return json.dumps(self.body)
        return str(self.body)

    @property
    def contains_sql_error(self) -> bool:
        """Check if response leaks SQL error messages."""
        keywords = ["sql", "sqlite", "mysql", "postgresql", "syntax error", "ora-", "unclosed quotation"]
        return any(kw in self.body_text.lower() for kw in keywords)

    @property
    def contains_stack_trace(self) -> bool:
        """Check if response leaks server stack traces."""
        keywords = ["traceback", "exception", "stack trace", "at line", 'file "', "internal server"]
        return any(kw in self.body_text.lower() for kw in keywords)


class BaseClient:
    """
    Base HTTP client. All specific clients (auth, payment) inherit this.

    Provides:
    - Persistent session with auth headers
    - Automatic response time measurement
    - Standardized APIResponse objects
    - Detailed request/response logging
    """

    def __init__(self):
        self.config = get_config()
        self.base_url = get_base_url()
        self.timeout = self.config["test"]["timeout_seconds"]
        self._token: Optional[str] = None
        self._session = httpx.Client(timeout=self.timeout)
        logger.debug(f"BaseClient initialized → {self.base_url}")

    def set_auth_token(self, token: str):
        """Store JWT token — used in all subsequent requests."""
        self._token = token
        self._session.headers.update({"Authorization": f"Bearer {token}"})
        logger.debug("Auth token set on session")

    def clear_auth(self):
        """Remove auth token — for testing unauthorized access."""
        self._token = None
        self._session.headers.pop("Authorization", None)
        logger.debug("Auth token cleared")

    def _build_headers(self, extra_headers: dict = None) -> dict:
        headers = {"Content-Type": "application/json"}
        if self._token:
            headers["Authorization"] = f"Bearer {self._token}"
        if extra_headers:
            headers.update(extra_headers)
        return headers

    def get(self, path: str, params: dict = None, headers: dict = None) -> APIResponse:
        """HTTP GET request."""
        url = f"{self.base_url}{path}"
        start = time.time()

        try:
            response = self._session.get(url, params=params, headers=self._build_headers(headers))
            elapsed = (time.time() - start) * 1000

            result = self._build_response(response, elapsed, url, "GET")
            self._log_request("GET", url, params, result)
            return result

        except httpx.TimeoutException:
            logger.error(f"TIMEOUT on GET {url}")
            return self._timeout_response(url, "GET")
        except httpx.ConnectError:
            logger.critical(f"CONNECTION FAILED: Is the target app running? {url}")
            raise

    def post(self, path: str, body: dict = None, headers: dict = None, payload_str: str = "") -> APIResponse:
        """HTTP POST request."""
        url = f"{self.base_url}{path}"
        start = time.time()

        try:
            response = self._session.post(url, json=body, headers=self._build_headers(headers))
            elapsed = (time.time() - start) * 1000

            result = self._build_response(response, elapsed, url, "POST", payload_str)
            self._log_request("POST", url, body, result)
            return result

        except httpx.TimeoutException:
            logger.error(f"TIMEOUT on POST {url}")
            return self._timeout_response(url, "POST")
        except httpx.ConnectError:
            logger.critical(f"CONNECTION FAILED: Is the target app running? {url}")
            raise

    def _build_response(
        self, response: httpx.Response, elapsed: float, url: str, method: str, payload: str = ""
    ) -> APIResponse:
        """Convert httpx response to our standard APIResponse."""
        try:
            body = response.json()
        except Exception:
            body = response.text

        return APIResponse(
            status_code=response.status_code,
            body=body,
            headers=dict(response.headers),
            response_time_ms=round(elapsed, 2),
            url=url,
            method=method,
            payload=payload,
            raw_response=response,
        )

    def _timeout_response(self, url: str, method: str) -> APIResponse:
        """Return a synthetic response for timeout cases."""
        return APIResponse(
            status_code=408,
            body={"error": "Request timeout"},
            headers={},
            response_time_ms=self.timeout * 1000,
            url=url,
            method=method,
            payload="",
        )

    def _log_request(self, method: str, url: str, body: Any, response: APIResponse):
        """Log every request — visible in terminal during test run."""
        status_icon = "" if response.is_success else ""
        logger.debug(f"{status_icon} {method} {url} → " f"{response.status_code} ({response.response_time_ms}ms)")
        if response.is_server_error:
            logger.critical(f"500 SERVER ERROR on {url} | Payload: {body}")
        if response.contains_sql_error:
            logger.error(f"SQL ERROR LEAKED in response from {url}")

    def close(self):
        """Close the HTTP session."""
        self._session.close()
