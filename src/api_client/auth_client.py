"""
api_client/auth_client.py

Authentication API client.
Handles login, register, token management.
Used in auth fuzzing feature files.
"""

from api_client.base_client import BaseClient, APIResponse
from utils.logger import get_logger
from utils.config_loader import get_config

logger = get_logger(__name__)


class AuthClient(BaseClient):
    """
    Client for all authentication endpoints.

    Usage:
        client = AuthClient()
        response = client.login("test@test.com", "password")
        response = client.login_with_payload("' OR 1=1--", "password")
    """

    def __init__(self):
        super().__init__()
        self.config = get_config()

    def login(self, email: str, password: str) -> APIResponse:
        """
        Standard login with valid credentials.
        Used in Background steps to set up auth state.
        """
        logger.info(f"Logging in as {email}")
        response = self.post(path=self.config["endpoints"]["login"], body={"email": email, "password": password})

        # Auto-extract and store JWT if login succeeds
        if response.is_success and isinstance(response.body, dict):
            token = (
                response.body.get("token")
                or response.body.get("access_token")
                or response.body.get("data", {}).get("token")
            )
            if token:
                self.set_auth_token(token)
                logger.info("Login successful - JWT token stored")
            else:
                logger.warning("Login returned 200 but no token found in response")

        return response

    def login_with_payload(self, email_payload: str, password: str = "anything") -> APIResponse:
        """
        Login attempt with a fuzz payload in the email field.
        Used in SQL injection and auth bypass feature files.

        Returns APIResponse — step definitions check:
        - status_code (200 = potential auth bypass)
        - contains_sql_error (SQL error leaked = vulnerability)
        """
        logger.debug(f"Fuzzing login with payload: {email_payload[:50]}...")

        response = self.post(
            path=self.config["endpoints"]["login"],
            body={"email": email_payload, "password": password},
            payload_str=email_payload,
        )
        response.payload = email_payload
        return response

    def login_with_password_payload(self, email: str, password_payload: str) -> APIResponse:
        """Fuzz the password field specifically."""
        response = self.post(
            path=self.config["endpoints"]["login"],
            body={"email": email, "password": password_payload},
            payload_str=password_payload,
        )
        response.payload = password_payload
        return response

    def register(self, email: str, password: str, name: str = "Test User") -> APIResponse:
        """Register a new test user."""
        return self.post(
            path=self.config["endpoints"]["register"], body={"email": email, "password": password, "name": name}
        )

    def reset_password_with_payload(self, payload: str) -> APIResponse:
        """Fuzz the password reset endpoint."""
        return self.post(path=self.config["endpoints"]["reset_password"], body={"email": payload}, payload_str=payload)
