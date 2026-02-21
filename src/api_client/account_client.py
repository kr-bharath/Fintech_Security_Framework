"""
api_client/account_client.py

Account API client.
Handles balance checks, IDOR testing, account enumeration.
"""

from api_client.base_client import BaseClient, APIResponse
from utils.logger import get_logger
from utils.config_loader import get_config

logger = get_logger(__name__)


class AccountClient(BaseClient):
    """
    Client for all account-related endpoints.

    IDOR Testing Strategy:
    - Login as user with account_id "ACC001"
    - Try to access ACC002, ACC003, etc.
    - Any successful response = IDOR vulnerability

    Usage:
        client = AccountClient()
        client.set_auth_token(token)
        response = client.get_balance("ACC001")      # your own account
        response = client.get_balance("ACC002")      # should return 403
    """

    def __init__(self):
        super().__init__()
        self.config = get_config()

    def get_balance(self, account_id: str) -> APIResponse:
        """
        Fetch balance for a given account ID.
        In IDOR tests — called with IDs that don't belong to logged-in user.
        """
        path = self.config["endpoints"]["balance"].format(account_id=account_id)
        response = self.get(path=path)
        response.payload = account_id  # store account_id as payload for reporting
        return response

    def get_balance_with_payload(self, payload: str) -> APIResponse:
        """
        Inject raw payload as account_id path parameter.
        Used for path traversal and injection tests.
        Example payloads: "../admin", "' OR '1'='1", "-1", "999999"
        """
        logger.debug(f"IDOR test with account_id payload: {payload}")
        path = f"/api/account/{payload}/balance"
        response = self.get(path=path)
        response.payload = payload
        return response

    def enumerate_accounts(self, start: int, end: int, my_account_id: str) -> list[APIResponse]:
        """
        Sequential account enumeration — core IDOR test.
        Generates account IDs from start to end and checks each one.
        Returns only the responses that succeeded (potential IDOR finds).
        """
        findings = []
        logger.info(f"Starting account enumeration: ACC{start:04d} to ACC{end:04d}")

        for i in range(start, end + 1):
            account_id = f"ACC{i:04d}"

            # Skip our own account — that should work
            if account_id == my_account_id:
                continue

            response = self.get_balance(account_id)

            if response.is_success:
                logger.error(
                    f"IDOR FOUND: Accessed {account_id} as {my_account_id} " f"→ Status {response.status_code}"
                )
                findings.append(response)

        logger.info(f"Enumeration complete. IDOR findings: {len(findings)}")
        return findings

    def get_transaction_history_for_account(self, account_id: str) -> APIResponse:
        """Access transaction history — data exposure test."""
        path = f"/api/account/{account_id}/transactions"
        return self.get(path=path)
