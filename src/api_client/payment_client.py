"""
api_client/payment_client.py

Payment transfer API client.
The most critical endpoint — handles transfer fuzzing and anomaly detection.
"""

from api_client.base_client import BaseClient, APIResponse
from utils.logger import get_logger
from utils.config_loader import get_config

logger = get_logger(__name__)


class PaymentClient(BaseClient):
    """
    Client for all payment endpoints.

    Usage:
        client = PaymentClient()
        client.set_auth_token(token)  # must be called first
        response = client.transfer(amount="100", to_account="ACC002")
        response = client.transfer_with_payload(field="amount", payload="' OR 1=1")
    """

    def __init__(self):
        super().__init__()
        self.config = get_config()

    def transfer(
        self, amount: str, to_account: str, description: str = "Test Transfer", reference: str = "REF001"
    ) -> APIResponse:
        """
        Standard valid transfer — used for baseline data collection (Phase 4).
        """
        return self.post(
            path=self.config["endpoints"]["transfer"],
            body={"amount": amount, "to_account": to_account, "description": description, "reference": reference},
        )

    def transfer_with_payload(
        self, field: str, payload: str, base_amount: str = "100", to_account: str = "ACC002"
    ) -> APIResponse:
        """
        Inject a fuzz payload into a specific field of the transfer request.
        field options: "amount", "to_account", "description", "reference"

        This is what the feature file steps call during fuzzing.
        """
        logger.debug(f"Fuzzing transfer.{field} with: {payload[:60]}...")

        body = {
            "amount": base_amount,
            "to_account": to_account,
            "description": "Normal Transfer",
            "reference": "REF001",
        }
        # Inject payload into the target field only
        body[field] = payload

        response = self.post(path=self.config["endpoints"]["transfer"], body=body, payload_str=payload)
        response.payload = payload
        return response

    def get_transaction_history(self) -> APIResponse:
        """Fetch transaction history — used in data exposure tests."""
        return self.get(path=self.config["endpoints"]["transactions"])

    def validate_card(self, card_number: str, cvv: str = "123", expiry: str = "12/26") -> APIResponse:
        """Card validation endpoint — used for Luhn bypass tests."""
        return self.post(
            path=self.config["endpoints"]["card_validate"],
            body={"card_number": card_number, "cvv": cvv, "expiry": expiry},
        )

    def validate_card_with_payload(self, field: str, payload: str) -> APIResponse:
        """Fuzz a specific card validation field."""
        body = {"card_number": "4111111111111111", "cvv": "123", "expiry": "12/26"}
        body[field] = payload

        response = self.post(path=self.config["endpoints"]["card_validate"], body=body, payload_str=payload)
        response.payload = payload
        return response
