"""
ml_engine/model_trainer.py

Phase 4: Trains the Isolation Forest anomaly detection model.

Workflow:
1. Collect baseline "normal" API responses (500+)
2. Extract numeric features from each response
3. Train IsolationForest to learn what "normal" looks like
4. Save trained model + scaler to disk

Run standalone:
    python ml_engine/model_trainer.py --collect 500 --train
"""

import os
import json
import joblib
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler

from utils.logger import get_logger
from utils.config_loader import get_config
from api_client.auth_client import AuthClient
from api_client.payment_client import PaymentClient
from api_client.account_client import AccountClient
from ml_engine.feature_extractor import extract_features

logger = get_logger(__name__)


class ModelTrainer:
    """
    Collects baseline responses and trains the anomaly detection model.

    Usage:
        trainer = ModelTrainer()
        trainer.collect_baseline(count=500)
        trainer.train_model()
    """

    def __init__(self):
        self.config = get_config()
        self.baseline_path = self.config["storage"]["baseline_path"]
        self.model_path = self.config["ml_engine"]["model_path"]
        self.scaler_path = self.config["ml_engine"]["scaler_path"]

        os.makedirs(os.path.dirname(self.baseline_path), exist_ok=True)
        os.makedirs(os.path.dirname(self.model_path), exist_ok=True)

    def collect_baseline(self, count: int = 500):
        """
        Collect normal API responses to train the model.

        Fires valid requests to all endpoints and saves the responses.
        These represent "normal" behaviour the model will learn.
        """
        logger.info(f"Collecting {count} baseline responses...")

        # Initialize API clients
        auth_client = AuthClient()
        payment_client = PaymentClient()
        account_client = AccountClient()

        # Login first
        login_response = auth_client.login("user@fakebank.com", "password123")
        if not login_response.is_success:
            logger.error("Cannot login to collect baseline. Check fake bank is running.")
            return

        payment_client.set_auth_token(login_response.body.get("token"))
        account_client.set_auth_token(login_response.body.get("token"))

        responses = []

        # Collect varied normal requests
        actions = [
            ("balance", lambda: account_client.get_balance("ACC0001")),
            (
                "transfer",
                lambda: payment_client.transfer(amount="100", to_account="ACC0002", description="Normal transfer"),
            ),
            ("transactions", lambda: payment_client.get_transaction_history()),
        ]

        for i in range(count):
            action_name, action_fn = actions[i % len(actions)]
            try:
                response = action_fn()
                if response.is_success:  # Only collect successful normal responses
                    responses.append(response)
                    if (i + 1) % 50 == 0:
                        logger.info(f"Collected {i + 1}/{count} responses...")
            except Exception as e:
                logger.warning(f"Failed to collect response {i+1}: {e}")

        # Save to disk
        serializable = [
            {
                "status_code": r.status_code,
                "response_time_ms": r.response_time_ms,
                "body": r.body if isinstance(r.body, dict) else str(r.body),
                "headers": dict(r.headers),
            }
            for r in responses
        ]

        with open(self.baseline_path, "w") as f:
            json.dump(serializable, f, indent=2)

        logger.info(f"Baseline data saved: {self.baseline_path} ({len(responses)} responses)")

        # Close clients
        auth_client.close()
        payment_client.close()
        account_client.close()

    def train_model(self):
        """
        Train IsolationForest on the collected baseline data.
        Saves model + scaler to disk.
        """
        if not os.path.exists(self.baseline_path):
            logger.error(f"Baseline data not found at {self.baseline_path}")
            logger.error("Run: python ml_engine/model_trainer.py --collect 500 first")
            return

        logger.info("Loading baseline data...")
        with open(self.baseline_path, "r") as f:
            baseline_data = json.load(f)

        logger.info(f"Loaded {len(baseline_data)} baseline responses")

        # Convert to mock response objects for feature extraction
        from dataclasses import dataclass

        @dataclass
        class MockResponse:
            status_code: int
            response_time_ms: float
            body: dict
            headers: dict

        mock_responses = [
            MockResponse(
                status_code=d["status_code"],
                response_time_ms=d["response_time_ms"],
                body=d["body"],
                headers=d["headers"],
            )
            for d in baseline_data
        ]

        # Extract features
        logger.info("Extracting features from baseline responses...")
        features = np.array([extract_features(r) for r in mock_responses])
        logger.info(f"Feature matrix shape: {features.shape}")

        # Fit scaler
        logger.info("Fitting StandardScaler...")
        scaler = StandardScaler()
        features_scaled = scaler.fit_transform(features)

        # Train Isolation Forest
        logger.info("Training IsolationForest...")
        contamination = self.config["ml_engine"]["contamination"]
        model = IsolationForest(
            n_estimators=100,
            contamination=contamination,
            random_state=42,
            max_samples=min(256, len(features)),
            n_jobs=-1,
        )
        model.fit(features_scaled)

        # Save model and scaler
        logger.info(f"Saving model to {self.model_path}...")
        joblib.dump(model, self.model_path)

        logger.info(f"Saving scaler to {self.scaler_path}...")
        joblib.dump(scaler, self.scaler_path)

        # Validate
        predictions = model.predict(features_scaled)
        n_anomalies = (predictions == -1).sum()
        logger.info(
            f"Training complete. Baseline anomalies detected: {n_anomalies}/{len(features)} "
            f"({100*n_anomalies/len(features):.1f}% - expected ~{contamination*100}%)"
        )

        logger.info("=" * 60)
        logger.info("  MODEL TRAINING COMPLETE")
        logger.info("=" * 60)
        logger.info(f"  Model:  {self.model_path}")
        logger.info(f"  Scaler: {self.scaler_path}")
        logger.info("  Ready for anomaly detection in test runs")
        logger.info("=" * 60)


#
# CLI entry point
#
if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="Train anomaly detection model")
    parser.add_argument("--collect", type=int, help="Collect N baseline responses")
    parser.add_argument("--train", action="store_true", help="Train model on collected baseline")
    args = parser.parse_args()

    trainer = ModelTrainer()

    if args.collect:
        trainer.collect_baseline(count=args.collect)

    if args.train:
        trainer.train_model()

    if not args.collect and not args.train:
        print("\nUsage:")
        print("  python ml_engine/model_trainer.py --collect 500 --train")
        print("\nSteps:")
        print("  1. Start fake bank: cd fake_bank_api && uvicorn main:app --port 8000")
        print("  2. Collect baseline: python ml_engine/model_trainer.py --collect 500")
        print("  3. Train model:      python ml_engine/model_trainer.py --train")
