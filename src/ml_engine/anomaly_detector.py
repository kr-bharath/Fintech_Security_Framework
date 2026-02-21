"""
ml_engine/anomaly_detector.py

Phase 4: Real-time anomaly detection using trained Isolation Forest.

Loads the trained model and scaler, scores incoming API responses.
Reports anomaly score — lower = more anomalous.
"""

import os
import joblib
import numpy as np
from typing import Tuple
from utils.logger import get_logger
from utils.config_loader import get_config
from ml_engine.feature_extractor import extract_features

logger = get_logger(__name__)


class AnomalyDetector:
    """
    Real-time anomaly detector for API responses.

    Usage:
        detector = AnomalyDetector()
        is_anomaly, score = detector.predict(api_response)
        if is_anomaly:
            print(f"Anomaly detected! Score: {score}")
    """

    def __init__(self):
        self.config = get_config()
        self.model_path = self.config["ml_engine"]["model_path"]
        self.scaler_path = self.config["ml_engine"]["scaler_path"]
        self.threshold = self.config["ml_engine"]["anomaly_threshold"]

        self.model = None
        self.scaler = None
        self.loaded = False

        self.load_model()

    def load_model(self):
        """Load trained model and scaler from disk."""
        if not os.path.exists(self.model_path):
            logger.warning(f"Model not found at {self.model_path}")
            logger.warning("Train model first: python ml_engine/model_trainer.py --collect 500 --train")
            return False

        if not os.path.exists(self.scaler_path):
            logger.warning(f"Scaler not found at {self.scaler_path}")
            return False

        try:
            self.model = joblib.load(self.model_path)
            self.scaler = joblib.load(self.scaler_path)
            self.loaded = True
            logger.info("Anomaly detection model loaded successfully")
            return True
        except Exception as e:
            logger.error(f"Failed to load model: {e}")
            return False

    def is_ready(self) -> bool:
        """Check if model is loaded and ready."""
        return self.loaded and self.model is not None and self.scaler is not None

    def predict(self, response) -> Tuple[bool, float]:
        """
        Predict if a response is anomalous.

        Args:
            response: APIResponse object

        Returns:
            (is_anomaly: bool, anomaly_score: float)

            is_anomaly: True if response deviates from baseline
            anomaly_score: Lower score = more anomalous
                         Typical range: -0.5 to +0.5
                         Below threshold (default -0.1) = anomaly
        """
        if not self.is_ready():
            logger.warning("Model not loaded. Returning (False, 0.0)")
            return False, 0.0

        # Extract features
        features = extract_features(response).reshape(1, -1)

        # Scale features
        features_scaled = self.scaler.transform(features)

        # Predict
        prediction = self.model.predict(features_scaled)[0]
        # prediction: 1 = normal, -1 = anomaly

        # Get anomaly score
        score = self.model.score_samples(features_scaled)[0]
        # Lower score = more anomalous

        is_anomaly = (prediction == -1) or (score < self.threshold)

        return is_anomaly, float(score)

    def predict_batch(self, responses: list) -> list:
        """
        Predict anomalies for a batch of responses.

        Returns:
            List of (is_anomaly, score) tuples
        """
        if not self.is_ready():
            return [(False, 0.0)] * len(responses)

        # Extract all features
        features = np.array([extract_features(r) for r in responses])

        # Scale
        features_scaled = self.scaler.transform(features)

        # Predict
        predictions = self.model.predict(features_scaled)
        scores = self.model.score_samples(features_scaled)

        results = []
        for pred, score in zip(predictions, scores):
            is_anomaly = (pred == -1) or (score < self.threshold)
            results.append((is_anomaly, float(score)))

        return results


#
# For testing
#
if __name__ == "__main__":
    from dataclasses import dataclass

    @dataclass
    class MockResponse:
        status_code: int = 200
        response_time_ms: float = 45.2
        body: dict = None
        headers: dict = None

        def __post_init__(self):
            if self.body is None:
                self.body = {"status": "ok"}
            if self.headers is None:
                self.headers = {"content-type": "application/json"}

    detector = AnomalyDetector()

    if detector.is_ready():
        # Normal response
        normal = MockResponse(status_code=200, response_time_ms=50.0)
        is_anom, score = detector.predict(normal)
        print(f"Normal response: anomaly={is_anom}, score={score:.4f}")

        # Suspicious response (500 + slow)
        suspicious = MockResponse(status_code=500, response_time_ms=5000.0)
        is_anom, score = detector.predict(suspicious)
        print(f"Suspicious response: anomaly={is_anom}, score={score:.4f}")
    else:
        print("Model not trained yet. Run:")
        print("  python ml_engine/model_trainer.py --collect 500 --train")
