"""
ml_engine/feature_extractor.py

Phase 4: Converts API responses into numeric feature vectors for ML model.

The Isolation Forest model needs numbers, not JSON. This module extracts
meaningful numeric features from APIResponse objects.

Features extracted:
- Status code
- Response time (ms)
- Response body size (bytes)
- Number of JSON keys
- JSON nesting depth
- Presence of error keywords (binary flags)
- Header count
"""

import numpy as np
from typing import Any
from utils.logger import get_logger

logger = get_logger(__name__)


def extract_features(response) -> np.ndarray:
    """
    Convert an APIResponse object to a numeric feature vector.

    Args:
        response: APIResponse object (from api_client/base_client.py)

    Returns:
        numpy array of shape (10,) — the feature vector

    Feature vector structure:
        [0] status_code (200, 404, 500...)
        [1] response_time_ms
        [2] response_body_size (bytes)
        [3] header_count
        [4] json_key_count (0 if not JSON)
        [5] json_nesting_depth (0 if not JSON)
        [6] contains_error_keyword (0 or 1)
        [7] contains_sql_keyword (0 or 1)
        [8] contains_exception_keyword (0 or 1)
        [9] is_server_error (0 or 1)
    """
    # Handle response body
    body_text = ""
    json_obj = None

    if isinstance(response.body, dict):
        json_obj = response.body
        body_text = str(response.body)
    elif isinstance(response.body, str):
        body_text = response.body
        try:
            import json

            json_obj = json.loads(body_text)
        except Exception:
            pass

    # Extract features
    features = [
        float(response.status_code),
        float(response.response_time_ms),
        float(len(body_text)),
        float(len(response.headers)),
        float(_count_json_keys(json_obj)),
        float(_count_json_depth(json_obj)),
        float(_contains_keyword(body_text, ["error", "fail", "invalid"])),
        float(_contains_keyword(body_text, ["sql", "sqlite", "mysql", "syntax error"])),
        float(_contains_keyword(body_text, ["exception", "traceback", "stack trace"])),
        float(1 if response.status_code >= 500 else 0),
    ]

    return np.array(features, dtype=np.float64)


def _count_json_keys(obj: Any, depth: int = 0) -> int:
    """Count total number of keys in a nested JSON object."""
    if not isinstance(obj, dict):
        return 0

    count = len(obj)
    for value in obj.values():
        if isinstance(value, dict):
            count += _count_json_keys(value, depth + 1)
        elif isinstance(value, list):
            for item in value:
                if isinstance(item, dict):
                    count += _count_json_keys(item, depth + 1)
    return count


def _count_json_depth(obj: Any, current_depth: int = 0) -> int:
    """Find maximum nesting depth of a JSON object."""
    if not isinstance(obj, dict):
        return current_depth

    if not obj:
        return current_depth

    depths = [current_depth]
    for value in obj.values():
        if isinstance(value, dict):
            depths.append(_count_json_depth(value, current_depth + 1))
        elif isinstance(value, list):
            for item in value:
                if isinstance(item, dict):
                    depths.append(_count_json_depth(item, current_depth + 1))

    return max(depths)


def _contains_keyword(text: str, keywords: list) -> int:
    """Binary check: does text contain any of these keywords?"""
    text_lower = text.lower()
    return 1 if any(kw in text_lower for kw in keywords) else 0


def extract_batch(responses: list) -> np.ndarray:
    """
    Extract features from a batch of responses.

    Args:
        responses: List of APIResponse objects

    Returns:
        numpy array of shape (n_responses, 10)
    """
    if not responses:
        return np.array([]).reshape(0, 10)

    features = [extract_features(r) for r in responses]
    return np.array(features)


#
# For testing
#
if __name__ == "__main__":
    # Create mock response for testing
    from dataclasses import dataclass

    @dataclass
    class MockResponse:
        status_code: int = 200
        response_time_ms: float = 45.2
        body: dict = None
        headers: dict = None

        def __post_init__(self):
            if self.body is None:
                self.body = {"status": "ok", "data": {"balance": 50000}}
            if self.headers is None:
                self.headers = {"content-type": "application/json"}

    response = MockResponse()
    features = extract_features(response)

    print("Feature Vector:")
    print(features)
    print(f"\nShape: {features.shape}")
    print("Expected: (10,)")
