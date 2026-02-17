"""Anomaly detection model using Isolation Forest."""

import numpy as np
from sklearn.ensemble import IsolationForest
import joblib
import os


class AnomalyDetector:
    """Detects anomalies in network traffic using Isolation Forest."""
    
    def __init__(self, contamination: float = 0.1, random_state: int = 42):
        self.model = IsolationForest(
            contamination=contamination,
            random_state=random_state,
            n_estimators=100
        )
        self.is_fitted = False
    
    def fit(self, X: np.ndarray) -> "AnomalyDetector":
        """Train the anomaly detection model."""
        self.model.fit(X)
        self.is_fitted = True
        return self
    
    def predict(self, X: np.ndarray) -> np.ndarray:
        """Predict anomalies: -1 = anomaly, 1 = normal."""
        return self.model.predict(X)
    
    def predict_proba(self, X: np.ndarray) -> np.ndarray:
        """Return anomaly scores (lower = more anomalous)."""
        return -self.model.decision_function(X)
    
    def is_threat(self, X: np.ndarray) -> bool:
        """Check if single sample is a threat."""
        pred = self.predict(X.reshape(1, -1))
        return pred[0] == -1
    
    def save(self, path: str) -> None:
        """Save model to file."""
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        joblib.dump({"model": self.model, "is_fitted": self.is_fitted}, path)
    
    @classmethod
    def load(cls, path: str) -> "AnomalyDetector":
        """Load model from file."""
        data = joblib.load(path)
        detector = cls()
        detector.model = data["model"]
        detector.is_fitted = data.get("is_fitted", True)
        return detector
