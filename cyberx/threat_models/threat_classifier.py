"""Threat classification model using Random Forest."""

import numpy as np
from sklearn.ensemble import RandomForestClassifier
import joblib
import os


class ThreatClassifier:
    """Classifies network traffic as normal or attack type."""
    
    def __init__(self, n_estimators: int = 100, random_state: int = 42):
        self.model = RandomForestClassifier(
            n_estimators=n_estimators,
            random_state=random_state,
            max_depth=15
        )
        self.is_fitted = False
    
    def fit(self, X: np.ndarray, y: np.ndarray) -> "ThreatClassifier":
        """Train the threat classifier."""
        self.model.fit(X, y)
        self.is_fitted = True
        return self
    
    def predict(self, X: np.ndarray) -> np.ndarray:
        """Predict threat class."""
        return self.model.predict(X)
    
    def predict_proba(self, X: np.ndarray) -> np.ndarray:
        """Return class probabilities."""
        return self.model.predict_proba(X)
    
    def get_threat_type(self, X: np.ndarray) -> tuple:
        """Get threat type and confidence for single sample."""
        pred = self.predict(X.reshape(1, -1))[0]
        proba = self.predict_proba(X.reshape(1, -1))[0]
        confidence = np.max(proba)
        return int(pred), confidence
    
    def save(self, path: str) -> None:
        """Save model to file."""
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        joblib.dump({"model": self.model, "is_fitted": self.is_fitted}, path)
    
    @classmethod
    def load(cls, path: str) -> "ThreatClassifier":
        """Load model from file."""
        data = joblib.load(path)
        classifier = cls()
        classifier.model = data["model"]
        classifier.is_fitted = data.get("is_fitted", True)
        return classifier
