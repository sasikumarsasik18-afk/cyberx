"""Network traffic analysis and Intrusion Detection System (IDS)."""

import numpy as np
import pandas as pd
from sklearn.preprocessing import LabelEncoder, StandardScaler
import os

# Add parent to path for imports
import sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from config import ANOMALY_MODEL_PATH, CLASSIFIER_MODEL_PATH
from threat_models.anomaly_detector import AnomalyDetector
from threat_models.threat_classifier import ThreatClassifier


class NetworkAnalyzer:
    """Analyzes network traffic for intrusions and threats."""
    
    def __init__(self, models_dir: str = "models"):
        self.anomaly_detector = None
        self.threat_classifier = None
        self.scaler = None
        self.encoders = None
        self.models_dir = models_dir
        # LabelEncoder order: "attack"=0, "normal"=1 (alphabetical)
        self.label_names = ["attack", "normal"]
    
    def load_models(self) -> bool:
        """Load trained models if they exist."""
        anomaly_path = os.path.join(self.models_dir, "anomaly_detector.joblib")
        classifier_path = os.path.join(self.models_dir, "threat_classifier.joblib")
        
        if os.path.exists(anomaly_path) and os.path.exists(classifier_path):
            self.anomaly_detector = AnomalyDetector.load(anomaly_path)
            self.threat_classifier = ThreatClassifier.load(classifier_path)
            return True
        return False
    
    def analyze_traffic(self, features: np.ndarray, 
                       scaler=None, 
                       use_anomaly: bool = True,
                       use_classifier: bool = True) -> dict:
        """Analyze network traffic features."""
        if features.ndim == 1:
            features = features.reshape(1, -1)
        
        if self.scaler is not None:
            scale = self.scaler
        elif scaler is not None:
            scale = scaler
        else:
            scale = None
        
        if scale is not None:
            features = scale.transform(features)
        
        result = {
            "is_threat": False,
            "threat_type": "unknown",
            "confidence": 0.0,
            "anomaly_score": 0.0,
            "details": []
        }
        
        if use_anomaly and self.anomaly_detector and self.anomaly_detector.is_fitted:
            pred = self.anomaly_detector.predict(features)[0]
            anomaly_score = -self.anomaly_detector.model.decision_function(features)[0]
            result["anomaly_score"] = float(anomaly_score)
            if pred == -1:
                result["is_threat"] = True
                result["details"].append("Anomaly detected in network traffic")
        
        if use_classifier and self.threat_classifier and self.threat_classifier.is_fitted:
            pred_class, confidence = self.threat_classifier.get_threat_type(features[0])
            result["confidence"] = float(confidence)
            # LabelEncoder: 0=attack, 1=normal
            result["threat_type"] = self.label_names[pred_class] if pred_class < len(self.label_names) else "attack"
            if pred_class == 0:  # attack
                result["is_threat"] = True
                result["details"].append(f"Classifier identified as {result['threat_type']}")
        
        return result
    
    def create_sample_traffic(self) -> np.ndarray:
        """Create sample traffic vector for testing."""
        return np.random.randn(41) * 0.5  # 41 features matching our data
