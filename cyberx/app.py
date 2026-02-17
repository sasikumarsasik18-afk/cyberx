"""
AI-Based Cyber Security Threat Detection Tool
Team: CYBERX | Domain: Cyber Security | CSE/II/B
Project Expo 2K26

Intelligently identifies and prevents cyber threats in real-time using
AI and Machine Learning for network traffic, logs, and phishing detection.
"""

import os
import sys
import argparse
import warnings
import joblib
import numpy as np
from datetime import datetime

# Suppress sklearn feature name warnings for cleaner output
warnings.filterwarnings("ignore", message="X does not have valid feature names")

# Add project root to path (ensures correct imports from any working directory)
_PROJECT_ROOT = os.path.dirname(os.path.abspath(__file__))
if _PROJECT_ROOT not in sys.path:
    sys.path.insert(0, _PROJECT_ROOT)
os.chdir(_PROJECT_ROOT)

from data_loader import generate_network_traffic_data, preprocess_network_data
from threat_models.anomaly_detector import AnomalyDetector
from threat_models.threat_classifier import ThreatClassifier
from detectors.phishing_detector import PhishingDetector
from detectors.log_analyzer import LogAnalyzer
from detectors.network_analyzer import NetworkAnalyzer


MODELS_DIR = "models"
SCALER_PATH = os.path.join(MODELS_DIR, "scaler.joblib")
ENCODERS_PATH = os.path.join(MODELS_DIR, "encoders.joblib")


def train_models(samples: int = 5000) -> None:
    """Train anomaly detector and threat classifier on synthetic data."""
    print("=" * 60)
    print("AI-Based Cyber Security Threat Detection - Model Training")
    print("=" * 60)
    print(f"\nGenerating {samples} network traffic samples...")
    
    df = generate_network_traffic_data(n_samples=samples)
    X, y, scaler, encoders = preprocess_network_data(df)
    
    print(f"  Normal samples: {np.sum(y == 0)}")
    print(f"  Attack samples: {np.sum(y == 1)}")
    
    # Train anomaly detector (use only normal data for better anomaly detection)
    # LabelEncoder: "attack"=0, "normal"=1 (alphabetical order)
    normal_mask = y == 1
    X_normal = X[normal_mask]
    
    print("\nTraining Anomaly Detector (Isolation Forest)...")
    anomaly_detector = AnomalyDetector(contamination=0.05)
    anomaly_detector.fit(X_normal)
    
    # Train threat classifier on all data
    print("Training Threat Classifier (Random Forest)...")
    threat_classifier = ThreatClassifier()
    threat_classifier.fit(X, y)
    
    # Save models
    os.makedirs(MODELS_DIR, exist_ok=True)
    anomaly_detector.save(os.path.join(MODELS_DIR, "anomaly_detector.joblib"))
    threat_classifier.save(os.path.join(MODELS_DIR, "threat_classifier.joblib"))
    joblib.dump(scaler, SCALER_PATH)
    joblib.dump(encoders, ENCODERS_PATH)
    
    print("\n[OK] Models saved successfully!")
    print(f"  - {MODELS_DIR}/anomaly_detector.joblib")
    print(f"  - {MODELS_DIR}/threat_classifier.joblib")
    print(f"  - {SCALER_PATH}")


def run_demo() -> None:
    """Run interactive demo of all threat detection capabilities."""
    print("\n" + "=" * 60)
    print("AI-Based Cyber Security Threat Detection Tool - DEMO")
    print("Team CYBERX | Project Expo 2K26")
    print("=" * 60)
    
    # Initialize detectors
    phishing = PhishingDetector()
    log_analyzer = LogAnalyzer()
    network = NetworkAnalyzer(models_dir=MODELS_DIR)
    
    # Train if models don't exist
    if not network.load_models():
        print("\nModels not found. Training models first...")
        train_models(samples=3000)
        network.load_models()
    
    # Load scaler for network analysis
    scaler = joblib.load(SCALER_PATH) if os.path.exists(SCALER_PATH) else None
    network.scaler = scaler
    
    while True:
        print("\n--- Main Menu ---")
        print("1. Phishing URL Detection")
        print("2. Phishing Text/Email Analysis")
        print("3. Log Analysis (Security Logs)")
        print("4. Network Traffic Analysis (IDS)")
        print("5. Run Full Scan (All Detectors)")
        print("6. Exit")
        
        choice = input("\nSelect option (1-6): ").strip()
        
        if choice == "1":
            url = input("Enter URL to analyze: ").strip()
            if url:
                result = phishing.analyze_url(url)
                print(f"\n  Phishing Risk: {'YES' if result['is_phishing'] else 'NO'}")
                print(f"  Risk Score: {result['risk_score']}/100")
                if result['reasons']:
                    print("  Reasons:")
                    for r in result['reasons']:
                        print(f"    - {r}")
        
        elif choice == "2":
            text = input("Enter text/email to analyze: ").strip()
            if text:
                result = phishing.analyze_text(text)
                print(f"\n  Suspicious: {'YES' if result['is_suspicious'] else 'NO'}")
                print(f"  Risk Score: {result['risk_score']}/100")
                if result['reasons']:
                    print("  Reasons:")
                    for r in result['reasons']:
                        print(f"    - {r}")
        
        elif choice == "3":
            print("\nGenerating sample log entries...")
            logs = log_analyzer.generate_sample_logs(15)
            result = log_analyzer.analyze_log_batch(logs)
            print(f"  Total lines analyzed: {result['total_lines']}")
            print(f"  Threats found: {result['threats_found']}")
            print(f"  Brute force detected: {result['brute_force_detected']}")
            print(f"  Risk level: {result['risk_level'].upper()}")
            if result['threat_details']:
                print("  Threat details:")
                for t in result['threat_details'][:5]:
                    print(f"    - {t['threat_type']} (severity: {t['severity']})")
        
        elif choice == "4":
            print("\nGenerating sample network traffic...")
            df = generate_network_traffic_data(n_samples=10)
            X, _, scale, _ = preprocess_network_data(df)
            
            threats = 0
            for i in range(len(X)):
                result = network.analyze_traffic(X[i], scaler=scale)
                if result['is_threat']:
                    threats += 1
                    print(f"  [THREAT] Sample {i+1}: {result['threat_type']} "
                          f"(confidence: {result['confidence']:.2f})")
            print(f"\n  Analyzed 10 samples: {threats} threats detected")
        
        elif choice == "5":
            print("\n--- Full Security Scan ---")
            print(f"Timestamp: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
            
            # Phishing check
            test_url = "http://secure-bank-login-verify.tk/account/update"
            p_result = phishing.analyze_url(test_url)
            print(f"\n1. Phishing URL Test: {test_url[:50]}...")
            print(f"   Result: {'THREAT' if p_result['is_phishing'] else 'Safe'} "
                  f"(Score: {p_result['risk_score']})")
            
            # Log analysis
            logs = log_analyzer.generate_sample_logs(20)
            l_result = log_analyzer.analyze_log_batch(logs)
            print(f"\n2. Log Analysis: {l_result['threats_found']} threats in "
                  f"{l_result['total_lines']} lines")
            print(f"   Risk Level: {l_result['risk_level'].upper()}")
            
            # Network analysis
            df = generate_network_traffic_data(n_samples=50)
            X, _, scale, _ = preprocess_network_data(df)
            n_threats = sum(1 for i in range(len(X)) 
                          if network.analyze_traffic(X[i], scaler=scale)['is_threat'])
            print(f"\n3. Network IDS: {n_threats}/50 packets flagged")
            
            total = (1 if p_result['is_phishing'] else 0) + l_result['threats_found'] + n_threats
            print(f"\n--- Total alerts: {total} ---")
        
        elif choice == "6":
            print("\nExiting. Stay secure!")
            break
        
        else:
            print("Invalid option. Please try again.")


def main() -> None:
    """Main entry point."""
    parser = argparse.ArgumentParser(
        description="AI-Based Cyber Security Threat Detection Tool"
    )
    parser.add_argument(
        "--train",
        action="store_true",
        help="Train models on synthetic data"
    )
    parser.add_argument(
        "--samples",
        type=int,
        default=5000,
        help="Number of samples for training (default: 5000)"
    )
    parser.add_argument(
        "--demo",
        action="store_true",
        help="Run interactive demo (default)"
    )
    
    args = parser.parse_args()
    
    if args.train:
        train_models(samples=args.samples)
    else:
        run_demo()


if __name__ == "__main__":
    main()
