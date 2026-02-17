"""Data loading and preprocessing for threat detection models."""

import numpy as np
import pandas as pd
from sklearn.preprocessing import LabelEncoder, StandardScaler
from sklearn.model_selection import train_test_split
import os


def generate_network_traffic_data(n_samples: int = 5000) -> pd.DataFrame:
    """Generate synthetic network traffic data for training detection models."""
    np.random.seed(42)
    
    # Protocol types
    protocols = ["tcp", "udp", "icmp"]
    services = ["http", "smtp", "ssh", "ftp", "dns", "pop3", "other"]
    flags = ["SF", "S0", "REJ", "RSTO", "RSTOS0"]
    
    data = []
    for _ in range(n_samples):
        protocol = np.random.choice(protocols)
        service = np.random.choice(services)
        flag = np.random.choice(flags)
        
        # Normal traffic tends to have different patterns than attacks
        is_attack = np.random.random() < 0.2  # 20% attack traffic
        
        if is_attack:
            duration = np.random.exponential(5) if np.random.random() < 0.5 else 0
            src_bytes = np.random.exponential(100)
            dst_bytes = np.random.exponential(50)
            wrong_fragment = np.random.choice([0, 1], p=[0.95, 0.05])
            urgent = np.random.choice([0, 1], p=[0.99, 0.01])
            num_failed_logins = np.random.poisson(2)
            num_compromised = np.random.poisson(1)
            root_shell = np.random.choice([0, 1], p=[0.9, 0.1])
        else:
            duration = np.random.exponential(2)
            src_bytes = np.random.exponential(500)
            dst_bytes = np.random.exponential(1000)
            wrong_fragment = 0
            urgent = 0
            num_failed_logins = 0
            num_compromised = 0
            root_shell = 0
        
        row = {
            "duration": max(0, duration),
            "protocol_type": protocol,
            "service": service,
            "flag": flag,
            "src_bytes": max(0, int(src_bytes)),
            "dst_bytes": max(0, int(dst_bytes)),
            "land": 0,
            "wrong_fragment": wrong_fragment,
            "urgent": urgent,
            "hot": np.random.poisson(0.5),
            "num_failed_logins": num_failed_logins,
            "logged_in": np.random.choice([0, 1], p=[0.3, 0.7]),
            "num_compromised": num_compromised,
            "root_shell": root_shell,
            "su_attempted": 0,
            "num_root": 0,
            "num_file_creations": np.random.poisson(0.1),
            "num_shells": 0,
            "num_access_files": np.random.poisson(0.2),
            "num_outbound_cmds": 0,
            "is_host_login": 0,
            "is_guest_login": np.random.choice([0, 1], p=[0.95, 0.05]),
            "count": np.random.poisson(2) + 1,
            "srv_count": np.random.poisson(2) + 1,
            "serror_rate": np.random.beta(0.1, 5) if is_attack else np.random.beta(0.01, 10),
            "srv_serror_rate": np.random.beta(0.1, 5) if is_attack else np.random.beta(0.01, 10),
            "rerror_rate": np.random.beta(0.05, 10),
            "srv_rerror_rate": np.random.beta(0.05, 10),
            "same_srv_rate": np.random.beta(5, 1),
            "diff_srv_rate": np.random.beta(1, 5),
            "srv_diff_host_rate": np.random.beta(1, 5),
            "dst_host_count": np.random.poisson(5) + 1,
            "dst_host_srv_count": np.random.poisson(3) + 1,
            "dst_host_same_srv_rate": np.random.beta(5, 1),
            "dst_host_diff_srv_rate": np.random.beta(1, 5),
            "dst_host_same_src_port_rate": np.random.beta(3, 2),
            "dst_host_srv_diff_host_rate": np.random.beta(1, 5),
            "dst_host_serror_rate": np.random.beta(0.1, 5),
            "dst_host_srv_serror_rate": np.random.beta(0.1, 5),
            "dst_host_rerror_rate": np.random.beta(0.05, 10),
            "dst_host_srv_rerror_rate": np.random.beta(0.05, 10),
            "label": "attack" if is_attack else "normal"
        }
        data.append(row)
    
    return pd.DataFrame(data)


def preprocess_network_data(df: pd.DataFrame) -> tuple:
    """Preprocess network data for ML models."""
    df = df.copy()
    
    # Encode categorical features
    le_protocol = LabelEncoder()
    le_service = LabelEncoder()
    le_flag = LabelEncoder()
    
    df["protocol_type"] = le_protocol.fit_transform(df["protocol_type"].astype(str))
    df["service"] = le_service.fit_transform(df["service"].astype(str))
    df["flag"] = le_flag.fit_transform(df["flag"].astype(str))
    
    # Map labels for classification
    le_label = LabelEncoder()
    y = le_label.fit_transform(df["label"])
    X = df.drop(columns=["label"])
    
    # Handle any inf or NaN
    X = X.replace([np.inf, -np.inf], np.nan).fillna(0)
    
    # Scale features
    scaler = StandardScaler()
    X_scaled = scaler.fit_transform(X)
    
    return X_scaled, y, scaler, {
        "protocol": le_protocol,
        "service": le_service,
        "flag": le_flag,
        "label": le_label
    }
