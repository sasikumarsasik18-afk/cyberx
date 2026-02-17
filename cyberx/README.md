# AI-Based Cyber Security Threat Detection Tool

**Team CYBERX** | Domain: Cyber Security | CSE/II/B | Project Expo 2K26

An AI-powered tool that intelligently identifies and prevents cyber threats in real-time using Machine Learning for network traffic analysis, log monitoring, and phishing detection.

## Features

- **Network Intrusion Detection (IDS)** - Isolation Forest + Random Forest for anomaly and threat classification
- **Phishing URL Detection** - Pattern-based analysis of URLs (suspicious TLDs, obfuscation, keywords)
- **Phishing Text/Email Analysis** - Detects urgency language, sensitive info requests
- **Security Log Analysis** - Identifies failed logins, SQL injection, XSS, path traversal, suspicious commands

## Installation

```bash
pip install -r requirements.txt
```

## Usage

**Web Interface (recommended):**
```bash
pip install -r requirements.txt
python -m streamlit run web_app.py
```
Then open http://localhost:8501 in your browser.

**Command-line (CLI):**
```bash
python app.py
```

**Train models first (required on first run):**
```bash
python app.py --train
```

**Train with custom sample count:**
```bash
python app.py --train --samples 10000
```

## Project Structure

```
cyberx/
├── app.py              # Main application & CLI
├── config.py           # Configuration
├── data_loader.py      # Data generation & preprocessing
├── requirements.txt
├── models/
│   ├── anomaly_detector.py   # Isolation Forest
│   └── threat_classifier.py  # Random Forest
└── detectors/
    ├── phishing_detector.py  # URL & text analysis
    ├── log_analyzer.py       # Security log analysis
    └── network_analyzer.py   # IDS
```

## Keywords

AI, Machine Learning, Cyber Security, Threat Detection, Anomaly Detection, Data Privacy, Python, IDS, Network Traffic Analysis, Malware & Phishing Detection
