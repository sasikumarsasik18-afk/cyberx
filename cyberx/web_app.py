"""
AI-Based Cyber Security Threat Detection Tool - Web Interface
Team CYBERX | Project Expo 2K26
"""

import os
import sys
import warnings
import joblib
import streamlit as st
from datetime import datetime

warnings.filterwarnings("ignore", message="X does not have valid feature names")

# Add project root to path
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


def train_models_if_needed():
    """Train models if they don't exist."""
    if not os.path.exists(os.path.join(MODELS_DIR, "anomaly_detector.joblib")):
        with st.spinner("Training AI models (first run)... This may take a minute."):
            df = generate_network_traffic_data(n_samples=3000)
            X, y, scaler, _ = preprocess_network_data(df)
            normal_mask = y == 1
            X_normal = X[normal_mask]

            anomaly_detector = AnomalyDetector(contamination=0.05)
            anomaly_detector.fit(X_normal)
            threat_classifier = ThreatClassifier()
            threat_classifier.fit(X, y)

            os.makedirs(MODELS_DIR, exist_ok=True)
            anomaly_detector.save(os.path.join(MODELS_DIR, "anomaly_detector.joblib"))
            threat_classifier.save(os.path.join(MODELS_DIR, "threat_classifier.joblib"))
            joblib.dump(scaler, SCALER_PATH)


@st.cache_resource
def load_detectors():
    """Load all detectors (cached)."""
    train_models_if_needed()
    phishing = PhishingDetector()
    log_analyzer = LogAnalyzer()
    network = NetworkAnalyzer(models_dir=MODELS_DIR)
    network.load_models()
    network.scaler = joblib.load(SCALER_PATH) if os.path.exists(SCALER_PATH) else None
    return phishing, log_analyzer, network


def main():
    st.set_page_config(
        page_title="CYBERX - Threat Detection",
        page_icon="🛡️",
        layout="wide",
        initial_sidebar_state="expanded",
    )

    # Custom CSS for cyber theme
    st.markdown("""
    <style>
    @import url('https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;600&family=Space+Grotesk:wght@400;600;700&display=swap');
    
    .main { background: linear-gradient(180deg, #0d1117 0%, #161b22 100%); }
    
    .cyber-header {
        background: linear-gradient(90deg, #238636 0%, #2ea043 50%, #56d364 100%);
        -webkit-background-clip: text;
        -webkit-text-fill-color: transparent;
        font-family: 'Space Grotesk', sans-serif;
        font-size: 2.2rem;
        font-weight: 700;
        margin-bottom: 0;
    }
    
    .subtitle { color: #8b949e; font-size: 1rem; margin-top: 0; }
    
    .metric-card {
        background: #21262d;
        border: 1px solid #30363d;
        border-radius: 12px;
        padding: 1.2rem;
        margin: 0.5rem 0;
    }
    
    .threat-badge { background: #da3633; color: white; padding: 4px 12px; border-radius: 20px; font-weight: 600; }
    .safe-badge { background: #238636; color: white; padding: 4px 12px; border-radius: 20px; font-weight: 600; }
    
    div[data-testid="stMetricValue"] { font-family: 'JetBrains Mono', monospace; }
    
    .stTabs [data-baseweb="tab-list"] { gap: 8px; }
    .stTabs [data-baseweb="tab"] {
        background: #21262d;
        border-radius: 8px;
        padding: 10px 20px;
        border: 1px solid #30363d;
    }
    .stTabs [aria-selected="true"] { background: #238636; border-color: #238636; }
    </style>
    """, unsafe_allow_html=True)

    phishing, log_analyzer, network = load_detectors()

    # Header
    st.markdown('<p class="cyber-header">🛡️ CYBERX</p>', unsafe_allow_html=True)
    st.markdown(
        '<p class="subtitle">AI-Based Cyber Security Threat Detection | Team CYBERX | Project Expo 2K26</p>',
        unsafe_allow_html=True,
    )
    st.markdown("---")

    # Tabs
    tab1, tab2, tab3, tab4, tab5 = st.tabs([
        "🔗 Phishing URL",
        "📧 Phishing Text/Email",
        "📋 Log Analysis",
        "🌐 Network IDS",
        "⚡ Full Scan",
    ])

    with tab1:
        st.subheader("Phishing URL Detection")
        url = st.text_input("Enter URL to analyze", placeholder="https://example.com or http://suspicious-bank.tk/login")
        if st.button("Analyze URL", type="primary"):
            if url:
                result = phishing.analyze_url(url)
                col1, col2, col3 = st.columns(3)
                with col1:
                    st.metric("Risk Score", f"{result['risk_score']}/100")
                with col2:
                    status = "🔴 THREAT" if result["is_phishing"] else "🟢 Safe"
                    st.metric("Result", status)
                with col3:
                    domain = result.get("domain", "N/A")
                    st.metric("Domain", domain[:35] + "..." if len(domain) > 35 else domain)
                if result["reasons"]:
                    with st.expander("Detection details"):
                        for r in result["reasons"]:
                            st.write(f"• {r}")
            else:
                st.warning("Please enter a URL.")

    with tab2:
        st.subheader("Phishing Text/Email Analysis")
        text = st.text_area("Enter text or email content to analyze", placeholder="Dear Customer, Your account has been suspended...", height=120)
        if st.button("Analyze Text", type="primary"):
            if text:
                result = phishing.analyze_text(text)
                col1, col2 = st.columns(2)
                with col1:
                    st.metric("Risk Score", f"{result['risk_score']}/100")
                with col2:
                    status = "🔴 Suspicious" if result["is_suspicious"] else "🟢 Safe"
                    st.metric("Result", status)
                if result["reasons"]:
                    with st.expander("Detection details"):
                        for r in result["reasons"]:
                            st.write(f"• {r}")
            else:
                st.warning("Please enter some text.")

    with tab3:
        st.subheader("Security Log Analysis")
        n_logs = st.slider("Number of sample logs", 5, 50, 20)
        if st.button("Analyze Logs", type="primary"):
            with st.spinner("Analyzing logs..."):
                logs = log_analyzer.generate_sample_logs(n_logs)
                result = log_analyzer.analyze_log_batch(logs)
            col1, col2, col3, col4 = st.columns(4)
            with col1:
                st.metric("Lines Analyzed", result["total_lines"])
            with col2:
                st.metric("Threats Found", result["threats_found"])
            with col3:
                st.metric("Brute Force", "Yes" if result["brute_force_detected"] else "No")
            with col4:
                risk_color = {"low": "🟢", "medium": "🟡", "high": "🔴"}
                st.metric("Risk Level", f"{risk_color.get(result['risk_level'], '')} {result['risk_level'].upper()}")
            if result["threat_details"]:
                with st.expander("Threat details"):
                    for t in result["threat_details"]:
                        st.write(f"• **{t['threat_type']}** (severity: {t['severity']})")
            with st.expander("Sample logs"):
                for log in logs[:10]:
                    st.code(log, language=None)

    with tab4:
        st.subheader("Network Intrusion Detection (IDS)")
        n_packets = st.slider("Number of packets to analyze", 5, 50, 20)
        if st.button("Analyze Traffic", type="primary"):
            with st.spinner("Analyzing network traffic..."):
                df = generate_network_traffic_data(n_samples=n_packets)
                X, _, scale, _ = preprocess_network_data(df)
                threats = 0
                threat_list = []
                for i in range(len(X)):
                    result = network.analyze_traffic(X[i], scaler=scale)
                    if result["is_threat"]:
                        threats += 1
                        threat_list.append(f"Packet {i+1}: {result['threat_type']} (conf: {result['confidence']:.2f})")
            col1, col2, col3 = st.columns(3)
            with col1:
                st.metric("Packets Analyzed", n_packets)
            with col2:
                st.metric("Threats Detected", threats)
            with col3:
                st.metric("Threat Rate", f"{(threats/n_packets*100):.0f}%")
            if threat_list:
                with st.expander("Threat details"):
                    for t in threat_list:
                        st.write(f"• {t}")

    with tab5:
        st.subheader("Full Security Scan")
        if st.button("Run Full Scan", type="primary"):
            with st.spinner("Running full security scan..."):
                test_url = "http://secure-bank-login-verify.tk/account/update"
                p_result = phishing.analyze_url(test_url)
                logs = log_analyzer.generate_sample_logs(20)
                l_result = log_analyzer.analyze_log_batch(logs)
                df = generate_network_traffic_data(n_samples=50)
                X, _, scale, _ = preprocess_network_data(df)
                n_threats = sum(1 for i in range(len(X)) if network.analyze_traffic(X[i], scaler=scale)["is_threat"])
                total = (1 if p_result["is_phishing"] else 0) + l_result["threats_found"] + n_threats

            st.success(f"Scan completed at {datetime.now().strftime('%H:%M:%S')}")
            st.markdown("---")
            c1, c2, c3, c4 = st.columns(4)
            with c1:
                st.metric("Phishing URL", "🔴 Threat" if p_result["is_phishing"] else "🟢 Safe", f"Score: {p_result['risk_score']}")
            with c2:
                st.metric("Log Analysis", l_result["threats_found"], f"in {l_result['total_lines']} lines")
            with c3:
                st.metric("Network IDS", f"{n_threats}/50", "packets flagged")
            with c4:
                st.metric("Total Alerts", total, "across all modules")
            st.markdown("---")
            st.info("Full scan tests: Phishing URL, Security Logs, and Network Traffic in one run.")

    # Footer
    st.markdown("---")
    st.caption("AI-Based Cyber Security Threat Detection | Team CYBERX | CSE/II/B | Project Expo 2K26")


if __name__ == "__main__":
    main()
