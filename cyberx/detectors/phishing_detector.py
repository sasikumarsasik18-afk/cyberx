"""Phishing URL and email detection using pattern analysis."""

import re
from urllib.parse import urlparse
from config import PHISHING_PATTERNS


class PhishingDetector:
    """Detects potential phishing URLs and suspicious patterns."""
    
    def __init__(self):
        self.phishing_keywords = PHISHING_PATTERNS
        self.suspicious_tlds = [".tk", ".ml", ".ga", ".cf", ".gq", ".xyz", ".top"]
        self.ip_pattern = re.compile(r"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}")
    
    def analyze_url(self, url: str) -> dict:
        """Analyze URL for phishing indicators."""
        if not url or not url.strip():
            return {"is_phishing": False, "risk_score": 0, "reasons": []}
        
        url = url.strip().lower()
        reasons = []
        risk_score = 0
        
        # Check for IP address instead of domain
        if self.ip_pattern.search(url):
            reasons.append("URL contains IP address instead of domain")
            risk_score += 30
        
        # Check URL length
        if len(url) > 100:
            reasons.append("Suspiciously long URL")
            risk_score += 15
        
        # Check for suspicious TLDs
        parsed = urlparse(url if "://" in url else f"http://{url}")
        domain = parsed.netloc or parsed.path.split("/")[0]
        for tld in self.suspicious_tlds:
            if domain.endswith(tld):
                reasons.append(f"Suspicious TLD: {tld}")
                risk_score += 25
                break
        
        # Check for excessive subdomains
        subdomain_count = domain.count(".")
        if subdomain_count > 2:
            reasons.append(f"Excessive subdomains ({subdomain_count})")
            risk_score += 20
        
        # Check for keyword stuffing
        url_lower = url.lower()
        matched_keywords = [kw for kw in self.phishing_keywords if kw in url_lower]
        if len(matched_keywords) >= 3:
            reasons.append(f"Multiple phishing keywords: {matched_keywords}")
            risk_score += 25
        elif matched_keywords:
            risk_score += 10
        
        # Check for @ symbol (userinfo in URL)
        if "@" in url:
            reasons.append("URL contains @ (obfuscation attempt)")
            risk_score += 35
        
        # Check for hex encoding
        if "%" in url and re.search(r"%[0-9a-fA-F]{2}", url):
            hex_count = len(re.findall(r"%[0-9a-fA-F]{2}", url))
            if hex_count > 3:
                reasons.append("Excessive URL encoding (obfuscation)")
                risk_score += 20
        
        # Check for hyphens in domain
        if domain.count("-") > 2:
            reasons.append("Excessive hyphens in domain")
            risk_score += 15
        
        risk_score = min(risk_score, 100)
        is_phishing = risk_score >= 50
        
        return {
            "is_phishing": is_phishing,
            "risk_score": risk_score,
            "reasons": reasons,
            "domain": domain
        }
    
    def analyze_text(self, text: str) -> dict:
        """Analyze text for phishing indicators (emails, messages)."""
        if not text or not text.strip():
            return {"is_suspicious": False, "risk_score": 0, "reasons": []}
        
        text = text.strip().lower()
        reasons = []
        risk_score = 0
        
        # Urgency keywords
        urgency_words = ["urgent", "immediately", "verify now", "account suspended", "act now"]
        for word in urgency_words:
            if word in text:
                reasons.append(f"Urgency language: '{word}'")
                risk_score += 15
                break
        
        # Request for sensitive info
        sensitive_requests = ["password", "credit card", "ssn", "social security"]
        for req in sensitive_requests:
            if req in text:
                reasons.append(f"Requests sensitive information: '{req}'")
                risk_score += 20
                break
        
        # Generic greeting
        if any(g in text[:50] for g in ["dear customer", "dear user", "dear member"]):
            reasons.append("Generic greeting (common in phishing)")
            risk_score += 10
        
        risk_score = min(risk_score, 100)
        is_suspicious = risk_score >= 40
        
        return {
            "is_suspicious": is_suspicious,
            "risk_score": risk_score,
            "reasons": reasons
        }
