"""System and security log analysis for threat detection."""

import re
from datetime import datetime
from collections import defaultdict


class LogAnalyzer:
    """Analyzes system logs for suspicious patterns and anomalies."""
    
    def __init__(self):
        self.failed_login_pattern = re.compile(
            r"(?:failed|invalid|authentication failure|access denied).*?(?:user|login|password)",
            re.IGNORECASE
        )
        self.brute_force_threshold = 5  # Failed attempts from same source
        self.suspicious_commands = [
            "rm -rf", "format", "del /f", "wget ", "curl ", "nc -",
            "nmap", "sqlmap", "eval(", "exec(", "system("
        ]
    
    def analyze_log_line(self, log_line: str) -> dict:
        """Analyze a single log line for threats."""
        if not log_line or not log_line.strip():
            return {"is_threat": False, "threat_type": None, "severity": 0}
        
        log_lower = log_line.lower()
        threat_type = None
        severity = 0
        
        # Check for failed login
        if self.failed_login_pattern.search(log_line):
            threat_type = "failed_login"
            severity = 30
        
        # Check for suspicious commands
        for cmd in self.suspicious_commands:
            if cmd.lower() in log_lower:
                threat_type = "suspicious_command"
                severity = max(severity, 70)
                break
        
        # Check for SQL injection patterns
        sql_patterns = ["' or '1'='1", "union select", "drop table", "insert into"]
        for pattern in sql_patterns:
            if pattern in log_lower:
                threat_type = "sql_injection"
                severity = 90
                break
        
        # Check for path traversal
        if ".." in log_line and ("/" in log_line or "\\" in log_line):
            threat_type = "path_traversal"
            severity = max(severity, 60)
        
        # Check for XSS patterns
        xss_patterns = ["<script", "javascript:", "onerror=", "onload="]
        for pattern in xss_patterns:
            if pattern in log_lower:
                threat_type = "xss_attempt"
                severity = max(severity, 65)
                break
        
        is_threat = severity >= 30
        
        return {
            "is_threat": is_threat,
            "threat_type": threat_type,
            "severity": severity,
            "log_preview": log_line[:100] + "..." if len(log_line) > 100 else log_line
        }
    
    def analyze_log_batch(self, log_lines: list) -> dict:
        """Analyze multiple log lines and detect patterns."""
        results = []
        failed_logins = defaultdict(int)
        threats_found = []
        
        for line in log_lines:
            result = self.analyze_log_line(line)
            results.append(result)
            
            if result["threat_type"] == "failed_login":
                # Extract source if possible (simplified)
                failed_logins["unknown"] += 1
            
            if result["is_threat"]:
                threats_found.append(result)
        
        # Check for brute force
        brute_force_detected = any(count >= self.brute_force_threshold 
                                   for count in failed_logins.values())
        
        return {
            "total_lines": len(log_lines),
            "threats_found": len(threats_found),
            "brute_force_detected": brute_force_detected,
            "threat_details": threats_found[:10],  # Limit for display
            "risk_level": "high" if len(threats_found) > 5 else 
                         "medium" if len(threats_found) > 0 else "low"
        }
    
    def generate_sample_logs(self, n: int = 20) -> list:
        """Generate sample log entries for testing."""
        import random
        
        normal_logs = [
            "2026-02-17 10:15:23 INFO User admin logged in successfully",
            "2026-02-17 10:16:45 INFO Connection established from 192.168.1.10",
            "2026-02-17 10:17:12 DEBUG Processing request /api/status",
            "2026-02-17 10:18:33 INFO Backup completed successfully",
        ]
        
        suspicious_logs = [
            "2026-02-17 10:20:01 WARN Failed login attempt for user root from 10.0.0.50",
            "2026-02-17 10:20:02 WARN Authentication failure for user admin",
            "2026-02-17 10:21:15 CRITICAL Invalid access attempt - user: guest",
            "2026-02-17 10:22:00 ALERT Suspicious activity: rm -rf /tmp/* detected",
            "2026-02-17 10:23:45 WARN Possible SQL injection: ' OR '1'='1 in request",
            "2026-02-17 10:24:12 ALERT Path traversal attempt: ../../../etc/passwd",
        ]
        
        logs = []
        for _ in range(n):
            if random.random() < 0.3:
                logs.append(random.choice(suspicious_logs))
            else:
                logs.append(random.choice(normal_logs))
        
        return logs
