
from collections import defaultdict
from detection.severity import calculate_severity


def detect_suspicious_ips(logs, threshold=3):
    """Detect IP addresses with repeated failed login activity."""

    ip_failures = defaultdict(int)
    last_seen = {}

    for log in logs:
        if log["status"].lower() == "failed":
            ip = log["source_ip"]
            ip_failures[ip] += 1
            last_seen[ip] = log["timestamp"]

    alerts = []

    for ip, count in ip_failures.items():
        if count >= threshold:
            alerts.append({
                "source_ip": ip,
                "failed_attempts": count,
                "severity": calculate_severity(count),
                "timestamp": last_seen[ip],
                "alert": "Suspicious IP Activity"
            })

    return alerts


def show_ip_alerts(alerts):
    print("\n========== IP SECURITY ALERTS ==========")

    if not alerts:
        print("No suspicious IP activity detected.")
        return

    for alert in alerts:
        print(f"\nAlert: {alert['alert']}")
        print(f"IP Address: {alert['source_ip']}")
        print(f"Failed Attempts: {alert['failed_attempts']}")
        print(f"Severity: {alert['severity']}")
        print(f"Timestamp: {alert['timestamp']}")
        print("------------------------------------")
