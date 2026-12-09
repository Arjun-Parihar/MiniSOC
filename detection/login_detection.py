
from collections import defaultdict
from detection.severity import calculate_severity


def detect_failed_logins(logs, threshold=3):
    """Detect repeated failed login attempts."""

    failed_attempts = defaultdict(int)
    ip_attempts = defaultdict(int)
    last_failed_time = {}

    for log in logs:
        if log["status"].lower() == "failed":
            ip = log["source_ip"]
            username = log["username"]

            failed_attempts[(ip, username)] += 1
            ip_attempts[ip] += 1
            last_failed_time[(ip, username)] = log["timestamp"]

    alerts = []

    # Detect repeated failures for the same account
    for (ip, username), count in failed_attempts.items():

        if count >= threshold:
            severity = calculate_severity(count)

            alerts.append({
                "source_ip": ip,
                "username": username,
                "failed_attempts": count,
                "severity": severity,
                "timestamp": last_failed_time[(ip, username)],
                "alert": "Multiple Failed Login Attempts"
            })

    # Detect one IP targeting multiple accounts
    for ip, count in ip_attempts.items():

        targeted_users = {
            username
            for (source_ip, username) in failed_attempts
            if source_ip == ip
        }

        if count >= threshold and len(targeted_users) >= 2:
            severity = calculate_severity(count)

            alerts.append({
                "source_ip": ip,
                "username": "Multiple Accounts",
                "failed_attempts": count,
                "severity": severity,
                "timestamp": "See individual events",
                "alert": "Repeated Failed Logins From Same IP"
            })

    return alerts


def show_alerts(alerts):
    print("\n========== SECURITY ALERTS ==========")

    if not alerts:
        print("No suspicious login activity detected.")
        return

    for alert in alerts:
        print(f"\nAlert: {alert['alert']}")
        print(f"IP Address: {alert['source_ip']}")
        print(f"Username: {alert['username']}")
        print(f"Failed Attempts: {alert['failed_attempts']}")
        print(f"Severity: {alert['severity']}")
        print(f"Timestamp: {alert['timestamp']}")
        print("------------------------------------")
