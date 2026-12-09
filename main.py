
from analyzer.log_parser import read_logs
from detection.login_detection import detect_failed_logins
from detection.ip_detection import detect_suspicious_ips


def run_minisoc():
    print("\n===================================")
    print("       MINISOC SECURITY ENGINE")
    print("===================================")

    log_file = "data/sample_logs.csv"

    # Load security logs
    logs = read_logs(log_file)

    if not logs:
        print("No logs available. Stopping analysis.")
        return

    # Run detection modules
    login_alerts = detect_failed_logins(logs)
    ip_alerts = detect_suspicious_ips(logs)

    # Display summary
    total_alerts = len(login_alerts) + len(ip_alerts)

    print("\n========== ANALYSIS SUMMARY ==========")
    print(f"Total log events: {len(logs)}")
    print(f"Login alerts: {len(login_alerts)}")
    print(f"IP alerts: {len(ip_alerts)}")
    print(f"Total alerts: {total_alerts}")

    print("\n========== LOGIN SECURITY ALERTS ==========")

    for alert in login_alerts:
        print(
            f"{alert['alert']} | "
            f"IP: {alert['source_ip']} | "
            f"User: {alert['username']} | "
            f"Severity: {alert['severity']}"
        )

    print("\n========== IP SECURITY ALERTS ==========")

    for alert in ip_alerts:
        print(
            f"{alert['alert']} | "
            f"IP: {alert['source_ip']} | "
            f"Failed Attempts: {alert['failed_attempts']} | "
            f"Severity: {alert['severity']}"
        )

    print("\nMiniSOC analysis completed.")


if __name__ == "__main__":
    run_minisoc()
