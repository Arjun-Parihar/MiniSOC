
from analyzer.log_parser import read_logs

from detection.login_detection import (
    detect_failed_logins,
    show_alerts
)

from detection.ip_detection import (
    detect_suspicious_ips,
    show_ip_alerts
)

logs = read_logs("data/sample_logs.csv")

# Test login detection
alerts = detect_failed_logins(logs)
show_alerts(alerts)

# Test IP detection
ip_alerts = detect_suspicious_ips(logs)
show_ip_alerts(ip_alerts)
