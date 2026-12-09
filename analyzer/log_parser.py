
import csv
from pathlib import Path


def read_logs(file_path):
    """Read security events from a CSV log file."""

    logs = []

    path = Path(file_path)

    if not path.exists():
        print(f"Error: Log file not found: {path}")
        return logs

    try:
        with path.open("r", newline="", encoding="utf-8") as file:
            reader = csv.DictReader(file)

            for row in reader:
                logs.append(row)

        print(f"Successfully loaded {len(logs)} log events.")

    except (OSError, csv.Error) as error:
        print(f"Error reading logs: {error}")

    return logs


def show_logs(logs):
    """Display extracted security events."""

    print("\n========== SECURITY LOGS ==========")

    for log in logs:
        print(
            f"Time: {log['timestamp']} | "
            f"IP: {log['source_ip']} | "
            f"User: {log['username']} | "
            f"Status: {log['status']}"
        )


if __name__ == "__main__":
    log_file = Path(__file__).resolve().parent.parent / "data" / "sample_logs.csv"

    security_logs = read_logs(log_file)

    show_logs(security_logs)
