
def calculate_severity(failed_attempts):
    """Classify alert severity based on failed login attempts."""

    if failed_attempts >= 5:
        return "HIGH"
    elif failed_attempts >= 3:
        return "MEDIUM"
    else:
        return "LOW"
