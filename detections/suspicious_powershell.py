import csv
import os


# ============================================================
# SUSPICIOUS POWERSHELL DETECTION
# ============================================================

BASE_DIR = os.path.dirname(
    os.path.dirname(os.path.abspath(__file__))
)

INPUT_FILE = os.path.join(
    BASE_DIR,
    "analysis",
    "normalized_events.csv"
)

OUTPUT_FILE = os.path.join(
    BASE_DIR,
    "analysis",
    "powershell_alerts.csv"
)


# ============================================================
# SUSPICIOUS PATTERNS
# ============================================================

SUSPICIOUS_PATTERNS = {
    "-encodedcommand": "Encoded PowerShell command",
    "-encodedcommand": "Encoded PowerShell command",
    "-executionpolicy bypass": "Execution Policy Bypass",
    "-ep bypass": "Execution Policy Bypass",
    "invoke-expression": "Invoke-Expression usage",
    "downloadstring": "Remote content retrieval",
    "downloadfile": "Remote file retrieval"
}


# ============================================================
# LOAD EVENTS
# ============================================================

def load_events():

    if not os.path.exists(INPUT_FILE):

        print("[ERROR] Normalized events file not found:")
        print(INPUT_FILE)

        print("\nRun log_parser.py first.")

        return []

    with open(
        INPUT_FILE,
        "r",
        encoding="utf-8-sig",
        newline=""
    ) as file:

        reader = csv.DictReader(file)

        events = list(reader)

    return events


# ============================================================
# DETECT POWERSHELL
# ============================================================

def detect_powershell(events):

    alerts = []

    for event in events:

        process_name = (
            event.get("ProcessName", "")
            .strip()
            .lower()
        )

        command_line = (
            event.get("CommandLine", "")
            .strip()
            .lower()
        )

        # Check both process name and command line
        if (
            "powershell" not in process_name
            and "powershell" not in command_line
        ):
            continue

        matched_indicators = []

        for pattern, description in SUSPICIOUS_PATTERNS.items():

            if pattern in command_line:

                if description not in matched_indicators:

                    matched_indicators.append(
                        description
                    )

        if not matched_indicators:
            continue

        # Determine severity
        if (
            "Encoded PowerShell command"
            in matched_indicators
            and
            "Execution Policy Bypass"
            in matched_indicators
        ):
            severity = "HIGH"

        else:
            severity = "MEDIUM"

        alerts.append(
            {
                "AlertType":
                    "Suspicious PowerShell Execution",

                "Severity":
                    severity,

                "Timestamp":
                    event.get("Timestamp", ""),

                "Computer":
                    event.get("Computer", ""),

                "Username":
                    event.get("Username", ""),

                "SourceIP":
                    event.get("SourceIP", ""),

                "ProcessName":
                    event.get("ProcessName", ""),

                "CommandLine":
                    event.get("CommandLine", ""),

                "Indicators":
                    "; ".join(
                        matched_indicators
                    ),

                "Description":
                    (
                        "PowerShell execution contains "
                        "suspicious command-line characteristics."
                    )
            }
        )

    return alerts


# ============================================================
# SAVE ALERTS
# ============================================================

def save_alerts(alerts):

    fieldnames = [
        "AlertType",
        "Severity",
        "Timestamp",
        "Computer",
        "Username",
        "SourceIP",
        "ProcessName",
        "CommandLine",
        "Indicators",
        "Description"
    ]

    with open(
        OUTPUT_FILE,
        "w",
        newline="",
        encoding="utf-8"
    ) as file:

        writer = csv.DictWriter(
            file,
            fieldnames=fieldnames
        )

        writer.writeheader()

        writer.writerows(alerts)


# ============================================================
# DISPLAY RESULTS
# ============================================================

def display_alerts(alerts):

    print(
        f"\n[+] PowerShell alerts: {len(alerts)}"
    )

    if not alerts:

        print(
            "[+] No suspicious PowerShell activity detected."
        )

        return

    for number, alert in enumerate(
        alerts,
        start=1
    ):

        print(f"\nALERT #{number}")

        print(
            f" - Type: {alert['AlertType']}"
        )

        print(
            f" - Severity: {alert['Severity']}"
        )

        print(
            f" - Timestamp: {alert['Timestamp']}"
        )

        print(
            f" - User: {alert['Username']}"
        )

        print(
            f" - Source IP: {alert['SourceIP']}"
        )

        print(
            f" - Process: {alert['ProcessName']}"
        )

        print(
            f" - Indicators: {alert['Indicators']}"
        )

        print(
            f" - Command: {alert['CommandLine']}"
        )


# ============================================================
# MAIN
# ============================================================

def main():

    print("=" * 70)
    print("SUSPICIOUS POWERSHELL DETECTION")
    print("=" * 70)

    events = load_events()

    if not events:
        return

    print(
        f"\n[+] Loaded events: {len(events)}"
    )

    alerts = detect_powershell(events)

    save_alerts(alerts)

    display_alerts(alerts)

    print(
        "\n[+] Alerts saved to:"
    )

    print(OUTPUT_FILE)

    print(
        "\n" + "=" * 70
    )

    print(
        "POWERSHELL DETECTION COMPLETED"
    )

    print("=" * 70)


if __name__ == "__main__":
    main()