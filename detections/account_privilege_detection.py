import csv
import os


# ============================================================
# WINDOWS ACCOUNT & PRIVILEGE ACTIVITY DETECTION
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
    "account_privilege_alerts.csv"
)


# ============================================================
# WINDOWS EVENT IDS
# ============================================================

EVENT_RULES = {
    "4720": {
        "type": "New User Account Created",
        "severity": "HIGH",
        "description": (
            "A new Windows user account was created."
        )
    },

    "4672": {
        "type": "Special Privileges Assigned",
        "severity": "HIGH",
        "description": (
            "Special privileges were assigned to a logon session."
        )
    }
}


# ============================================================
# LOAD EVENTS
# ============================================================

def load_events():

    if not os.path.exists(INPUT_FILE):

        print(
            "[ERROR] Normalized events file not found:"
        )

        print(INPUT_FILE)

        print(
            "\nRun log_parser.py first."
        )

        return []

    with open(
        INPUT_FILE,
        "r",
        encoding="utf-8-sig",
        newline=""
    ) as file:

        reader = csv.DictReader(file)

        return list(reader)


# ============================================================
# DETECT ACCOUNT / PRIVILEGE ACTIVITY
# ============================================================

def detect_activity(events):

    alerts = []

    for event in events:

        event_id = (
            event.get(
                "EventID",
                ""
            ).strip()
        )

        if event_id not in EVENT_RULES:
            continue

        rule = EVENT_RULES[event_id]

        alerts.append(
            {
                "AlertType":
                    rule["type"],

                "Severity":
                    rule["severity"],

                "Timestamp":
                    event.get(
                        "Timestamp",
                        ""
                    ),

                "Computer":
                    event.get(
                        "Computer",
                        ""
                    ),

                "Username":
                    event.get(
                        "Username",
                        ""
                    ),

                "SourceIP":
                    event.get(
                        "SourceIP",
                        ""
                    ),

                "EventID":
                    event_id,

                "Indicators":
                    f"Windows Event ID {event_id}",

                "Description":
                    rule["description"]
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
        "EventID",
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

        writer.writerows(
            alerts
        )


# ============================================================
# DISPLAY ALERTS
# ============================================================

def display_alerts(alerts):

    print(
        f"\n[+] Account/Privilege alerts: "
        f"{len(alerts)}"
    )

    if not alerts:

        print(
            "[+] No account or privilege activity detected."
        )

        return

    for number, alert in enumerate(
        alerts,
        start=1
    ):

        print(
            f"\nALERT #{number}"
        )

        print(
            f" - Type: {alert['AlertType']}"
        )

        print(
            f" - Severity: {alert['Severity']}"
        )

        print(
            f" - Event ID: {alert['EventID']}"
        )

        print(
            f" - User: {alert['Username']}"
        )

        print(
            f" - Source IP: {alert['SourceIP']}"
        )

        print(
            f" - Indicators: {alert['Indicators']}"
        )

        print(
            f" - Description: {alert['Description']}"
        )


# ============================================================
# MAIN
# ============================================================

def main():

    print("=" * 70)

    print(
        "WINDOWS ACCOUNT & PRIVILEGE ACTIVITY DETECTION"
    )

    print("=" * 70)

    events = load_events()

    if not events:
        return

    print(
        f"\n[+] Loaded events: {len(events)}"
    )

    alerts = detect_activity(
        events
    )

    save_alerts(
        alerts
    )

    display_alerts(
        alerts
    )

    print(
        "\n[+] Alerts saved to:"
    )

    print(
        OUTPUT_FILE
    )

    print(
        "\n" + "=" * 70
    )

    print(
        "ACCOUNT & PRIVILEGE DETECTION COMPLETED"
    )

    print("=" * 70)


if __name__ == "__main__":
    main()