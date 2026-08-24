import csv
import os
from collections import defaultdict
from datetime import datetime


# ============================================================
# WINDOWS BRUTE-FORCE DETECTION
# ============================================================

BASE_DIR = os.path.dirname(
    os.path.dirname(
        os.path.abspath(__file__)
    )
)

INPUT_FILE = os.path.join(
    BASE_DIR,
    "analysis",
    "normalized_events.csv"
)

OUTPUT_DIR = os.path.join(
    BASE_DIR,
    "analysis"
)

OUTPUT_FILE = os.path.join(
    OUTPUT_DIR,
    "brute_force_alerts.csv"
)


# Number of failed logins required to trigger an alert
FAILURE_THRESHOLD = 5


# ============================================================
# LOAD NORMALIZED EVENTS
# ============================================================

def load_events():

    if not os.path.exists(INPUT_FILE):

        print(
            "[ERROR] Normalized event file not found:"
        )

        print(INPUT_FILE)

        print(
            "\nRun log_parser.py first."
        )

        return []

    with open(
        INPUT_FILE,
        "r",
        encoding="utf-8"
    ) as file:

        reader = csv.DictReader(file)

        return list(reader)


# ============================================================
# PARSE TIMESTAMP
# ============================================================

def parse_timestamp(timestamp):

    try:

        return datetime.strptime(
            timestamp,
            "%Y-%m-%d %H:%M:%S"
        )

    except ValueError:

        return None


# ============================================================
# DETECT BRUTE FORCE
# ============================================================

def detect_brute_force(events):

    failed_attempts = defaultdict(list)

    successful_logons = defaultdict(list)


    # --------------------------------------------------------
    # Collect authentication events
    # --------------------------------------------------------

    for event in events:

        event_id = event["EventID"]

        username = event["Username"]

        source_ip = event["SourceIP"]

        timestamp = parse_timestamp(
            event["Timestamp"]
        )


        if event_id == "4625":

            key = (
                username,
                source_ip
            )

            failed_attempts[key].append(
                timestamp
            )


        elif event_id == "4624":

            key = (
                username,
                source_ip
            )

            successful_logons[key].append(
                timestamp
            )


    alerts = []


    # --------------------------------------------------------
    # Analyze failed attempts
    # --------------------------------------------------------

    for key, failures in failed_attempts.items():

        username, source_ip = key

        valid_failures = [
            timestamp
            for timestamp in failures
            if timestamp is not None
        ]


        failure_count = len(
            valid_failures
        )


        if failure_count < FAILURE_THRESHOLD:

            continue


        first_failure = min(
            valid_failures
        )

        last_failure = max(
            valid_failures
        )


        # ----------------------------------------------------
        # Check for successful login after failures
        # ----------------------------------------------------

        successful_after_failures = False

        success_time = None


        for success in successful_logons.get(
            key,
            []
        ):

            if (
                success is not None
                and success > last_failure
            ):

                successful_after_failures = True

                success_time = success

                break


        if successful_after_failures:

            severity = "HIGH"

            alert_type = (
                "Possible Account Compromise"
            )

            description = (
                f"{failure_count} failed login attempts "
                f"from {source_ip} against account "
                f"{username}, followed by a successful login."
            )

        else:

            severity = "MEDIUM"

            alert_type = (
                "Potential Brute-Force Attack"
            )

            description = (
                f"{failure_count} failed login attempts "
                f"from {source_ip} against account "
                f"{username}."
            )


        alerts.append(
            {
                "AlertType": alert_type,
                "Severity": severity,
                "Username": username,
                "SourceIP": source_ip,
                "FailureCount": failure_count,
                "FirstFailure": first_failure,
                "LastFailure": last_failure,
                "SuccessfulLoginAfterFailures":
                    "Yes"
                    if successful_after_failures
                    else "No",
                "SuccessTime":
                    success_time
                    if success_time
                    else "",
                "Description": description
            }
        )


    return alerts


# ============================================================
# SAVE ALERTS
# ============================================================

def save_alerts(alerts):

    os.makedirs(
        OUTPUT_DIR,
        exist_ok=True
    )


    fieldnames = [
        "AlertType",
        "Severity",
        "Username",
        "SourceIP",
        "FailureCount",
        "FirstFailure",
        "LastFailure",
        "SuccessfulLoginAfterFailures",
        "SuccessTime",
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
# DISPLAY RESULTS
# ============================================================

def display_alerts(alerts):

    print(
        f"\n[+] Brute-force alerts: "
        f"{len(alerts)}"
    )


    if not alerts:

        print(
            "[+] No brute-force activity detected."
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
            f" - Username: {alert['Username']}"
        )

        print(
            f" - Source IP: {alert['SourceIP']}"
        )

        print(
            f" - Failed Attempts: "
            f"{alert['FailureCount']}"
        )

        print(
            f" - Successful Login After Failures: "
            f"{alert['SuccessfulLoginAfterFailures']}"
        )

        print(
            f" - Description: "
            f"{alert['Description']}"
        )


# ============================================================
# MAIN
# ============================================================

def main():

    print("=" * 70)

    print(
        "WINDOWS BRUTE-FORCE DETECTION"
    )

    print("=" * 70)


    print(
        f"\n[+] Failure threshold: "
        f"{FAILURE_THRESHOLD}"
    )


    events = load_events()


    if not events:

        return


    print(
        f"[+] Loaded events: "
        f"{len(events)}"
    )


    alerts = detect_brute_force(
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
        "BRUTE-FORCE DETECTION COMPLETED"
    )

    print(
        "=" * 70
    )


if __name__ == "__main__":

    main()