import csv
import os
import sys


# ============================================================
# WINDOWS SECURITY LOG PARSER
# ============================================================

BASE_DIR = os.path.dirname(
    os.path.dirname(os.path.abspath(__file__))
)

LOG_FILE = os.path.join(
    BASE_DIR,
    "logs",
    "windows_security_sample.csv"
)

ANALYSIS_DIR = os.path.join(
    BASE_DIR,
    "analysis"
)

OUTPUT_FILE = os.path.join(
    ANALYSIS_DIR,
    "normalized_events.csv"
)


# ============================================================
# REQUIRED FIELDS
# ============================================================

REQUIRED_FIELDS = [
    "Timestamp",
    "EventID",
    "Computer",
    "Username",
    "SourceIP",
    "LogonType",
    "ProcessName",
    "CommandLine",
    "Description"
]


# ============================================================
# EVENT DESCRIPTIONS
# ============================================================

EVENT_NAMES = {

    "4624": "Successful Logon",

    "4625": "Failed Logon",

    "4672": "Special Privileges Assigned",

    "4688": "Process Creation",

    "4720": "User Account Created"
}


# ============================================================
# LOAD LOG FILE
# ============================================================

def load_logs():

    if not os.path.exists(LOG_FILE):

        print(
            "\n[ERROR] Log file not found:"
        )

        print(LOG_FILE)

        sys.exit(1)


    try:

        with open(
            LOG_FILE,
            "r",
            encoding="utf-8"
        ) as file:

            reader = csv.DictReader(file)

            if not reader.fieldnames:

                print(
                    "\n[ERROR] CSV contains no headers."
                )

                sys.exit(1)


            missing_fields = [
                field
                for field in REQUIRED_FIELDS
                if field not in reader.fieldnames
            ]


            if missing_fields:

                print(
                    "\n[ERROR] Missing required fields:"
                )

                for field in missing_fields:

                    print(
                        f" - {field}"
                    )

                sys.exit(1)


            logs = list(reader)


    except Exception as error:

        print(
            "\n[ERROR] Unable to read log file."
        )

        print(
            f"Reason: {error}"
        )

        sys.exit(1)


    return logs


# ============================================================
# NORMALIZE EVENTS
# ============================================================

def normalize_logs(logs):

    normalized = []


    for row in logs:

        event_id = row["EventID"].strip()

        event_name = EVENT_NAMES.get(
            event_id,
            "Unknown Event"
        )


        normalized_event = {

            "Timestamp":
                row["Timestamp"].strip(),

            "EventID":
                event_id,

            "EventName":
                event_name,

            "Computer":
                row["Computer"].strip(),

            "Username":
                row["Username"].strip(),

            "SourceIP":
                row["SourceIP"].strip(),

            "LogonType":
                row["LogonType"].strip(),

            "ProcessName":
                row["ProcessName"].strip(),

            "CommandLine":
                row["CommandLine"].strip(),

            "Description":
                row["Description"].strip()
        }


        normalized.append(
            normalized_event
        )


    return normalized


# ============================================================
# SAVE NORMALIZED EVENTS
# ============================================================

def save_normalized_logs(events):

    os.makedirs(
        ANALYSIS_DIR,
        exist_ok=True
    )


    fieldnames = [
        "Timestamp",
        "EventID",
        "EventName",
        "Computer",
        "Username",
        "SourceIP",
        "LogonType",
        "ProcessName",
        "CommandLine",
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
            events
        )


# ============================================================
# DISPLAY SUMMARY
# ============================================================

def display_summary(events):

    print(
        "\n[+] Total Events:",
        len(events)
    )


    print(
        "\n[+] Event Summary"
    )


    event_counts = {}


    for event in events:

        event_id = event["EventID"]

        event_counts[event_id] = (
            event_counts.get(
                event_id,
                0
            ) + 1
        )


    for event_id, count in sorted(
        event_counts.items()
    ):

        event_name = EVENT_NAMES.get(
            event_id,
            "Unknown Event"
        )

        print(
            f" - {event_id} | "
            f"{event_name}: "
            f"{count}"
        )


    print(
        "\n[+] Parsed Events"
    )


    for event in events:

        print(
            f" - {event['Timestamp']} | "
            f"Event {event['EventID']} | "
            f"{event['EventName']} | "
            f"User: {event['Username']} | "
            f"Source: {event['SourceIP']}"
        )


# ============================================================
# MAIN
# ============================================================

def main():

    print("=" * 70)

    print(
        "WINDOWS SECURITY LOG PARSER"
    )

    print("=" * 70)


    print(
        "\n[+] Loading:"
    )

    print(LOG_FILE)


    logs = load_logs()


    print(
        f"\n[+] Loaded {len(logs)} raw events"
    )


    events = normalize_logs(
        logs
    )


    save_normalized_logs(
        events
    )


    display_summary(
        events
    )


    print(
        "\n[+] Normalized log saved to:"
    )

    print(
        OUTPUT_FILE
    )


    print(
        "\n" + "=" * 70
    )

    print(
        "LOG PARSING COMPLETED SUCCESSFULLY"
    )

    print(
        "=" * 70
    )


if __name__ == "__main__":

    main()