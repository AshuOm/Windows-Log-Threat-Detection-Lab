import csv
import os


# ============================================================
# MITRE ATT&CK DETECTION MAPPER
# ============================================================

BASE_DIR = os.path.dirname(
    os.path.dirname(os.path.abspath(__file__))
)

INPUT_FILE = os.path.join(
    BASE_DIR,
    "analysis",
    "consolidated_alerts.csv"
)

OUTPUT_FILE = os.path.join(
    BASE_DIR,
    "analysis",
    "mitre_mapping.csv"
)


# ============================================================
# MITRE ATT&CK MAPPINGS
# ============================================================

MITRE_RULES = {

    "Possible Account Compromise": {
        "TechniqueID": "T1110",
        "Technique": "Brute Force",
        "Tactic": "Credential Access",
        "Rationale": (
            "Multiple failed authentication attempts "
            "followed by successful authentication."
        )
    },

    "Potential Brute-Force Attack": {
        "TechniqueID": "T1110",
        "Technique": "Brute Force",
        "Tactic": "Credential Access",
        "Rationale": (
            "Repeated failed authentication attempts "
            "against an account."
        )
    },

    "Suspicious PowerShell Execution": {
        "TechniqueID": "T1059.001",
        "Technique": "PowerShell",
        "Tactic": "Execution",
        "Rationale": (
            "PowerShell command execution containing "
            "suspicious command-line characteristics."
        )
    },

    "New User Account Created": {
        "TechniqueID": "T1136",
        "Technique": "Create Account",
        "Tactic": "Persistence",
        "Rationale": (
            "Creation of a new user account may indicate "
            "attempted persistence."
        )
    },

    "Special Privileges Assigned": {
        "TechniqueID": "T1078",
        "Technique": "Valid Accounts",
        "Tactic": "Defense Evasion / Persistence / Privilege",
        "Rationale": (
            "Privileged logon activity should be investigated "
            "for potential misuse of authorized credentials."
        )
    }
}


# ============================================================
# LOAD ALERTS
# ============================================================

def load_alerts():

    if not os.path.exists(INPUT_FILE):

        print(
            "[ERROR] Consolidated alerts not found:"
        )

        print(INPUT_FILE)

        print(
            "\nRun detection_engine.py first."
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
# MAP ALERTS
# ============================================================

def map_alerts(alerts):

    mapped = []

    for alert in alerts:

        alert_type = alert.get(
            "AlertType",
            ""
        )

        rule = MITRE_RULES.get(
            alert_type
        )

        if not rule:

            technique_id = "N/A"
            technique = "Unmapped"
            tactic = "Unmapped"
            rationale = (
                "No MITRE ATT&CK mapping configured."
            )

        else:

            technique_id = rule["TechniqueID"]
            technique = rule["Technique"]
            tactic = rule["Tactic"]
            rationale = rule["Rationale"]


        mapped.append(
            {
                "AlertType":
                    alert_type,

                "Severity":
                    alert.get(
                        "Severity",
                        ""
                    ),

                "RiskScore":
                    alert.get(
                        "RiskScore",
                        ""
                    ),

                "Priority":
                    alert.get(
                        "Priority",
                        ""
                    ),

                "Username":
                    alert.get(
                        "Username",
                        ""
                    ),

                "SourceIP":
                    alert.get(
                        "SourceIP",
                        ""
                    ),

                "TechniqueID":
                    technique_id,

                "Technique":
                    technique,

                "Tactic":
                    tactic,

                "Rationale":
                    rationale
            }
        )

    return mapped


# ============================================================
# SAVE MAPPING
# ============================================================

def save_mapping(mapped):

    fieldnames = [
        "AlertType",
        "Severity",
        "RiskScore",
        "Priority",
        "Username",
        "SourceIP",
        "TechniqueID",
        "Technique",
        "Tactic",
        "Rationale"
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
            mapped
        )


# ============================================================
# DISPLAY RESULTS
# ============================================================

def display_results(mapped):

    print(
        f"\n[+] MITRE mappings: "
        f"{len(mapped)}"
    )

    for number, item in enumerate(
        mapped,
        start=1
    ):

        print(
            f"\nALERT #{number}"
        )

        print(
            f" - Alert: {item['AlertType']}"
        )

        print(
            f" - Technique: "
            f"{item['TechniqueID']} "
            f"{item['Technique']}"
        )

        print(
            f" - Tactic: {item['Tactic']}"
        )

        print(
            f" - Priority: {item['Priority']}"
        )


# ============================================================
# MAIN
# ============================================================

def main():

    print("=" * 70)

    print(
        "MITRE ATT&CK DETECTION MAPPER"
    )

    print("=" * 70)


    alerts = load_alerts()

    if not alerts:
        return


    mapped = map_alerts(
        alerts
    )


    save_mapping(
        mapped
    )


    display_results(
        mapped
    )


    print(
        "\n[+] MITRE mapping saved to:"
    )

    print(
        OUTPUT_FILE
    )


    print(
        "\n" + "=" * 70
    )

    print(
        "MITRE ATT&CK MAPPING COMPLETED"
    )

    print("=" * 70)


if __name__ == "__main__":

    main()