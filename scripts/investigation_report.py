import csv
import os
from datetime import datetime


# ============================================================
# WINDOWS SOC INVESTIGATION REPORT GENERATOR
# ============================================================

BASE_DIR = os.path.dirname(
    os.path.dirname(os.path.abspath(__file__))
)

ANALYSIS_DIR = os.path.join(
    BASE_DIR,
    "analysis"
)

REPORT_DIR = os.path.join(
    BASE_DIR,
    "reports"
)

EVENTS_FILE = os.path.join(
    ANALYSIS_DIR,
    "normalized_events.csv"
)

ALERTS_FILE = os.path.join(
    ANALYSIS_DIR,
    "consolidated_alerts.csv"
)

MITRE_FILE = os.path.join(
    ANALYSIS_DIR,
    "mitre_mapping.csv"
)

REPORT_FILE = os.path.join(
    REPORT_DIR,
    "windows_soc_investigation_report.md"
)


# ============================================================
# LOAD CSV
# ============================================================

def load_csv(path):

    if not os.path.exists(path):

        print(
            f"[WARNING] File not found: {path}"
        )

        return []

    with open(
        path,
        "r",
        encoding="utf-8-sig",
        newline=""
    ) as file:

        reader = csv.DictReader(file)

        return list(reader)


# ============================================================
# DETERMINE OVERALL SEVERITY
# ============================================================

def determine_overall_severity(alerts):

    priorities = [
        alert.get("Priority", "")
        for alert in alerts
    ]

    if "CRITICAL" in priorities:
        return "CRITICAL"

    if "HIGH" in priorities:
        return "HIGH"

    if "MEDIUM" in priorities:
        return "MEDIUM"

    return "LOW"


# ============================================================
# GENERATE TIMELINE
# ============================================================

def generate_timeline(events):

    timeline = []

    for event in events:

        timeline.append(
            {
                "Timestamp":
                    event.get(
                        "Timestamp",
                        ""
                    ),

                "EventID":
                    event.get(
                        "EventID",
                        ""
                    ),

                "EventName":
                    event.get(
                        "EventName",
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

                "Description":
                    event.get(
                        "Description",
                        ""
                    )
            }
        )

    timeline.sort(
        key=lambda x: x["Timestamp"]
    )

    return timeline


# ============================================================
# GENERATE REPORT
# ============================================================

def generate_report(
    events,
    alerts,
    mitre
):

    os.makedirs(
        REPORT_DIR,
        exist_ok=True
    )

    overall_severity = (
        determine_overall_severity(
            alerts
        )
    )


    # --------------------------------------------------------
    # Identify highest risk alert
    # --------------------------------------------------------

    highest_risk = None

    if alerts:

        highest_risk = max(
            alerts,
            key=lambda x: int(
                x.get(
                    "RiskScore",
                    0
                )
            )
        )


    # --------------------------------------------------------
    # Build report
    # --------------------------------------------------------

    report = []

    report.append(
        "# Windows SOC Investigation Report"
    )

    report.append("")

    report.append(
        "## 1. Executive Summary"
    )

    report.append("")

    report.append(
        "A simulated Windows security event dataset "
        "was analyzed using a Python-based SOC detection "
        "pipeline. The investigation identified multiple "
        "security alerts involving authentication activity, "
        "PowerShell execution, account creation, and "
        "privileged activity."
    )

    report.append("")

    report.append(
        f"**Overall Severity:** {overall_severity}"
    )

    report.append("")

    report.append(
        f"**Total Events Analyzed:** {len(events)}"
    )

    report.append("")

    report.append(
        f"**Total Alerts:** {len(alerts)}"
    )

    report.append("")


    if highest_risk:

        report.append(
            "**Highest Risk Finding:** "
            f"{highest_risk.get('AlertType', '')} "
            f"with a risk score of "
            f"{highest_risk.get('RiskScore', '')}/100."
        )

        report.append("")


    # --------------------------------------------------------
    # Investigation Scope
    # --------------------------------------------------------

    report.append(
        "## 2. Investigation Scope"
    )

    report.append("")

    report.append(
        "The investigation analyzed synthetic Windows "
        "Security Event Log data created specifically "
        "for SOC detection-engineering practice."
    )

    report.append("")

    report.append(
        "The following event categories were analyzed:"
    )

    report.append("")

    report.append(
        "- Authentication events"
    )

    report.append(
        "- Process creation events"
    )

    report.append(
        "- Account creation events"
    )

    report.append(
        "- Privileged activity"
    )

    report.append("")


    # --------------------------------------------------------
    # Alert Summary
    # --------------------------------------------------------

    report.append(
        "## 3. Alert Summary"
    )

    report.append("")

    report.append(
        "| Alert | Severity | Risk Score | Priority | User | Source IP |"
    )

    report.append(
        "|---|---|---:|---|---|---|"
    )


    for alert in alerts:

        report.append(
            "| "
            f"{alert.get('AlertType', '')} | "
            f"{alert.get('Severity', '')} | "
            f"{alert.get('RiskScore', '')} | "
            f"{alert.get('Priority', '')} | "
            f"{alert.get('Username', '')} | "
            f"{alert.get('SourceIP', '')} |"
        )

    report.append("")


    # --------------------------------------------------------
    # Detailed Findings
    # --------------------------------------------------------

    report.append(
        "## 4. Detailed Findings"
    )

    report.append("")


    for number, alert in enumerate(
        alerts,
        start=1
    ):

        report.append(
            f"### Finding {number}: "
            f"{alert.get('AlertType', '')}"
        )

        report.append("")

        report.append(
            f"- **Severity:** "
            f"{alert.get('Severity', '')}"
        )

        report.append(
            f"- **Risk Score:** "
            f"{alert.get('RiskScore', '')}/100"
        )

        report.append(
            f"- **Priority:** "
            f"{alert.get('Priority', '')}"
        )

        report.append(
            f"- **Username:** "
            f"{alert.get('Username', '')}"
        )

        report.append(
            f"- **Source IP:** "
            f"{alert.get('SourceIP', '')}"
        )

        report.append(
            f"- **Indicators:** "
            f"{alert.get('Indicators', '')}"
        )

        report.append(
            f"- **Description:** "
            f"{alert.get('Description', '')}"
        )

        report.append("")


    # --------------------------------------------------------
    # MITRE ATT&CK
    # --------------------------------------------------------

    report.append(
        "## 5. MITRE ATT&CK Mapping"
    )

    report.append("")

    report.append(
        "| Alert | Technique ID | Technique | Tactic |"
    )

    report.append(
        "|---|---|---|---|"
    )


    for item in mitre:

        report.append(
            "| "
            f"{item.get('AlertType', '')} | "
            f"{item.get('TechniqueID', '')} | "
            f"{item.get('Technique', '')} | "
            f"{item.get('Tactic', '')} |"
        )

    report.append("")


    # --------------------------------------------------------
    # Timeline
    # --------------------------------------------------------

    report.append(
        "## 6. Incident Timeline"
    )

    report.append("")

    timeline = generate_timeline(
        events
    )


    report.append(
        "| Timestamp | Event ID | Event | User | Source IP | Description |"
    )

    report.append(
        "|---|---:|---|---|---|---|"
    )


    for event in timeline:

        report.append(
            "| "
            f"{event['Timestamp']} | "
            f"{event['EventID']} | "
            f"{event['EventName']} | "
            f"{event['Username']} | "
            f"{event['SourceIP']} | "
            f"{event['Description']} |"
        )

    report.append("")


    # --------------------------------------------------------
    # Analyst Assessment
    # --------------------------------------------------------

    report.append(
        "## 7. Analyst Assessment"
    )

    report.append("")

    report.append(
        "The observed activity represents a simulated "
        "multi-stage security scenario. Repeated failed "
        "authentication attempts were followed by a "
        "successful login from the same source address. "
        "Subsequent activity included privileged activity, "
        "PowerShell execution with suspicious command-line "
        "characteristics, and creation of a new account."
    )

    report.append("")

    report.append(
        "The correlation of these events increases the "
        "overall risk compared with evaluating each event "
        "independently."
    )

    report.append("")


    # --------------------------------------------------------
    # Recommended Response
    # --------------------------------------------------------

    report.append(
        "## 8. Recommended Response Actions"
    )

    report.append("")

    report.append(
        "1. Validate whether the authentication activity "
        "was authorized."
    )

    report.append("")

    report.append(
        "2. Investigate the source IP associated with the "
        "authentication alerts."
    )

    report.append("")

    report.append(
        "3. Review the affected account for unauthorized "
        "changes or credential compromise."
    )

    report.append("")

    report.append(
        "4. Investigate the suspicious PowerShell commands "
        "and determine whether they were authorized."
    )

    report.append("")

    report.append(
        "5. Review the newly created account and disable "
        "it if unauthorized."
    )

    report.append("")

    report.append(
        "6. Review privileged activity associated with the "
        "affected account."
    )

    report.append("")

    report.append(
        "7. Preserve relevant logs and evidence for "
        "additional investigation."
    )

    report.append("")


    # --------------------------------------------------------
    # Conclusion
    # --------------------------------------------------------

    report.append(
        "## 9. Conclusion"
    )

    report.append("")

    report.append(
        "The detection pipeline successfully parsed Windows "
        "security events, identified suspicious activity, "
        "assigned risk scores, prioritized alerts, mapped "
        "detections to MITRE ATT&CK techniques, and produced "
        "an automated investigation report."
    )

    report.append("")

    report.append(
        "---"
    )

    report.append("")

    report.append(
        "*This report was generated from synthetic "
        "Windows security event data for educational "
        "and SOC detection-engineering purposes.*"
    )


    # --------------------------------------------------------
    # WRITE REPORT
    # --------------------------------------------------------

    with open(
        REPORT_FILE,
        "w",
        encoding="utf-8"
    ) as file:

        file.write(
            "\n".join(report)
        )


# ============================================================
# MAIN
# ============================================================

def main():

    print("=" * 70)

    print(
        "WINDOWS SOC INVESTIGATION REPORT GENERATOR"
    )

    print("=" * 70)


    events = load_csv(
        EVENTS_FILE
    )

    alerts = load_csv(
        ALERTS_FILE
    )

    mitre = load_csv(
        MITRE_FILE
    )


    print(
        f"\n[+] Events loaded: {len(events)}"
    )

    print(
        f"[+] Alerts loaded: {len(alerts)}"
    )

    print(
        f"[+] MITRE mappings loaded: {len(mitre)}"
    )


    generate_report(
        events,
        alerts,
        mitre
    )


    print(
        "\n[+] Final SOC report saved to:"
    )

    print(
        REPORT_FILE
    )


    print(
        "\n" + "=" * 70
    )

    print(
        "SOC INVESTIGATION REPORT GENERATED"
    )

    print("=" * 70)


if __name__ == "__main__":

    main()