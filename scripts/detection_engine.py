import csv
import os


# ============================================================
# WINDOWS SOC CENTRAL DETECTION ENGINE
# ============================================================

BASE_DIR = os.path.dirname(
    os.path.dirname(os.path.abspath(__file__))
)

ANALYSIS_DIR = os.path.join(
    BASE_DIR,
    "analysis"
)

BRUTE_FORCE_FILE = os.path.join(
    ANALYSIS_DIR,
    "brute_force_alerts.csv"
)

POWERSHELL_FILE = os.path.join(
    ANALYSIS_DIR,
    "powershell_alerts.csv"
)

ACCOUNT_PRIVILEGE_FILE = os.path.join(
    ANALYSIS_DIR,
    "account_privilege_alerts.csv"
)

OUTPUT_FILE = os.path.join(
    ANALYSIS_DIR,
    "consolidated_alerts.csv"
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
# RISK SCORING
# ============================================================

def calculate_risk(alert_type, severity):

    score = 0

    if alert_type == "Possible Account Compromise":
        score += 70

    elif alert_type == "Potential Brute-Force Attack":
        score += 50

    elif alert_type == "Suspicious PowerShell Execution":
        score += 40

    elif alert_type == "New User Account Created":
        score += 50

    elif alert_type == "Special Privileges Assigned":
        score += 55

    else:
        score += 20

    if severity == "HIGH":
        score += 30

    elif severity == "MEDIUM":
        score += 15

    elif severity == "LOW":
        score += 5

    return min(score, 100)


# ============================================================
# PRIORITY
# ============================================================

def determine_priority(score):

    if score >= 80:
        return "CRITICAL"

    elif score >= 60:
        return "HIGH"

    elif score >= 40:
        return "MEDIUM"

    else:
        return "LOW"


# ============================================================
# BUILD ALERT
# ============================================================

def build_alert(
    alert_type,
    severity,
    username,
    source_ip,
    timestamp,
    description,
    indicators
):

    risk_score = calculate_risk(
        alert_type,
        severity
    )

    priority = determine_priority(
        risk_score
    )

    return {
        "AlertType": alert_type,
        "Severity": severity,
        "RiskScore": risk_score,
        "Priority": priority,
        "Timestamp": timestamp,
        "Username": username,
        "SourceIP": source_ip,
        "Indicators": indicators,
        "Description": description
    }


# ============================================================
# BRUTE-FORCE ALERTS
# ============================================================

def process_brute_force():

    alerts = load_csv(
        BRUTE_FORCE_FILE
    )

    results = []

    for alert in alerts:

        results.append(
            build_alert(
                alert.get(
                    "AlertType",
                    ""
                ),
                alert.get(
                    "Severity",
                    ""
                ),
                alert.get(
                    "Username",
                    ""
                ),
                alert.get(
                    "SourceIP",
                    ""
                ),
                alert.get(
                    "LastFailure",
                    ""
                ),
                alert.get(
                    "Description",
                    ""
                ),
                (
                    f"Failed attempts: "
                    f"{alert.get('FailureCount', '')}; "
                    f"Successful login after failures: "
                    f"{alert.get('SuccessfulLoginAfterFailures', '')}"
                )
            )
        )

    return results


# ============================================================
# POWERSHELL ALERTS
# ============================================================

def process_powershell():

    alerts = load_csv(
        POWERSHELL_FILE
    )

    results = []

    for alert in alerts:

        results.append(
            build_alert(
                alert.get(
                    "AlertType",
                    ""
                ),
                alert.get(
                    "Severity",
                    ""
                ),
                alert.get(
                    "Username",
                    ""
                ),
                alert.get(
                    "SourceIP",
                    ""
                ),
                alert.get(
                    "Timestamp",
                    ""
                ),
                alert.get(
                    "Description",
                    ""
                ),
                alert.get(
                    "Indicators",
                    ""
                )
            )
        )

    return results


# ============================================================
# ACCOUNT / PRIVILEGE ALERTS
# ============================================================

def process_account_privilege():

    alerts = load_csv(
        ACCOUNT_PRIVILEGE_FILE
    )

    results = []

    for alert in alerts:

        results.append(
            build_alert(
                alert.get(
                    "AlertType",
                    ""
                ),
                alert.get(
                    "Severity",
                    ""
                ),
                alert.get(
                    "Username",
                    ""
                ),
                alert.get(
                    "SourceIP",
                    ""
                ),
                alert.get(
                    "Timestamp",
                    ""
                ),
                alert.get(
                    "Description",
                    ""
                ),
                alert.get(
                    "Indicators",
                    ""
                )
            )
        )

    return results


# ============================================================
# SAVE CONSOLIDATED ALERTS
# ============================================================

def save_alerts(alerts):

    fieldnames = [
        "AlertType",
        "Severity",
        "RiskScore",
        "Priority",
        "Timestamp",
        "Username",
        "SourceIP",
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

def display_results(alerts):

    print(
        f"\n[+] Total consolidated alerts: "
        f"{len(alerts)}"
    )

    if not alerts:

        print(
            "[+] No alerts detected."
        )

        return

    alerts.sort(
        key=lambda x: int(
            x["RiskScore"]
        ),
        reverse=True
    )

    print(
        "\n[+] SOC Alert Queue"
    )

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
            f" - Risk Score: "
            f"{alert['RiskScore']}/100"
        )

        print(
            f" - Priority: "
            f"{alert['Priority']}"
        )

        print(
            f" - User: "
            f"{alert['Username']}"
        )

        print(
            f" - Source IP: "
            f"{alert['SourceIP']}"
        )

        print(
            f" - Indicators: "
            f"{alert['Indicators']}"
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
        "WINDOWS SOC CENTRAL DETECTION ENGINE"
    )

    print("=" * 70)

    brute_force_alerts = (
        process_brute_force()
    )

    powershell_alerts = (
        process_powershell()
    )

    account_privilege_alerts = (
        process_account_privilege()
    )

    all_alerts = (
        brute_force_alerts
        +
        powershell_alerts
        +
        account_privilege_alerts
    )

    save_alerts(
        all_alerts
    )

    display_results(
        all_alerts
    )

    print(
        "\n[+] Consolidated alerts saved to:"
    )

    print(
        OUTPUT_FILE
    )

    print(
        "\n" + "=" * 70
    )

    print(
        "DETECTION ENGINE COMPLETED"
    )

    print("=" * 70)


if __name__ == "__main__":

    main()