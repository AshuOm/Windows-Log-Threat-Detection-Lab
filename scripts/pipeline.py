import os
import subprocess
import sys


# ============================================================
# WINDOWS SOC AUTOMATED INVESTIGATION PIPELINE
# ============================================================

BASE_DIR = os.path.dirname(
    os.path.dirname(
        os.path.abspath(__file__)
    )
)

SCRIPTS_DIR = os.path.join(
    BASE_DIR,
    "scripts"
)

DETECTIONS_DIR = os.path.join(
    BASE_DIR,
    "detections"
)


# ============================================================
# RUN SCRIPT
# ============================================================

def run_script(
    script_path,
    working_directory
):

    print("\n" + "-" * 75)

    print(
        f"[+] Running: {script_path}"
    )

    print("-" * 75)


    result = subprocess.run(
        [
            sys.executable,
            script_path
        ],
        cwd=working_directory
    )


    if result.returncode != 0:

        print(
            f"\n[ERROR] Script failed: "
            f"{script_path}"
        )

        sys.exit(
            result.returncode
        )


# ============================================================
# MAIN
# ============================================================

def main():

    print("=" * 75)

    print(
        "WINDOWS SOC AUTOMATED INVESTIGATION PIPELINE"
    )

    print("=" * 75)


    # --------------------------------------------------------
    # 1. Parse logs
    # --------------------------------------------------------

    run_script(
        os.path.join(
            SCRIPTS_DIR,
            "log_parser.py"
        ),
        SCRIPTS_DIR
    )


    # --------------------------------------------------------
    # 2. Brute-force detection
    # --------------------------------------------------------

    run_script(
        os.path.join(
            DETECTIONS_DIR,
            "brute_force.py"
        ),
        DETECTIONS_DIR
    )


    # --------------------------------------------------------
    # 3. PowerShell detection
    # --------------------------------------------------------

    run_script(
        os.path.join(
            DETECTIONS_DIR,
            "suspicious_powershell.py"
        ),
        DETECTIONS_DIR
    )


    # --------------------------------------------------------
    # 4. Account / privilege detection
    # --------------------------------------------------------

    run_script(
        os.path.join(
            DETECTIONS_DIR,
            "account_privilege_detection.py"
        ),
        DETECTIONS_DIR
    )


    # --------------------------------------------------------
    # 5. Central detection engine
    # --------------------------------------------------------

    run_script(
        os.path.join(
            SCRIPTS_DIR,
            "detection_engine.py"
        ),
        SCRIPTS_DIR
    )


    # --------------------------------------------------------
    # 6. MITRE ATT&CK mapping
    # --------------------------------------------------------

    run_script(
        os.path.join(
            SCRIPTS_DIR,
            "mitre_mapper.py"
        ),
        SCRIPTS_DIR
    )


    # --------------------------------------------------------
    # 7. Investigation report
    # --------------------------------------------------------

    run_script(
        os.path.join(
            SCRIPTS_DIR,
            "investigation_report.py"
        ),
        SCRIPTS_DIR
    )


    # --------------------------------------------------------
    # COMPLETE
    # --------------------------------------------------------

    print("\n")

    print("=" * 75)

    print(
        "WINDOWS SOC INVESTIGATION PIPELINE COMPLETED"
    )

    print("=" * 75)


    print(
        "\n[+] Project directory:"
    )

    print(
        BASE_DIR
    )


    print(
        "\n[+] Key outputs:"
    )

    print(
        os.path.join(
            BASE_DIR,
            "analysis",
            "consolidated_alerts.csv"
        )
    )

    print(
        os.path.join(
            BASE_DIR,
            "analysis",
            "mitre_mapping.csv"
        )
    )

    print(
        os.path.join(
            BASE_DIR,
            "reports",
            "windows_soc_investigation_report.md"
        )
    )


    print(
        "\n[+] Full SOC pipeline completed successfully."
    )


# ============================================================
# ENTRY POINT
# ============================================================

if __name__ == "__main__":

    main()