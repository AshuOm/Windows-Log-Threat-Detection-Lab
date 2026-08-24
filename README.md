# Windows Log Threat Detection & SOC Investigation Lab

## Overview

This project is a Python-based Security Operations Center (SOC) detection and investigation pipeline designed to analyze simulated Windows Security Event Logs.

The project demonstrates how security events can be parsed, detected, prioritized, mapped to MITRE ATT&CK techniques, and transformed into an automated SOC investigation report.

The dataset used in this project is synthetic and was created specifically for cybersecurity detection-engineering practice.

---

## Objectives

The main objectives of this project are to:

- Analyze Windows Security Event Log data
- Detect suspicious authentication activity
- Identify potential brute-force attacks
- Detect suspicious PowerShell execution
- Detect new Windows account creation
- Identify privileged activity
- Assign risk scores to security alerts
- Prioritize alerts based on severity
- Map detections to MITRE ATT&CK techniques
- Generate an automated SOC investigation report

---

## SOC Investigation Architecture

```text
Synthetic Windows Security Logs
              |
              v
        Log Parser
              |
              v
      Normalized Events
              |
      +-------+--------+
      |       |        |
      v       v        v
   Brute   PowerShell  Account &
   Force   Detection   Privilege
   Detection             Detection
      |       |        |
      +-------+--------+
              |
              v
    Central Detection Engine
              |
              v
        Risk Scoring
              |
              v
      Alert Prioritization
              |
              v
     MITRE ATT&CK Mapping
              |
              v
    SOC Investigation Report