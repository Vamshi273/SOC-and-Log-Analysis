# 13 – SIEM Log Correlation

A Python-based Security Information and Event Management (SIEM) log correlation system that analyzes security events from multiple sources, identifies suspicious activity, detects attack patterns, calculates risk scores, and generates security incident reports.

## Overview

SIEM Log Correlation is designed to demonstrate how security events from different systems can be collected, normalized, correlated, and analyzed to identify potential security incidents.

Instead of examining individual log entries independently, this project connects related events to identify suspicious activity and attack patterns.

The system supports JSON and CSV log ingestion, configurable correlation rules, risk-based incident classification, and automated report generation.

## Features

- Multi-source security event ingestion.
- JSON and CSV log parsing.
- Timestamp normalization to UTC.
- Security event correlation.
- IP address, username, and hostname context.
- Brute-force attack detection.
- Successful login after repeated failures detection.
- Privilege escalation detection.
- Suspicious process execution detection.
- Configurable detection thresholds and correlation windows.
- Automated risk scoring.
- LOW, MEDIUM, HIGH, and CRITICAL severity classification.
- JSON, CSV, and HTML incident reports.
- HTML output protection against script injection.
- Automated unit testing.

## Detection Capabilities

| Detection Rule | Description |
|---|---|
| Brute-Force Detection | Identifies repeated failed login attempts from the same source IP. |
| Successful Login After Failures | Detects successful authentication following repeated failures. |
| Privilege Escalation | Identifies privilege escalation events. |
| Suspicious Process Execution | Detects execution of predefined suspicious process names. |

## Risk Scoring

Each detected incident receives a risk score based on its detection rule and the number of related events.

| Detection Rule | Base Risk Score |
|---|---:|
| Brute Force | 65 |
| Successful Login After Failures | 85 |
| Privilege Escalation | 90 |
| Suspicious Process Execution | 75 |

Additional related events increase the score, up to a maximum of 100.

### Severity Classification

| Risk Score | Severity |
|---|---|
| 0–39 | LOW |
| 40–69 | MEDIUM |
| 70–89 | HIGH |
| 90–100 | CRITICAL |

## Technology Stack

- Python 3
- JSON
- CSV
- HTML
- Argparse
- Dataclasses
- Pytest

## Project Structure

```text
13_SIEM_Log_Correlation/
│
├── datasets/
│   └── security_events.json
│
├── reports/
│   ├── incidents.json
│   ├── incidents.csv
│   └── incidents.html
│
├── siem_correlation/
│   ├── __init__.py
│   ├── models.py
│   ├── parser.py
│   ├── correlator.py
│   ├── rules.py
│   ├── scoring.py
│   ├── reporter.py
│   └── main.py
│
└── tests/
    ├── __init__.py
    └── test_siem_correlation.py
```

## Installation

Clone the repository:

```bash
git clone https://github.com/Vamshi273/SOC-and-Log-Analysis.git
```

Navigate to the project directory:

```bash
cd SOC-and-Log-Analysis/13_SIEM_Log_Correlation
```

Install pytest if it is not already installed:

```bash
pip install pytest
```

## Usage

Run the SIEM correlation engine against the sample dataset:

```bash
python -m siem_correlation.main "./datasets/security_events.json"
```

### Configure Detection Threshold

Set the minimum number of failed login attempts:

```bash
python -m siem_correlation.main "./datasets/security_events.json" --threshold 5
```

### Configure Correlation Window

Set the correlation window to 10 minutes:

```bash
python -m siem_correlation.main "./datasets/security_events.json" --window 10
```

### Generate All Reports

```bash
python -m siem_correlation.main "./datasets/security_events.json" --output "./reports" --format all
```

### Generate a Specific Report

JSON:

```bash
python -m siem_correlation.main "./datasets/security_events.json" --format json
```

CSV:

```bash
python -m siem_correlation.main "./datasets/security_events.json" --format csv
```

HTML:

```bash
python -m siem_correlation.main "./datasets/security_events.json" --format html
```

### Analyze Multiple Log Files

```bash
python -m siem_correlation.main "windows_events.json" "linux_events.csv" "endpoint_events.json"
```

Supported input formats:

- JSON
- CSV

## Sample Output

The following output was obtained from the included simulated dataset:

```text
========== SIEM LOG CORRELATION ==========

Events loaded: 10
Incidents detected: 4

[CRITICAL] Successful Login After Repeated Failures
Risk: 100 | Events: 6

[CRITICAL] Privilege Escalation Detected
Risk: 90 | Events: 1

[HIGH] Possible Brute-Force Attack
Risk: 77 | Events: 5

[HIGH] Suspicious Process Execution
Risk: 75 | Events: 1

Generated reports:
  JSON: reports\incidents.json
  CSV: reports\incidents.csv
  HTML: reports\incidents.html

SIEM analysis completed.
```

## Automated Testing

Run Module 13 tests:

```bash
python -m pytest tests -v
```

Run the complete repository test suite from the repository root:

```bash
python -m pytest -v
```

### Test Results

- Module 13 tests: 26 passed.
- Complete repository regression suite: 315 passed.

## Security Considerations

- The included dataset contains fictional security events.
- IP addresses in the sample data use documentation ranges.
- Suspicious process detection uses predefined filename matching and is not a complete malware detection mechanism.
- Correlation results are indicators for investigation, not proof of malicious activity.
- HTML reports escape untrusted content to reduce script-injection risks.
- Production deployment should include additional detection rules, stronger validation, secure log storage, access controls, and real-world testing.

## Learning Objectives

This project demonstrates practical understanding of:

- SIEM fundamentals.
- Security log analysis.
- Event normalization.
- Multi-source event correlation.
- Attack-chain identification.
- Brute-force detection.
- Privilege escalation monitoring.
- Risk-based incident prioritization.
- Security reporting and automation.
- Python-based security engineering.
