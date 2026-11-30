# 14 - DNS Threat Analysis

A Python-based DNS log analysis tool that identifies suspicious DNS activity using heuristic detection rules, risk scoring, and automated reporting.

## Overview

DNS Threat Analysis examines DNS query logs to identify potentially malicious or abnormal activity. It analyzes source IP addresses, queried domains, DNS response codes, query frequency, and domain characteristics.

The project demonstrates practical SOC analysis techniques for identifying suspicious DNS behavior.

## Features

- DNS log parsing and validation
- Suspicious top-level domain detection
- DGA-like domain detection using entropy and character distribution
- Potential DNS tunneling detection
- High-volume DNS query detection
- NXDOMAIN spike detection
- Risk scoring from 0 to 100
- Automatic severity classification
- JSON, CSV, and HTML report generation
- Invalid log entry tracking
- Automated unit tests

## Detection Rules

| Detection | Description |
|---|---|
| Suspicious TLD | Identifies domains using potentially risky top-level domains. |
| DGA-like Domain | Detects unusually long, high-entropy domain labels with suspicious character patterns. |
| DNS Tunneling | Identifies repeated unusually long or high-entropy DNS queries from one source. |
| High-Volume DNS Queries | Detects at least 50 DNS queries from one source within five minutes. |
| NXDOMAIN Spike | Detects at least 10 nonexistent-domain responses from one source. |

These detections use heuristics and should be treated as investigation indicators rather than definitive proof of malicious activity.

## Project Structure

```text
14_DNS_Threat_Analysis/
|
+-- dns_threat_analysis/
|   +-- __init__.py
|   +-- models.py
|   +-- parser.py
|   +-- rules.py
|   +-- analyzer.py
|   +-- scoring.py
|   +-- reporter.py
|   +-- main.py
|
+-- datasets/
|   +-- dns_queries.log
|
+-- reports/
|   +-- dns_analysis_report.json
|   +-- dns_alerts_report.csv
|   +-- dns_analysis_report.html
|
+-- tests/
|   +-- __init__.py
|   +-- test_dns_threat_analysis.py
|
+-- README.md
```

## Requirements

- Python 3.10 or later
- No third-party Python packages are required by the module.

## Installation

Clone the repository:

```bash
git clone https://github.com/Vamshi273/SOC-and-Log-Analysis.git
cd SOC-and-Log-Analysis
```

## Usage

Navigate to the module:

```bash
cd 14_DNS_Threat_Analysis
```

Run the analyzer:

```bash
python -m dns_threat_analysis.main "./datasets/dns_queries.log" --output "./reports" --format all
```

### Report Formats

Generate all reports:

```bash
python -m dns_threat_analysis.main "./datasets/dns_queries.log" --output "./reports" --format all
```

Generate JSON:

```bash
python -m dns_threat_analysis.main "./datasets/dns_queries.log" --output "./reports" --format json
```

Generate CSV:

```bash
python -m dns_threat_analysis.main "./datasets/dns_queries.log" --output "./reports" --format csv
```

Generate HTML:

```bash
python -m dns_threat_analysis.main "./datasets/dns_queries.log" --output "./reports" --format html
```

## Input Log Format

Each DNS log record contains seven pipe-separated fields:

```text
timestamp|source_ip|domain|query_type|response_code|response_size|ttl
```

Example:

```text
2026-11-30T09:00:00|192.168.1.10|google.com|A|NOERROR|120|300
2026-11-30T09:00:05|192.168.1.20|malicious-download.xyz|A|NOERROR|150|120
2026-11-30T09:00:10|192.168.1.30|example.com|TXT|NOERROR|512|60
```

Invalid records are counted and excluded from detection processing.

## Risk Scoring

The analyzer calculates a risk score between 0 and 100 using detection rule weights, event counts, and domain diversity.

Severity levels:

| Risk Score | Severity |
|---|---|
| 0-34 | LOW |
| 35-59 | MEDIUM |
| 60-79 | HIGH |
| 80-100 | CRITICAL |

## Generated Reports

The analyzer generates three reports:

- `dns_analysis_report.json` - Complete analysis results and alert details.
- `dns_alerts_report.csv` - Structured alert data for spreadsheet and SIEM workflows.
- `dns_analysis_report.html` - HTML dashboard for reviewing detections.

## Testing

Run Module 14 tests:

```bash
python -m pytest tests -v
```

Run the complete repository test suite from the repository root:

```bash
python -m pytest -v
```

## Sample Dataset

The included dataset contains normal DNS activity and simulated suspicious patterns, including:

- Suspicious domain extensions
- DGA-like domains
- Long DNS query labels
- High-volume DNS activity
- NXDOMAIN spikes
- Invalid log records

The dataset is synthetic and intended for defensive security testing and educational purposes.

## Limitations

- Detection rules are heuristic-based and may generate false positives.
- DGA detection does not use machine learning or threat-intelligence feeds.
- DNS tunneling detection uses domain-length and entropy indicators.
- The included dataset is simulated and does not represent a complete production DNS environment.
- Thresholds may require tuning for different network environments.

## Disclaimer

This project is intended for educational purposes, defensive security analysis, and SOC portfolio demonstration. Only analyze DNS logs that you are authorized to access.
