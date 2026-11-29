# 09 â€“ IP Threat Intelligence

A Python-based cybersecurity tool that analyzes IP address activity, matches IPs against a local threat intelligence feed, calculates risk scores, classifies threat severity, and generates structured security reports.

This project is Module 09 of the **SOC and Log Analysis** portfolio.

## Overview

IP Threat Intelligence helps security analysts identify potentially suspicious IP addresses by combining observed network activity with threat intelligence indicators.

The tool processes CSV event records, validates IPv4 and IPv6 addresses, checks IP reputation against a local JSON threat feed, calculates weighted risk scores, and generates CSV and JSON reports.

The current implementation operates offline using a simulated threat intelligence feed.

## Features

- IPv4 and IPv6 address validation.
- CSV-based IP event log parsing.
- Invalid record detection and reporting.
- Local JSON threat intelligence feed integration.
- IP reputation matching.
- Duplicate IP aggregation.
- Event count aggregation.
- Weighted risk score calculation.
- Threat severity classification.
- Configurable detection thresholds and scoring weights.
- CSV analysis report generation.
- CSV threat alert report generation.
- JSON report generation.
- Command-line execution.
- Automated unit and integration tests.

## Project Structure

```text
09_IP_Threat_Intelligence/
â”‚
â”œâ”€â”€ config/
â”‚   â”œâ”€â”€ detection_rules.json
â”‚   â””â”€â”€ threat_feed.json
â”‚
â”œâ”€â”€ datasets/
â”‚   â””â”€â”€ sample_ip_events.csv
â”‚
â”œâ”€â”€ reports/
â”‚   â”œâ”€â”€ ip_analysis.csv
â”‚   â”œâ”€â”€ ip_threat_alerts.csv
â”‚   â””â”€â”€ ip_analysis.json
â”‚
â”œâ”€â”€ ip_threat_intelligence/
â”‚   â”œâ”€â”€ __init__.py
â”‚   â”œâ”€â”€ ip_utils.py
â”‚   â”œâ”€â”€ parser.py
â”‚   â”œâ”€â”€ threat_feed.py
â”‚   â”œâ”€â”€ scoring.py
â”‚   â”œâ”€â”€ analyzer.py
â”‚   â”œâ”€â”€ reporter.py
â”‚   â””â”€â”€ main.py
â”‚
â”œâ”€â”€ tests/
â”‚   â”œâ”€â”€ __init__.py
â”‚   â”œâ”€â”€ conftest.py
â”‚   â”œâ”€â”€ test_ip_utils.py
â”‚   â”œâ”€â”€ test_parser.py
â”‚   â”œâ”€â”€ test_threat_feed.py
â”‚   â”œâ”€â”€ test_scoring.py
â”‚   â”œâ”€â”€ test_analyzer.py
â”‚   â”œâ”€â”€ test_reporter.py
â”‚   â””â”€â”€ test_main.py
â”‚
â”œâ”€â”€ README.md
â””â”€â”€ requirements.txt
```

## Technology Stack

- Python 3
- CSV
- JSON
- Python `ipaddress`
- Python `unittest`-compatible testing through pytest
- Command-line interface

## Installation

Clone the repository:

```bash
git clone https://github.com/Vamshi273/SOC-and-Log-Analysis.git
```

Navigate to the project:

```bash
cd SOC-and-Log-Analysis/09_IP_Threat_Intelligence
```

Install dependencies:

```bash
pip install -r requirements.txt
```

## Usage

Run the tool from the `09_IP_Threat_Intelligence` directory:

```bash
python -m ip_threat_intelligence.main
```

The tool processes the sample dataset and local threat feed using the configured detection rules.

### Custom Input Files

The command-line interface supports custom input and output paths:

```bash
python -m ip_threat_intelligence.main --dataset datasets/sample_ip_events.csv --feed config/threat_feed.json --config config/detection_rules.json --output reports
```

## Detection Workflow

The tool follows this analysis workflow:

1. Read IP event records from a CSV dataset.
2. Validate IPv4 and IPv6 addresses.
3. Validate timestamps and event information.
4. Separate valid and invalid records.
5. Aggregate activity belonging to the same IP address.
6. Load indicators from the local threat intelligence feed.
7. Match observed IP addresses against known feed indicators.
8. Calculate weighted risk scores.
9. Classify each IP according to its severity.
10. Generate analysis and alert reports.

## Risk Scoring

The scoring engine combines available evidence using configurable weights.

Default scoring weights:

| Evidence | Weight |
|---|---:|
| Abuse confidence | 50% |
| Malicious reports | 30% |
| Threat feed match | 20% |

Only available evidence contributes to the weighted score.

### Severity Classification

| Risk Score | Severity |
|---|---|
| 0 | INFO |
| 1â€“29 | LOW |
| 30â€“59 | MEDIUM |
| 60â€“84 | HIGH |
| 85â€“100 | CRITICAL |

Thresholds are configurable in:

`config/detection_rules.json`

## Generated Reports

The tool generates three reports.

### 1. IP Analysis CSV

`reports/ip_analysis.csv`

Contains analyzed IP information, aggregated activity, threat intelligence matches, risk scores, and severity classifications.

### 2. IP Threat Alerts CSV

`reports/ip_threat_alerts.csv`

Contains higher-priority threat records classified as HIGH or CRITICAL.

### 3. JSON Analysis Report

`reports/ip_analysis.json`

Provides structured analysis results in JSON format.

## Sample Dataset

The sample dataset is located at:

`datasets/sample_ip_events.csv`

It contains simulated firewall, web server, and intrusion detection events.

The dataset includes repeated IP addresses to demonstrate event aggregation and threat analysis.

**Important:** The sample addresses belong to documentation/reserved IP ranges. They are used exclusively for safe offline testing and are not real malicious indicators.

The local threat feed is also simulated. Its classifications and confidence values are examples, not verified threat intelligence.

## Testing

Run all Module 09 tests:

```bash
python -m pytest tests/ -v
```

Run the complete SOC repository test suite from the repository root:

```bash
python -m pytest -v
```

### Current Test Results

**190 tests passed in 1.00 second** in the complete repository test run at the time of this documentation update.

## Current Limitations

- Threat intelligence currently uses a local simulated JSON feed.
- No live external threat intelligence API is connected.
- Risk scores depend on the configured weights and available evidence.
- The sample dataset is designed for testing rather than real-world threat attribution.

## Future Improvements

- AbuseIPDB API integration.
- VirusTotal IP reputation integration.
- Live threat intelligence feed updates.
- API response caching.
- External API error handling and retry mechanisms.
- Environment-variable-based API key management.
- Additional threat correlation rules.
- Improved reporting and visualization.

## Security Considerations

- Never commit API keys or secrets to GitHub.
- Use environment variables for future API credentials.
- Validate external intelligence data before processing.
- Avoid submitting private, reserved, or documentation IP addresses to public threat intelligence services.
- Treat simulated indicators as test data, not verified security findings.

## Portfolio Context

This module is part of a 15-project SOC and Log Analysis portfolio designed to demonstrate practical cybersecurity automation, log analysis, threat detection, and security reporting skills.

**Repository:** [SOC and Log Analysis](https://github.com/Vamshi273/SOC-and-Log-Analysis)

---

**Module 09 â€“ IP Threat Intelligence**

*Built with Python for cybersecurity learning and SOC analyst portfolio development.*