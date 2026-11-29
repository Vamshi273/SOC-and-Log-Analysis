# 10 – IOC Extractor

A Python-based cybersecurity tool that automatically extracts, validates, classifies, and analyzes Indicators of Compromise (IOCs) from security logs and event data.

## Overview

The IOC Extractor helps security analysts identify potentially suspicious indicators from raw security event logs.

It extracts different IOC types, removes duplicates, validates indicator formats, applies heuristic risk scoring, and generates structured JSON and CSV reports.

## Features

### IOC Extraction
- IPv4 addresses
- IPv6 addresses
- Domain names
- URLs
- Email addresses
- MD5 hashes
- SHA1 hashes
- SHA256 hashes

### Validation and Classification
- IPv4 and IPv6 validation
- Public, private, reserved, and loopback IP classification
- Domain validation with IDNA support
- HTTP and HTTPS URL validation
- Email format validation
- Hash algorithm identification
- Duplicate IOC removal
- Invalid indicator filtering

### Threat Analysis
- Suspicious keyword detection
- Suspicious file extension detection
- Configurable detection rules
- Risk scoring
- Severity classification
- Indicator metadata and analysis reasons

### Reporting
- JSON report generation
- CSV report generation
- Summary statistics
- Suspicious indicator identification
- Custom output directory support

## Project Structure

```text
10_IOC_Extractor/
│
├── config/
│   └── detection_rules.json
│
├── datasets/
│   └── sample_security_events.txt
│
├── reports/
│   ├── ioc_analysis.json
│   └── ioc_analysis.csv
│
├── ioc_extractor/
│   ├── __init__.py
│   ├── validators.py
│   ├── extractors.py
│   ├── analyzer.py
│   ├── reporter.py
│   └── main.py
│
├── tests/
│   ├── __init__.py
│   ├── test_validators.py
│   ├── test_extractors.py
│   ├── test_analyzer.py
│   ├── test_reporter.py
│   └── test_main.py
│
├── README.md
└── requirements.txt
```

## Technologies Used

- Python 3
- Regular Expressions
- JSON
- CSV
- IP Address Validation
- Pytest

The IOC extraction and analysis implementation uses Python's standard library.

## Installation

Clone the repository:

```bash
git clone https://github.com/Vamshi273/SOC-and-Log-Analysis.git
```

Navigate to the repository:

```bash
cd SOC-and-Log-Analysis
```

## Usage

Run the IOC Extractor from the repository root:

```bash
python -m 10_IOC_Extractor.ioc_extractor.main
```

Run with a custom input file:

```bash
python -m 10_IOC_Extractor.ioc_extractor.main --input datasets/sample_security_events.txt
```

Specify a custom output directory:

```bash
python -m 10_IOC_Extractor.ioc_extractor.main --input datasets/sample_security_events.txt --output reports
```

The tool processes the input file and generates JSON and CSV reports.

## Risk Scoring

The analyzer applies heuristic scoring using configurable detection rules.

| Detection condition | Risk score |
|---|---:|
| Suspicious domain keyword | +60 |
| Suspicious URL keyword | +60 |
| Suspicious URL file extension | +30 |
| Suspicious email keyword | +50 |

Scores are capped at 100.

### Severity Classification

| Severity | Score |
|---|---:|
| INFO | 0 |
| LOW | 1–29 |
| MEDIUM | 30–59 |
| HIGH | 60–84 |
| CRITICAL | 85–100 |

Thresholds are configurable in:

`config/detection_rules.json`

These scores are heuristic indicators, not proof of malicious activity.

## Sample Execution Results

The included sample dataset produced the following results during development:

| IOC Category | Extracted |
|---|---:|
| IPv4 | 4 |
| IPv6 | 1 |
| Domains | 4 |
| URLs | 2 |
| Emails | 1 |
| Hashes | 3 |
| **Total** | **15** |

### Analysis Summary

| Metric | Result |
|---|---:|
| Total indicators | 15 |
| Suspicious indicators | 3 |
| INFO | 12 |
| LOW | 0 |
| MEDIUM | 1 |
| HIGH | 2 |
| CRITICAL | 0 |

## Generated Reports

The tool generates:

**ioc_analysis.json**
- Analysis summary
- Extracted indicators
- Risk scores
- Severity levels
- Indicator metadata
- Detection reasons

**ioc_analysis.csv**
- Indicator type
- Indicator value
- Risk score
- Severity
- Suspicious status
- Detection reasons
- Metadata

Reports are saved in the configured output directory.

## Running Tests

Run Module 10 tests:

```bash
python -m pytest 10_IOC_Extractor/tests/ -v
```

Run the complete repository test suite:

```bash
python -m pytest -v
```

Module 10 currently has **56 passing tests**.

The complete repository has **244 passing tests** in the latest verified run.

## Important Notes

- The included dataset uses simulated security events.
- Example domains and documentation IP addresses are used for safe testing.
- Hashes are identified by format; this project does not verify their reputation against external threat intelligence databases.
- Risk scores are heuristic and should not be treated as definitive malware classifications.
- No live threat intelligence API integration is included.

## Learning Objectives

This project demonstrates practical knowledge of:

- IOC identification and extraction
- Security log analysis
- IP address validation
- Regular expression processing
- Threat detection heuristics
- Risk scoring and severity classification
- JSON and CSV reporting
- Python application testing
- Modular cybersecurity tool development

