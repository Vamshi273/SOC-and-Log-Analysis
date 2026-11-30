# Module 12 – Security Incident Reporter

A Python-based Security Incident Reporting and Management tool designed to help SOC analysts document, track, investigate, and report cybersecurity incidents.

The application provides incident lifecycle management, severity classification, evidence tracking, investigation timelines, incident statistics, and automated report generation in JSON, CSV, and HTML formats.

## Features

### Incident Management
- Create and manage security incidents.
- Generate unique incident IDs.
- Store incident titles, descriptions, categories, severity, and affected assets.
- Track incident status throughout the investigation lifecycle.
- Assign incidents to security analysts.
- Search and filter incidents.

### Incident Classification

**Severity levels:**
- LOW
- MEDIUM
- HIGH
- CRITICAL

**Incident categories:**
- Malware
- Phishing
- Brute Force
- Unauthorized Access
- Data Exfiltration
- Privilege Escalation
- Network Intrusion
- Policy Violation
- Other

### Investigation Tracking
- Maintain incident investigation timelines.
- Record investigation activities.
- Attach evidence metadata.
- Store evidence file paths and SHA-256 hashes.
- Track remediation information.
- Restrict incident deletion to closed incidents.

### Reporting
Generate incident reports in three formats:

- **JSON:** Structured incident data.
- **CSV:** Spreadsheet-compatible incident records.
- **HTML:** Readable incident reports with statistics, evidence, and investigation timelines.

### Statistics
View incident statistics, including:
- Total incidents.
- Incident counts by severity.
- Incident counts by status.
- Incident counts by category.
- Number of unassigned incidents.

## Project Structure

```text
12_Security_Incident_Reporter/
│
├── incident_reporter/
│   ├── __init__.py
│   ├── models.py
│   ├── manager.py
│   ├── reporter.py
│   └── main.py
│
├── datasets/
│   └── incidents.json
│
├── reports/
│   ├── incidents.json
│   ├── incidents.csv
│   └── incidents.html
│
└── tests/
    ├── __init__.py
    ├── test_manager.py
    └── test_reporter.py
```

## Technologies Used

- Python 3
- JSON
- CSV
- HTML
- Dataclasses
- Enum
- UUID
- DateTime
- Argparse
- Pytest

## Installation

Clone the repository:

```bash
git clone https://github.com/Vamshi273/SOC-and-Log-Analysis.git
```

Navigate to the project directory:

```bash
cd SOC-and-Log-Analysis/12_Security_Incident_Reporter
```

No external Python dependencies are required for the core application.

## Usage

Run all commands from inside the `12_Security_Incident_Reporter` directory.

### 1. Create a Security Incident

```bash
python -m incident_reporter.main create --title "Multiple Failed SSH Logins" --description "Repeated SSH authentication failures detected from a simulated external IP." --category BRUTE_FORCE --severity HIGH --reported-by "SOC Analyst" --asset "Linux Server 01"
```

### 2. List All Incidents

```bash
python -m incident_reporter.main list
```

### 3. Filter Critical Incidents

```bash
python -m incident_reporter.main list --severity CRITICAL
```

### 4. Update Incident Status

```bash
python -m incident_reporter.main update --id "INCIDENT_ID" --status INVESTIGATING --performed-by "SOC Analyst" --details "Investigation started."
```

Replace `INCIDENT_ID` with the actual incident ID.

### 5. Assign an Incident

```bash
python -m incident_reporter.main assign --id "INCIDENT_ID" --assigned-to "Tier 2 Analyst" --performed-by "SOC Lead"
```

### 6. View Incident Statistics

```bash
python -m incident_reporter.main stats
```

### 7. Generate Reports

Generate all supported report formats:

```bash
python -m incident_reporter.main report --format all
```

Generated reports are saved in the `reports/` directory.

## Sample Statistics

The included demonstration dataset contains three simulated security incidents.

| Metric | Count |
|---|---:|
| Total Incidents | 3 |
| LOW | 0 |
| MEDIUM | 1 |
| HIGH | 1 |
| CRITICAL | 1 |
| Open Incidents | 3 |
| Unassigned Incidents | 3 |

These records are fictional examples created for testing and demonstration purposes.

## Testing

Run the Module 12 tests:

```bash
python -m pytest tests -v
```

### Test Coverage

The automated tests cover:

- Incident creation and retrieval.
- Duplicate incident rejection.
- Incident searching and filtering.
- Status updates and investigation timelines.
- Analyst assignment.
- Evidence management.
- Remediation tracking.
- Incident statistics.
- JSON data export and import.
- Incident deletion restrictions.
- Input validation.
- JSON, CSV, and HTML report generation.
- HTML output escaping.

**Module 12 test result: 22 passed.**

The complete repository regression suite also passed:

**289 passed in 1.40 seconds.**

## Security Considerations

- Incident IDs use UUIDs.
- Evidence SHA-256 hashes are validated.
- HTML reports escape untrusted content.
- Incident data is stored locally in JSON files.
- Sample incidents are simulated and do not represent actual security events.

This project is an educational SOC automation tool. It does not replace a production incident management platform or a centralized SIEM.

## Learning Objectives

This project demonstrates practical knowledge of:

- Security incident management.
- SOC investigation workflows.
- Incident classification and prioritization.
- Evidence documentation.
- Security reporting automation.
- Python application development.
- Data serialization and validation.
- Automated software testing.

