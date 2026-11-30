# 11 – File Integrity Monitoring (FIM)

A Python-based File Integrity Monitoring tool that detects unauthorized or unexpected changes to files by comparing their cryptographic hashes against a trusted baseline.

## Overview

File Integrity Monitoring (FIM) is an important security technique used to identify changes to critical files and directories.

This project uses SHA-256 hashing to establish a baseline and subsequently detect:

- Modified files
- Newly created files
- Deleted files
- Unchanged files

The tool generates JSON and CSV reports to help security analysts investigate file integrity changes.

## Features

- SHA-256 cryptographic file hashing
- Chunk-based file reading
- Initial integrity baseline creation
- File modification detection
- New file detection
- Deleted file detection
- Configurable directory exclusions
- Configurable file-pattern exclusions
- JSON and CSV report generation
- Command-line interface
- Automated unit testing
- UTC timestamps in reports

## Project Structure

```text
11_File_Integrity_Monitoring/
│
├── baselines/
│   └── integrity_baseline.json
│
├── config/
│   └── fim_config.json
│
├── datasets/
│   └── monitor_target/
│       ├── system_config.txt
│       ├── security_policy.txt
│       └── unknown_application.txt
│
├── fim/
│   ├── __init__.py
│   ├── hasher.py
│   ├── baseline.py
│   ├── monitor.py
│   ├── reporter.py
│   └── main.py
│
├── reports/
│   ├── fim_report.json
│   └── fim_report.csv
│
├── tests/
│   ├── __init__.py
│   ├── test_fim.py
│   └── test_reporter.py
│
└── README.md
```

## Technologies Used

- Python 3
- SHA-256
- JSON
- CSV
- Argparse
- Pytest

## Installation

Clone the repository:

```bash
git clone https://github.com/Vamshi273/SOC-and-Log-Analysis.git
```

Navigate to the project directory:

```bash
cd SOC-and-Log-Analysis/11_File_Integrity_Monitoring
```

No third-party runtime packages are required. Python's standard library provides the application functionality.

Install pytest for testing:

```bash
python -m pip install pytest
```

## Usage

### 1. Create an Initial Baseline

The baseline records the hashes and metadata of monitored files.

```bash
python -m fim.main baseline -d "datasets/monitor_target"
```

### 2. Scan for Changes

Compare the current files against the saved baseline:

```bash
python -m fim.main scan -d "datasets/monitor_target"
```

### 3. Run Tests

```bash
python -m pytest tests -v
```

## Configuration

Configuration is maintained in:

`config/fim_config.json`

Example:

```json
{
    "algorithm": "sha256",
    "baseline_file": "baselines/integrity_baseline.json",
    "exclude_directories": [
        "__pycache__",
        ".git",
        ".venv",
        "venv"
    ],
    "exclude_files": [
        "*.pyc"
    ],
    "report_directory": "reports"
}
```

The exclusion settings allow temporary files, compiled Python files, and development directories to be ignored during monitoring.

## Detection Categories

| Status | Description |
|---|---|
| UNCHANGED | File hash matches the baseline |
| MODIFIED | Existing file hash has changed |
| NEW | File exists but was not in the baseline |
| DELETED | Baseline file is no longer present |

## Sample Scan Results

A verified scan produced:

```text
========== FILE INTEGRITY MONITOR ==========

Scan Summary:

total_checked: 3
unchanged: 3
modified: 0
new: 0
deleted: 0

Scan completed successfully.
```

The project also successfully demonstrated detection of:

- One modified file
- One newly created file
- One deleted file

All three detection scenarios were verified during testing.

## Generated Reports

Every successful scan generates:

**JSON Report**

`reports/fim_report.json`

Contains:
- Scan timestamp
- Monitored directory
- Hashing algorithm
- Summary statistics
- Individual file results
- Previous and current hashes

**CSV Report**

`reports/fim_report.csv`

Contains:
- File path
- Detection status
- Previous hash
- Current hash

## Testing

Automated tests cover:

- File hash consistency
- Hash changes after modification
- Directory hashing
- Baseline creation and loading
- Unchanged file detection
- Modified file detection
- New file detection
- Deleted file detection
- Invalid directory handling
- Missing file handling
- Exclusion of configured directories
- Exclusion of configured file patterns
- JSON and CSV report generation

**Latest verified result: 14 tests passed.**

## Security Considerations and Limitations

- SHA-256 is used to detect file-content changes.
- The baseline should be protected against unauthorized modification.
- An attacker who can modify both monitored files and the baseline may evade detection.
- This implementation performs periodic scans rather than continuous real-time monitoring.
- Detection results identify changes but do not automatically restore or quarantine files.
- Sample datasets are intended for controlled testing.

For production deployments, consider storing baselines securely and integrating alerts with a SIEM platform.

## Future Enhancements

- Real-time file monitoring
- Email and SIEM alert integration
- Secure baseline storage
- File restoration support
- Monitoring multiple directories
- Web-based monitoring dashboard
- Advanced change auditing
