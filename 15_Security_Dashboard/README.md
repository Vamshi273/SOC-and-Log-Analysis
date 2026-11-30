# 🛡️ SOC and Log Analysis Toolkit

### A Practical Cybersecurity Portfolio — 15 Security Projects

A Python-based cybersecurity portfolio focused on Security Operations Center (SOC) operations, security log analysis, threat detection, incident investigation, threat intelligence, and security automation.

This repository contains **15 independent security projects** designed to demonstrate practical defensive security skills through real log parsing, detection logic, analysis, reporting, and dashboard integration.

---

## 📌 Project Overview

| Metric | Result |
|---|---:|
| Security Modules | 15 |
| Integrated Dashboard Modules | 14 |
| Automated Tests | 333 passed |
| Programming Language | Python |
| Dashboard Framework | Streamlit |
| Data Analysis | Pandas |
| Visualizations | Plotly |

---

# 🚀 Security Projects

## 01. Windows Event Log Analysis

Analyzes Windows Security Event Logs to identify authentication activity and potentially suspicious events.

**Key Features**
- Windows Security Event Log parsing.
- Successful and failed login analysis.
- Event ID classification.
- Privileged account activity monitoring.
- CSV and JSON reporting.

## 02. Linux Authentication Log Analysis

Analyzes Linux authentication logs to identify suspicious authentication activity.

**Key Features**
- SSH authentication monitoring.
- Successful and failed login detection.
- Invalid user detection.
- Root login monitoring.
- Sudo activity analysis.

## 03. SSH Brute Force Detection

Detects suspicious SSH authentication patterns and potential brute-force attacks.

**Key Features**
- Repeated authentication failure detection.
- Source IP tracking.
- Failed login threshold analysis.
- Successful login after repeated failures.
- Severity-based security alerts.

## 04. Apache Access Log Analysis

Analyzes Apache web server access logs to identify potentially malicious HTTP activity.

**Key Features**
- HTTP request analysis.
- Suspicious request detection.
- Web attack pattern identification.
- Source IP analysis.
- Security alert reporting.

## 05. Failed Login Detection

Identifies suspicious authentication failures across supported Windows and Linux log sources.

**Key Features**
- Failed authentication analysis.
- Username and source IP tracking.
- Failure reason classification.
- Event evidence collection.
- Security reporting.

## 06. Privilege Escalation Detection

Analyzes system events to identify potentially suspicious privilege escalation activity.

**Key Features**
- Privileged account activity analysis.
- User and group modification monitoring.
- Suspicious privilege change detection.
- Risk classification.
- Security event reporting.

## 07. PowerShell Threat Detection

Analyzes PowerShell activity to identify suspicious commands and potentially malicious script execution.

**Key Features**
- PowerShell event analysis.
- Suspicious command detection.
- Script block analysis.
- Threat classification.
- Security alert generation.

## 08. Suspicious Process Detection

Identifies potentially suspicious processes using process information and risk-based analysis.

**Key Features**
- Process monitoring.
- Parent-child process analysis.
- Executable path inspection.
- Risk scoring.
- Suspicious process classification.

## 09. IP Threat Intelligence

Analyzes IP addresses collected from security events and evaluates their threat-related characteristics.

**Key Features**
- IP address extraction.
- Public and private IP classification.
- Threat intelligence matching.
- Risk scoring.
- IP-based security reporting.

## 10. IOC Extractor

Extracts Indicators of Compromise (IOCs) from security-related data.

**Key Features**
- IP address extraction.
- Domain extraction.
- URL identification.
- Hash identification.
- IOC classification and risk analysis.

## 11. File Integrity Monitoring

Monitors file integrity using cryptographic hashes to identify unexpected file changes.

**Key Features**
- File hash generation.
- File modification detection.
- File integrity comparison.
- Change classification.
- CSV and JSON reports.

## 12. Security Incident Reporter

Generates structured security incident reports for investigation and documentation.

**Key Features**
- Incident creation.
- Severity classification.
- Evidence tracking.
- Incident timeline.
- Root cause and remediation documentation.

## 13. SIEM Log Correlation

Correlates security events from different sources to identify potentially related attack activity.

**Key Features**
- Multi-event correlation.
- Repeated authentication failure analysis.
- Successful login after suspicious failures.
- Privilege escalation correlation.
- Risk-based incident generation.

## 14. DNS Threat Analysis

Analyzes DNS query activity to identify suspicious domain patterns and potentially malicious DNS behavior.

**Key Features**
- Suspicious domain detection.
- DGA-like domain analysis.
- DNS tunneling detection.
- High-volume DNS query detection.
- NXDOMAIN spike detection.
- Risk scoring and alert generation.

## 15. SOC Security Dashboard

A centralized dashboard integrating security analysis reports from Modules 01–14.

**Key Features**
- Centralized security monitoring.
- Automatic JSON and CSV report ingestion.
- Security record normalization.
- Severity distribution visualization.
- Security module activity charts.
- Security activity timeline.
- Search and filtering.
- Individual record inspection.
- CSV and JSON exports.

**Technology:** Streamlit, Pandas, Plotly.

---

# 🧰 Technologies and Tools

### Programming and Data Analysis
- Python
- Pandas
- JSON
- CSV
- Regular Expressions

### Operating Systems and Logs
- Windows Security Event Logs
- Linux Authentication Logs
- SSH Logs
- Apache Access Logs
- PowerShell Logs
- DNS Query Logs

### Security Concepts
- Security Information and Event Management (SIEM)
- Threat Detection
- Incident Response
- Indicator of Compromise (IOC)
- File Integrity Monitoring
- Threat Intelligence
- Authentication Monitoring
- Privilege Escalation Detection
- MITRE ATT&CK

### Dashboard and Testing
- Streamlit
- Plotly
- Pytest
- Git
- GitHub

---

# 📂 Repository Structure

```text
SOC-and-Log-Analysis/
│
├── 01_Windows_Event_Log_Analysis/
├── 02_Linux_Authentication_Log_Analysis/
├── 03_SSH_Brute_Force_Detection/
├── 04_Apache_Access_Log_Analysis/
├── 05_Failed_Login_Detection/
├── 06_Privilege_Escalation_Detection/
├── 07_PowerShell_Threat_Detection/
├── 08_Suspicious_Process_Detection/
├── 09_IP_Threat_Intelligence/
├── 10_IOC_Extractor/
├── 11_File_Integrity_Monitoring/
├── 12_Security_Incident_Reporter/
├── 13_SIEM_Log_Correlation/
├── 14_DNS_Threat_Analysis/
│
├── 15_Security_Dashboard/
│   ├── security_dashboard/
│   ├── components/
│   ├── tests/
│   └── README.md
│
├── pytest.ini
├── .gitignore
└── README.md
```

---

# ⚙️ Installation and Setup

### 1. Clone the repository

```bash
git clone https://github.com/Vamshi273/SOC-and-Log-Analysis.git
```

### 2. Navigate to the project

```bash
cd SOC-and-Log-Analysis
```

### 3. Create a virtual environment

```bash
python -m venv .venv
```

### 4. Activate the environment

**Windows PowerShell**

```powershell
.\.venv\Scripts\Activate.ps1
```

### 5. Install dependencies

Install the packages required by the individual modules. For the dashboard:

```bash
python -m pip install pandas streamlit plotly pytest
```

---

# 📊 Running the SOC Dashboard

Set the module path:

```powershell
$env:PYTHONPATH = (Resolve-Path ".\15_Security_Dashboard").Path
```

Launch the application:

```powershell
python -m streamlit run ".\15_Security_Dashboard\security_dashboard\app.py"
```

Open the dashboard:

```text
http://localhost:8501
```

See the [Module 15 README](15_Security_Dashboard/README.md) for detailed instructions.

---

# 🧪 Testing

The repository uses Pytest for automated testing.

Run the complete test suite:

```bash
python -m pytest -v
```

### Current Test Results

| Validation | Result |
|---|---:|
| Total Tests Passed | 333 |
| Failed Tests | 0 |
| Dashboard Tests | 8 |
| Security Modules | 15 |

All 333 tests passed during the latest local validation.

---

# 🎯 Project Objectives

This portfolio demonstrates practical understanding of:

- Security log analysis.
- Authentication monitoring.
- Threat detection engineering.
- Network and IP analysis.
- IOC extraction.
- Security event correlation.
- Incident investigation.
- File integrity monitoring.
- Security automation.
- Security data visualization.

---

# 🔮 Future Improvements

- Real-time log ingestion.
- Advanced SIEM correlation.
- Database-backed security event storage.
- MITRE ATT&CK mapping and visualization.
- Automated incident notifications.
- Advanced threat intelligence integrations.
- Role-based dashboard access.
- Expanded detection rules and test coverage.

---

# ⚠️ Disclaimer

This repository is intended for educational purposes, defensive security research, cybersecurity skill development, and authorized security testing.

All security testing should be conducted only on systems and environments for which proper authorization has been obtained.

---

# 👨‍💻 Author

**Vamshi A N**

Cybersecurity | SOC Analysis | Python | Threat Detection

GitHub: [Vamshi273](https://github.com/Vamshi273)

---

⭐ If you find this project useful, consider giving the repository a star.
