# Phishing Email Analyzer

**Project Type:** Cybersecurity | SOC Analyst Portfolio Project

A Python-based cybersecurity project that simulates SOC Tier 1 email security analysis through phishing indicator detection, risk classification, IOC extraction, and investigation reporting.

Developed as a hands-on portfolio project to demonstrate practical phishing analysis and incident investigation skills relevant to an entry-level SOC Analyst role.

## Project Overview

The Phishing Email Analyzer examines simulated email records to identify suspicious characteristics and prioritize emails for further investigation.

It uses predefined detection rules to identify urgency language, credential-related requests, prize-related language, and insecure HTTP links.

The analyzer also extracts URLs, email addresses, and IPv4 addresses, reviews sender and URL domain differences, and generates a structured CSV investigation report.

## Project Objectives

- Detect suspicious email characteristics.
- Calculate risk scores using predefined rules.
- Classify emails by risk level.
- Extract Indicators of Compromise (IOCs).
- Review sender and URL hostname differences.
- Generate a SOC investigation report.
- Display an automated SOC analysis summary.

## Technologies Used

- Python 3
- CSV module
- Regular Expressions
- IP Address Validation (`ipaddress`)
- URL Parsing (`urllib.parse`)
- Thonny IDE
- Microsoft Excel

## Key Features

### 1. Phishing Indicator Detection

Identifies predefined indicators such as:
- Urgency and account pressure.
- Credential-related requests.
- Prize and reward language.
- Insecure HTTP links.

### 2. Risk Scoring and Classification

Each detected indicator contributes points to the email's risk score.

| Risk Score | Classification |
|---|---|
| 0–1 | Low Risk |
| 2–3 | Medium Risk |
| 4 or above | High Risk |

### 3. IOC Extraction

Extracts:
- URLs
- Email addresses
- Valid IPv4 addresses

### 4. Sender and Domain Review

- Validates basic sender email formatting.
- Extracts sender domains.
- Compares sender domains with URL hostnames.
- Records domain differences for manual review.

### 5. SOC Analysis Summary

Displays:
- Total emails analyzed.
- High Risk email count.
- Medium Risk email count.
- Low Risk email count.

### 6. CSV Investigation Report

Automatically generates `results.csv` containing analysis results, extracted indicators, risk classifications, and domain review findings.

## Project Results

The analyzer was tested against nine simulated email records.

| Metric | Result |
|---|---:|
| Total emails analyzed | 9 |
| High Risk | 4 |
| Medium Risk | 1 |
| Low Risk | 4 |
| URLs extracted | 6 |

The test dataset also demonstrates successful extraction of an email address and an IPv4 address from a message body.

## Screenshots

### Phishing Email Analysis

![Phishing Analysis Output](screenshots/phishing-analysis-output-1.png)

### IOC Extraction

![IOC Extraction](screenshots/ioc-extraction.png)

### SOC Analysis Summary

![SOC Analysis Summary](screenshots/soc-analysis-summary.png)

### Generated CSV Report

![CSV Investigation Report](screenshots/results-report.png)


## Project Structure

```text
phishing-email-analyzer/
│
├── analyzer.py
├── sample_emails.csv
├── results.csv
├── detection-rules.md
├── investigation-report.md
├── README.md
│
└── screenshots/
    ├── ioc-extraction.png
    ├── phishing-analysis-output-1.png
    ├── phishing-analysis-output-2.png
    ├── phishing-analysis-output-3.png
    ├── phishing-analysis-output-4.png
    ├── results-report.png
    └── soc-analysis-summary.png
```

## How to Run

1. Install Python 3.
2. Download or clone this repository.
3. Open the project folder in Thonny or another Python IDE.
4. Ensure `sample_emails.csv` is in the same folder as `analyzer.py`.
5. Run `analyzer.py`.
6. Review the analysis output and generated `results.csv`.

## Documentation

- [Detection Rules](detection-rules.md)
- [SOC Investigation Report](investigation-report.md)

## Limitations and Future Improvements

**Current limitations:**
- Uses predefined rule-based detection.
- Does not verify SPF, DKIM, or DMARC.
- Does not use external domain or IP reputation services.
- Does not analyze email headers or attachments.
- Does not perform URL sandboxing.
- Uses exact hostname comparison for domain review.

**Possible future improvements:**
- Integrate threat intelligence APIs.
- Add email header analysis.
- Implement SPF, DKIM, and DMARC checks.
- Add attachment analysis.
- Integrate URL reputation services.
- Develop a graphical dashboard.
- Explore machine-learning-based phishing classification.

## Disclaimer

This project uses a simulated dataset and illustrative indicators for educational purposes. Risk classifications are intended for initial triage and do not prove that an email is malicious or legitimate. Do not treat the sample indicators as real threat intelligence.
