# Phishing Email Analyzer — SOC Investigation Report

## 1. Executive Summary

This investigation was conducted using a Python-based Phishing Email Analyzer to examine a simulated dataset of nine emails.

The analyzer applied rule-based detection, extracted Indicators of Compromise (IOCs), reviewed sender and URL domains, and assigned risk classifications.

The analysis identified four High Risk emails, one Medium Risk email, and four Low Risk emails.

These classifications represent automated triage results and do not independently confirm malicious activity.

## 2. Investigation Objectives

The objectives were to:

- Identify suspicious email characteristics.
- Detect urgency and credential-related language.
- Extract URLs, email addresses, and IPv4 addresses.
- Review sender and URL domain differences.
- Assign risk scores and classifications.
- Generate a structured CSV investigation report.

## 3. Tools and Technologies

- Python 3
- Thonny IDE
- CSV module
- Regular Expressions (`re`)
- IP Address Validation (`ipaddress`)
- URL Parsing (`urllib.parse`)
- Microsoft Excel

## 4. Dataset Overview

The investigation used nine simulated email records.

The dataset included examples of:

- Account verification requests
- Suspicious password update messages
- Payment account warnings
- Prize and reward notifications
- Normal workplace communication
- Security newsletters
- A test message containing an email address and IPv4 address

All email addresses, domains, URLs, and IP indicators are illustrative examples.

## 5. Investigation Methodology

The analyzer performed the following steps:

1. Loaded email records from `sample_emails.csv`.
2. Examined email subjects and message bodies.
3. Checked for urgency, credential requests, and prize-related language.
4. Identified insecure HTTP links.
5. Calculated risk scores.
6. Classified emails according to their scores.
7. Extracted URLs, email addresses, and IPv4 addresses.
8. Compared sender domains with URL hostnames.
9. Generated `results.csv`.
10. Displayed a SOC analysis summary.

## 6. Investigation Results

### 6.1 Risk Classification Summary

| Classification | Number of Emails |
|---|---:|
| High Risk | 4 |
| Medium Risk | 1 |
| Low Risk | 4 |
| Total | 9 |

### 6.2 High Risk Findings

**E002 — Account Verification Request**

- Risk Score: 5
- Classification: High Risk
- Urgency language detected.
- Credential-related request detected.
- Insecure HTTP link detected.
- Sender and URL domains differed.

**E003 — Payment Account Suspended**

- Risk Score: 5
- Classification: High Risk
- Account suspension language detected.
- Credential-related request detected.
- Insecure HTTP link detected.
- Sender and URL domains differed.

**E007 — Password Update Request**

- Risk Score: 5
- Classification: High Risk
- Urgency language detected.
- Credential-related request detected.
- Insecure HTTP link detected.
- Sender and URL domains differed.

**E009 — Security Verification Message**

- Risk Score: 4
- Classification: High Risk
- Urgency language detected.
- Credential-related request detected.
- Email address extracted: `analyst@example.com`
- IPv4 address extracted: `192.0.2.10`

### 6.3 Medium Risk Finding

**E005 — Prize Notification**

- Risk Score: 3
- Classification: Medium Risk
- Prize or reward language detected.
- Insecure HTTP link detected.
- Sender and URL domains differed.

### 6.4 Low Risk Findings

The following emails received Low Risk classifications:

- E001 — Unusual Login Attempt
- E004 — Monthly Team Meeting
- E006 — Password Reset Confirmation
- E008 — Weekly Security Newsletter

No configured detection indicators were triggered for these messages.

E008 had a sender/URL domain difference, which was recorded separately and did not affect its risk score.

## 7. IOC Extraction Results

The analyzer successfully demonstrated extraction of:

| IOC Type | Extracted Example |
|---|---|
| Email Address | analyst@example.com |
| IPv4 Address | 192.0.2.10 |
| URLs | Six URLs across the dataset |

The extracted indicators were recorded in the generated CSV report.

The IP address belongs to a documentation-only address range, and the email address uses a reserved example domain.

## 8. Domain Review Findings

The analyzer identified sender/URL hostname differences in:

- E002
- E003
- E005
- E007
- E008

These findings were recorded for further review.

A hostname difference alone does not establish malicious intent. Legitimate services can use separate domains for links and email delivery.

## 9. SOC Analyst Assessment

The results demonstrate how automated email triage can help prioritize messages for manual investigation.

The High Risk messages contained combinations of urgency, credential-related language, and, in some cases, insecure links.

E009 also demonstrated successful extraction of an email address and IPv4 address from a message body.

However, the analyzer uses predefined rules and simulated data. A real investigation would require additional validation, such as email authentication checks, header analysis, domain reputation, URL reputation, and attachment analysis.

## 10. Limitations

- The dataset is simulated.
- Detection relies on predefined keywords.
- No SPF, DKIM, or DMARC validation is performed.
- No external threat intelligence or reputation services are integrated.
- Email headers and attachments are not analyzed.
- URLs are not executed or sandboxed.
- Domain mismatch findings use exact hostname comparison.

## 11. Conclusion

The Phishing Email Analyzer successfully processed nine simulated emails, assigned risk classifications, extracted sample IOCs, reviewed sender and URL domains, and generated a CSV investigation report.

This project demonstrates foundational SOC Tier 1 skills in email security analysis, automated triage, IOC extraction, risk assessment, and investigation documentation.

## 12. Disclaimer

This project is an educational simulation. The risk classifications are rule-based indicators for triage and should not be interpreted as definitive proof that an email is malicious or legitimate.