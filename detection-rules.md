# Phishing Email Analyzer — Detection Rules

## 1. Overview

This document describes the rule-based detection logic used by the Phishing Email Analyzer.

The analyzer examines simulated email data and identifies suspicious characteristics using keyword detection, URL analysis, sender validation, and IOC extraction.

## 2. Risk Scoring Rules

The analyzer assigns risk points based on detected indicators.

| Detection Rule | Condition | Score |
|---|---|---:|
| Urgency or Account Pressure | Urgent, immediately, suspended, expires today, or similar phrases | +2 |
| Credential-Related Request | Verify your account, verify your password, confirm your details, or update your password | +2 |
| Prize or Reward Language | Claim your reward, won a prize, or won a reward | +2 |
| Insecure HTTP Link | Email contains a URL beginning with HTTP instead of HTTPS | +1 |

Multiple indicators can contribute to the same email's total risk score.

## 3. Risk Classification

The final risk score determines the email's classification.

| Risk Score | Classification |
|---|---|
| 0–1 | Low Risk |
| 2–3 | Medium Risk |
| 4 or above | High Risk |

These classifications support initial SOC triage. They do not prove that an email is malicious or legitimate.

## 4. Indicator of Compromise (IOC) Extraction

The analyzer extracts the following information from email bodies:

- **URLs:** Identifies HTTP and HTTPS links using regular expressions.
- **Email Addresses:** Extracts email addresses using a pattern-based check.
- **IPv4 Addresses:** Identifies IPv4-looking values and validates them using Python's `ipaddress` module.

Extracted information is included in the generated CSV investigation report.

## 5. Sender and Domain Analysis

The analyzer performs two basic checks:

### Sender Validation
- Checks whether the sender follows a basic email address format.
- Extracts the sender's domain.
- Marks invalid sender formats as unknown.

### Sender/URL Domain Review
- Extracts the hostname from each URL.
- Compares the URL hostname with the sender's domain.
- Records a finding when the domains differ.

A domain mismatch is a review indicator, not proof of phishing. Legitimate emails can contain links to third-party services or different domains.

Domain mismatch findings do not currently contribute to the risk score.

## 6. Investigation Report

The analyzer generates `results.csv` containing:

- Email ID
- Sender address
- Sender domain
- Subject
- Risk score
- Classification
- Extracted URLs
- Extracted email addresses
- Extracted IP addresses
- Detected indicators
- Domain review findings

## 7. SOC Analysis Summary

After analyzing the dataset, the program displays:

- Total emails analyzed
- Number of High Risk emails
- Number of Medium Risk emails
- Number of Low Risk emails

This summary helps a SOC analyst understand the distribution of email risk classifications.

## 8. Limitations

The current analyzer uses basic rule-based detection and has several limitations:

- It does not verify SPF, DKIM, or DMARC authentication.
- It does not check domain or IP reputation.
- It does not analyze email headers or attachments.
- It does not execute or sandbox suspicious URLs.
- It uses predefined keywords rather than machine learning.
- Domain comparison uses exact hostname matching and may flag legitimate third-party links.
- Risk scores are intended for initial triage, not definitive threat identification.

## 9. Disclaimer

This project uses a simulated email dataset for educational and cybersecurity portfolio purposes. Its results should not be treated as a replacement for professional email security tools or a complete phishing investigation.