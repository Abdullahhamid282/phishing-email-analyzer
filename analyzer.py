
import csv
import re
import ipaddress
from urllib.parse import urlsplit

# Phishing Email Analyzer
# Project 4 - SOC Analyst Portfolio

INPUT_FILE = "sample_emails.csv"
OUTPUT_FILE = "results.csv"

URGENCY_KEYWORDS = [
    "urgent",
    "immediately",
    "suspended",
    "expires today",
    "prevent account suspension"
]

CREDENTIAL_KEYWORDS = [
    "verify your account",
    "verify your password",
    "confirm your details",
    "update your password"
]

PRIZE_KEYWORDS = [
    "claim your reward",
    "won a prize",
    "won a reward"
]


def load_emails():
    emails = []

    try:
        with open(INPUT_FILE, "r", encoding="utf-8") as file:
            reader = csv.DictReader(file)

            for row in reader:
                emails.append(row)

        print(f"[+] Successfully loaded {len(emails)} emails.")
        return emails

    except FileNotFoundError:
        print("[-] Error: sample_emails.csv not found.")
        return []


def extract_urls(text):
    pattern = r'https?://[^\s<>"\']+'
    return re.findall(pattern, text)


def extract_email_addresses(text):
    pattern = r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b'
    return re.findall(pattern, text)


def extract_ip_addresses(text):
    pattern = r'\b(?:\d{1,3}\.){3}\d{1,3}\b'
    matches = re.findall(pattern, text)

    valid_ips = []

    for ip in matches:
        try:
            ipaddress.IPv4Address(ip)
            valid_ips.append(ip)
        except ipaddress.AddressValueError:
            continue

    return valid_ips


def analyze_sender(sender):
    pattern = r'^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$'
    sender = sender.strip()

    if re.fullmatch(pattern, sender):
        sender_email = sender
        sender_domain = sender.rsplit("@", 1)[1].lower()
    else:
        sender_email = "Invalid sender address"
        sender_domain = "Unknown"

    return sender_email, sender_domain


def analyze_email(email):
    score = 0
    indicators = []

    subject = email["Subject"].lower()
    body = email["Body"].lower()
    combined_text = subject + " " + body

    if any(word in combined_text for word in URGENCY_KEYWORDS):
        score += 2
        indicators.append("Urgency or account pressure detected (+2)")

    if any(phrase in combined_text for phrase in CREDENTIAL_KEYWORDS):
        score += 2
        indicators.append("Account or credential action requested (+2)")

    if any(phrase in combined_text for phrase in PRIZE_KEYWORDS):
        score += 2
        indicators.append("Prize or reward language detected (+2)")

    urls = extract_urls(email["Body"])

    if any(url.lower().startswith("http://") for url in urls):
        score += 1
        indicators.append("Insecure HTTP link detected (+1)")

    if score >= 4:
        risk = "High Risk"
    elif score >= 2:
        risk = "Medium Risk"
    else:
        risk = "Low Risk"

    return score, risk, indicators


def check_sender_url_domains(sender_domain, urls):
    findings = []

    for url in urls:
        try:
            url_domain = urlsplit(url).hostname

            if url_domain and sender_domain != "Unknown":
                if url_domain.lower() != sender_domain.lower():
                    findings.append(
                        "Sender domain differs from URL domain: "
                        + url_domain
                    )

        except ValueError:
            findings.append("Unable to analyze URL domain")

    return findings


def display_soc_summary(results):
    total = len(results)

    high = sum(
        1 for item in results
        if item["Classification"] == "High Risk"
    )

    medium = sum(
        1 for item in results
        if item["Classification"] == "Medium Risk"
    )

    low = sum(
        1 for item in results
        if item["Classification"] == "Low Risk"
    )

    print("\n" + "=" * 40)
    print("          SOC ANALYSIS SUMMARY")
    print("=" * 40)
    print("Total Emails Analyzed:", total)
    print("High Risk Emails:", high)
    print("Medium Risk Emails:", medium)
    print("Low Risk Emails:", low)
    print("=" * 40)


def generate_report(results):
    fieldnames = [
        "Email_ID",
        "Sender",
        "Sender_Domain",
        "Subject",
        "Risk_Score",
        "Classification",
        "URLs",
        "Email_Addresses",
        "IP_Addresses",
        "Indicators",
        "Domain_Findings"
    ]

    with open(OUTPUT_FILE, "w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(results)

    print(f"\n[+] SOC investigation report saved as {OUTPUT_FILE}")


def main():
    emails = load_emails()

    if not emails:
        return

    results = []

    print("\n=== PHISHING EMAIL ANALYSIS ===")

    for email in emails:
        score, risk, indicators = analyze_email(email)

        urls = extract_urls(email["Body"])
        email_addresses = extract_email_addresses(email["Body"])
        ip_addresses = extract_ip_addresses(email["Body"])

        sender_email, sender_domain = analyze_sender(email["Sender"])

        domain_findings = check_sender_url_domains(
            sender_domain, urls
        )

        print("--------------------------------")
        print("Email ID:", email["Email_ID"])
        print("Sender:", sender_email)
        print("Sender Domain:", sender_domain)
        print("Subject:", email["Subject"])
        print("Risk Score:", score)
        print("Classification:", risk)

        print("\nExtracted URLs:")
        print("\n".join("- " + url for url in urls)
              if urls else "- No URLs found")

        print("\nExtracted Email Addresses:")
        print("\n".join("- " + address for address in email_addresses)
              if email_addresses else "- No email addresses found")

        print("\nExtracted IP Addresses:")
        print("\n".join("- " + ip for ip in ip_addresses)
              if ip_addresses else "- No IP addresses found")

        print("\nSender/URL Domain Review:")
        print("\n".join("- " + finding for finding in domain_findings)
              if domain_findings else "- No domain mismatch detected")

        print("\nDetected Indicators:")
        print("\n".join("- " + indicator for indicator in indicators)
              if indicators else "- None")

        results.append({
            "Email_ID": email["Email_ID"],
            "Sender": sender_email,
            "Sender_Domain": sender_domain,
            "Subject": email["Subject"],
            "Risk_Score": score,
            "Classification": risk,
            "URLs": "; ".join(urls),
            "Email_Addresses": "; ".join(email_addresses),
            "IP_Addresses": "; ".join(ip_addresses),
            "Indicators": "; ".join(indicators),
            "Domain_Findings": "; ".join(domain_findings)
        })

    display_soc_summary(results)
    generate_report(results)


if __name__ == "__main__":
    main()
