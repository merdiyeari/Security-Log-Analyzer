# Security Log Analyzer

A lightweight Python-based security log parser designed for **SOC analysts** and **digital forensics** workflows. It parses authentication logs (`auth.log`), identifies failed login attempts via Regular Expressions, flags potential **Brute-Force** attacks based on a configurable threshold, and exports high-risk IP indicators into a structured CSV report.

## Features
- **Regex Log Parsing:** Extracts timestamps, targeted usernames, and source IPv4 addresses from authentication logs.
- **Threshold-Based Brute-Force Detection:** Automatically classifies source IPs exceeding the failed login threshold.
- **Automated CSV Reporting:** Generates `suspicious_ips_report.csv` for incident response documentation and SIEM ingestion.

## Usage
```bash
python log_analyzer.py 
