# Security Log Analyzer (Python)

A small Python tool to parse authentication logs and flag suspicious patterns commonly associated with account compromise attempts.

## What it detects (v1)
- **Brute force**: many failed logins from the same IP within a time window
- **Password spraying**: many unique usernames targeted by the same IP within a time window
- **User targeting**: repeated failures for a single user across multiple IPs

## Why this matters
These patterns are frequently used in real-world intrusion attempts and are useful for triage and investigation in security operations.

## Quick start
```bash
python3 analyzer.py sample_logs.txt
