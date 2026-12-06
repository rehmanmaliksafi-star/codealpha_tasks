# Task 2 — MedVault_Privacy_Guard: Sensitive Data & Password Hygiene Scanner

## The daily-life problem

Web apps and healthcare systems write logs all day long. One careless line
— a password printed in a debug message, an API key pasted into a log file,
a customer's CNIC or phone number stored in plain text — can leak real
people's private data. This is exactly the risk in healthcare and pharmacy
systems like the author's final-year project **MyMedicine** (an AI-enabled
web-based pharmacy system), where patient and order data must stay private.

**MedVault_Privacy_Guard** is a defensive security tool that scans text and
log files for leaked sensitive data and checks password strength — and
produces a clear security report with fixes. Secrets are **never printed in
full**: only the first and last 2 characters are shown.

## Features

**Leak scanner** — detects in any text/log file:

| Finding | Severity |
|---|---|
| Private key (`-----BEGIN PRIVATE KEY-----`) | Critical |
| Database URL with credentials | High |
| API keys (`sk-...`, `api_key=...`, tokens) | High |
| AWS access keys (`AKIA...`) | High |
| Passwords in text (`password=...`, `pwd=...`) | High |
| CNIC numbers (`XXXXX-XXXXXXX-X`) | High |
| Credit-card-like numbers | High |
| Pakistani phone numbers (`03XX-XXXXXXX`, `+92...`) | Medium |
| Email addresses | Low |

**Password checker** — scores one password (0–100) on length, upper/lower/
digit/symbol variety, common-password lists (35 well-known weak passwords),
repeated characters and sequences (123, abc, qwerty); gives a strength
rating (Very Weak → Very Strong) and concrete tips.

**Reports** — plain-text security report or `--json` output; save with
`--report`. Every finding lists file name, line number, type, severity and
a **masked** value, plus remediation advice.

**Standard library only** — no packages to install.

## How to run

Python 3 is the only requirement.

```bash
# Scan the sample log file
python3 medvault.py --file sample_log.txt

# Scan more than one file, JSON output
python3 medvault.py --file app.log --file server.log --json

# Scan and save the report to a file
python3 medvault.py --file sample_log.txt --report security_report.txt

# Check one password
python3 medvault.py --password 'MyStr0ng!Pass'
```

## Sample output

```
================================================================
MedVault Privacy Guard — Security Report
Files scanned: sample_log.txt
================================================================
Total findings: 17  (Critical: 1, High: 9, Medium: 3, Low: 4)

Line   Severity   Type                         Masked value
----------------------------------------------------------------
25     Critical   Private Key                  --...--
2      High       Database URL with credentials po...ne
7      High       Password in text             ad...23
9      High       API Key (sk-...)             sk...ab
12     High       CNIC Number                  35...-1
14     High       API Key / Token              sk...33
17     High       AWS Access Key               AK...AB
20     High       Password in text             My...26
21     High       API Key / Token              gh...90
23     High       Credit Card Number           41...11
8      Medium     Pakistani Phone Number       03...67
10     Medium     Pakistani Phone Number       03...21
11     Medium     Pakistani Phone Number       +9...67
5      Low        Email Address                al...om
6      Low        Email Address                sa...om
16     Low        Email Address                te...om
18     Low        Email Address                no...om

What to do next:
  • [Private Key] A private key must never appear in logs or code.
    Remove it, revoke the key pair and generate a new one.
  • [Database URL with credentials] Database URLs contain a username
    and password. Move them to environment variables and rotate them.
  ...
================================================================
```

Password check example (`python3 medvault.py --password 'password123'`):

```
================================================================
MedVault Privacy Guard — Password Check
================================================================
Length : 11 characters
Score  : 15 / 100 — Strength: Very Weak
Checks : uppercase=no, lowercase=yes, digit=yes, symbol=no
----------------------------------------------------------------
How to improve it:
  • Good length — 12 or more characters would be even stronger.
  • Add a uppercase letter (A-Z).
  • Add a symbol (!@#$...).
  • This password is built on a very common password — choose something original.
  • Avoid number/letter sequences like 123 or abc.
  • Use a different password for every account.
  • Turn on two-factor authentication (2FA) wherever possible.
================================================================
```

The sample log (`sample_log.txt`, 25 lines) is a **fake** application log
with planted **fake** secrets only (fake API keys, fake passwords, fake
phone/CNIC numbers such as `0300-1234567` and `35202-1234567-1`) mixed
with clean lines — so you can see the scanner catch real leaks without
exposing anything real.

## Project structure

```
Task2_MedVault_Privacy_Guard/
├── medvault.py       # the tool (Python 3, standard library only)
├── sample_log.txt    # fake log with planted fake secrets (25 lines)
└── README.md         # this file
```

## Important notes

- **All sample data is fake.** Never put real passwords, API keys, phone
  numbers or CNIC numbers into test files, logs or Git repositories.
- A "clean" scan result means *no known pattern was found* — it does not
  prove a file is safe. Keep logs access-controlled and rotate credentials
  regularly.
- When checking a real password with `--password`, the value is only used
  for scoring in memory and is never stored or printed.

## Author

**Rehman Malik** — BS Computer Science, PEEF Scholar
CodeAlpha Virtual Cyber Security Internship (Nov–Dec 2026), Student ID CA/DF1/433355
