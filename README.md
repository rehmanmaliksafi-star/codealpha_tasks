# CodeAlpha Cyber Security Tasks

Two defensive Cyber Security tools built with **Python 3 (standard library
only)** — chosen for real, daily-life problems in Pakistan, and linked to
the author's background in healthcare / web systems (MyMedicine, an
AI-enabled web-based pharmacy system).

## Tasks

### [Task 1 — PhishShield_Daily](https://github.com/rehmanmaliksafi-star/codealpha_tasks/tree/main/Task1_PhishShield_Daily)

**Smart Scam & Phishing Link Detector.**
Every day, people receive fake bank alerts, parcel links and prize messages
on WhatsApp, SMS and email. PhishShield analyses any suspicious message or
URL and returns a **Risk Score (0–100)** with a band (**Low / Medium / High /
Critical**), the reasons found, and human-friendly safety advice.

- Detects URL tricks: IP hosts, shorteners, `@` in URLs, plain `http`,
  suspicious TLDs, brand impersonation, punycode, too many subdomains
- Detects scam keywords: urgency, prize/lottery lures, threats, OTP/PIN/CNIC
- Single input, `--file` batch mode, `--json` output

```bash
python3 Task1_PhishShield_Daily/phishshield.py --file Task1_PhishShield_Daily/sample_messages.txt
```

### [Task 2 — MedVault_Privacy_Guard](https://github.com/rehmanmaliksafi-star/codealpha_tasks/tree/main/Task2_MedVault_Privacy_Guard)

**Sensitive Data & Password Hygiene Scanner.**
Healthcare and web apps constantly write logs — one careless line can leak a
password, an API key or a customer's CNIC. MedVault scans text/log files for
leaked sensitive data and checks password strength, producing a security
report. Secrets are **never printed in full** (masked values only).

- Detects passwords, API keys, AWS keys, private keys, database URLs,
  CNIC numbers, Pakistani phone numbers, emails, card numbers
- Password checker: length, character variety, common-password list,
  repeated/sequential patterns — with a strength rating and tips
- `--file` scan (multiple files), `--password` check, `--report`, `--json`

```bash
python3 Task2_MedVault_Privacy_Guard/medvault.py --file Task2_MedVault_Privacy_Guard/sample_log.txt
python3 Task2_MedVault_Privacy_Guard/medvault.py --password 'MyStr0ng!Pass'
```

## Repository structure

```
codealpha_tasks/
├── README.md                          # this file
├── .gitattributes                     # keeps Python as the main language
├── Task1_PhishShield_Daily/
│   ├── phishshield.py                 # the phishing detector (stdlib only)
│   ├── sample_messages.txt            # 8 sample messages (scams + genuine)
│   └── README.md
├── Task2_MedVault_Privacy_Guard/
│   ├── medvault.py                    # the privacy scanner (stdlib only)
│   ├── sample_log.txt                 # fake log with planted fake secrets
│   └── README.md
├── demo-scripts/                      # 30–45 s screen-recording scripts
│   ├── task1-demo-script.md
│   └── task2-demo-script.md
└── linkedin-posts/                    # LinkedIn post drafts for each task
    ├── task1-linkedin-post.md
    └── task2-linkedin-post.md
```

## Tech

- **Python 3** — standard library only (`re`, `argparse`, `json`, `sys`,
  `urllib.parse`, `os`). No packages to install.
- Run any tool with `python3 <tool>.py --help` to see all options.

## Author

**Rehman Malik** — BS Computer Science, PEEF Scholar
Final Year Project: MyMedicine — AI-Enabled Web-Based Pharmacy System

**CodeAlpha Virtual Cyber Security Internship (10 Nov – 10 Dec 2026)**
Student ID: **CA/DF1/433355**

> Note: these two tasks are the author's chosen Cyber Security tasks for
> the internship submission. All sample data in this repository is fake
> (fake API keys, fake passwords, fake phone/CNIC numbers) and no real
> secrets are included anywhere.
