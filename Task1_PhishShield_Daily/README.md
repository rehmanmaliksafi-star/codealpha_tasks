# Task 1 — PhishShield_Daily: Smart Scam & Phishing Link Detector

## The daily-life problem

Every day, ordinary people in Pakistan receive fake bank alerts, parcel
delivery links, prize messages and "account blocked" warnings on WhatsApp,
SMS and email. One careless click can empty a bank account or steal an
identity. Most people cannot tell a real message from a fake one.

**PhishShield_Daily** is a small Python command-line tool that analyses any
suspicious message or link and answers in plain language: how risky is it,
why, and what should you do next.

## Features

- **Risk Score (0–100)** with a clear band: **Low / Medium / High / Critical**
- **URL trick detection:** IP-address hosts, URL shorteners, `@` in a URL,
  plain `http` instead of `https`, too many subdomains, suspicious
  top-level domains (`.tk`, `.xyz`, `.cf`, ...), punycode, very long URLs
- **Brand-impersonation detection:** a known brand name (HBL, Jazz,
  Easypaisa, Daraz, ...) inside an unofficial domain
- **Scam keyword detection:** urgency ("act now", "verify now"), prize /
  lottery lures ("you won", "claim your prize"), threats ("blocked",
  "suspended", "legal action"), financial lures (OTP, PIN, CNIC)
- **Human-friendly advice** for every risk band — no technical jargon
- **Batch mode:** check a whole file of messages, one per line
- **JSON output** with `--json` for scripting or further analysis
- **Standard library only** — no packages to install

## How to run

Python 3 is the only requirement.

```bash
# Check a single message or link
python3 phishshield.py "ALERT: Your HBL account will be BLOCKED! Verify now: http://hbl-secure-login.tk/verify"

# Check every message in a file (one message per line)
python3 phishshield.py --file sample_messages.txt

# Get machine-readable JSON output
python3 phishshield.py "Congratulations! You have WON Rs. 500,000! https://jazz-winner-prize.xyz/claim" --json
python3 phishshield.py --file sample_messages.txt --json
```

## Sample output

```
============================================================
Input : ALERT: Your HBL account will be BLOCKED within 2 hours!
        Verify now at http://hbl-secure-login.tk/verify ...
Score : 90 / 100  —  Risk: Critical
------------------------------------------------------------
Why this score?
  • Link uses plain http, not secure https
  • Suspicious top-level domain '.tk'
  • Brand 'hbl' appears in an unofficial domain — possible impersonation
  • URL path contains suspicious word 'verify'
  • Message contains suspicious phrase 'will be closed'
  • Message contains suspicious phrase 'verify now'
  • Message contains suspicious phrase 'blocked'
  • Message contains suspicious phrase 'otp'
------------------------------------------------------------
What should you do?
  • This is almost certainly a scam. Do NOT click, reply or share anything.
  • Block the sender and report the message as spam/phishing.
  • Never share OTPs, PINs, passwords or CNIC details — no real bank asks for them.
  • If you already shared details, call your bank immediately and change passwords.
============================================================
```

Running the batch file (`--file sample_messages.txt`) checks all 8 sample
messages at once and prints a summary, for example:

```
Summary: 8 checked — Low: 4, Medium: 0, High: 1, Critical: 3
```

The sample file contains a mix of obvious scams (fake bank alert, fake
parcel link, prize scam, fake Easypaisa message), plus genuine messages
(Daraz order update, hospital appointment, MyMedicine delivery notice)
so you can see the tool does not cry wolf on normal messages.

## Project structure

```
Task1_PhishShield_Daily/
├── phishshield.py        # the tool (Python 3, standard library only)
├── sample_messages.txt   # 8 sample messages: scams + genuine messages
└── README.md             # this file
```

## How the score works

Every finding adds points (capped at 100):

| Finding | Points |
|---|---|
| URL shortener (bit.ly, tinyurl, ...) | 30 |
| IP address instead of a domain | 25 |
| Brand name in an unofficial domain | 25 |
| Punycode (xn--) in a URL | 20 |
| '@' in a URL | 15 |
| Suspicious TLD (.tk, .xyz, .cf, ...) | 15 |
| Plain http instead of https | 10 |
| Too many subdomains | 10 |
| Urgency / prize / threat phrase | 10 each |
| Financial lure word (OTP, PIN, CNIC) | 5 each |
| Long URL, many digits/hyphens, suspicious path word | 5 each |

Bands: **0–19 Low · 20–44 Medium · 45–69 High · 70–100 Critical**

## Disclaimer

This tool gives a *risk estimate* based on common scam patterns. It is a
learning and awareness tool, not a guarantee: a "Low" score does not prove a
message is safe, and a "High" score does not prove it is a scam. When in
doubt, always verify through the official app or website.

## Author

**Rehman Malik** — BS Computer Science, PEEF Scholar
CodeAlpha Virtual Cyber Security Internship (Nov–Dec 2026), Student ID CA/DF1/433355
