#!/usr/bin/env python3
"""
MedVault_Privacy_Guard — Sensitive Data & Password Hygiene Scanner
===================================================================
A small Python 3 command-line tool (standard library only) with two jobs:

1. Scan text / log files for leaked sensitive data — passwords, API keys,
   Pakistani phone numbers, CNIC numbers, email addresses, credit-card-like
   numbers, database URLs and private keys — and produce a security report.
   Secrets are NEVER printed in full: only the first and last 2 characters
   are shown (masked values).

2. Check the strength of a single password and explain how to improve it.

Why this matters: web and healthcare apps (like the author's MyMedicine
pharmacy system) constantly write logs. One careless line — a password in a
debug message, an API key pasted into a log — can leak real user data.

Usage
-----
    python3 medvault.py --file sample_log.txt
    python3 medvault.py --file app.log --file server.log --json
    python3 medvault.py --file sample_log.txt --report report.txt
    python3 medvault.py --password 'MyStr0ng!Pass'

Author: Rehman Malik — BS Computer Science, PEEF Scholar
Context: CodeAlpha Virtual Cyber Security Internship (Nov-Dec 2026),
Student ID CA/DF1/433355.
"""

import argparse
import json
import os
import re
import sys

# ---------------------------------------------------------------------------
# Sensitive-data patterns
# Each entry: (label, compiled regex, severity, advice)
# The regex must contain ONE capturing group: the secret value itself.
# ---------------------------------------------------------------------------

PATTERNS = [
    (
        "Private Key",
        re.compile(r"-----BEGIN (?:RSA )?PRIVATE KEY-----"),
        "Critical",
        "A private key must never appear in logs or code. Remove it, "
        "revoke the key pair and generate a new one.",
    ),
    (
        "Database URL with credentials",
        re.compile(r"(?i)(?:mysql|postgres(?:ql)?|mongodb)(?:\+srv)?://[^\s\"']+"),
        "High",
        "Database URLs contain a username and password. Move them to "
        "environment variables and rotate the credentials.",
    ),
    (
        "API Key (sk-...)",
        re.compile(r"sk-[A-Za-z0-9]{20,}"),
        "High",
        "Revoke this API key immediately and create a new one. Never log keys.",
    ),
    (
        "AWS Access Key",
        re.compile(r"AKIA[0-9A-Z]{16}"),
        "High",
        "Revoke this AWS access key in the AWS console and issue a new one.",
    ),
    (
        "Password in text",
        re.compile(r"(?i)(?:password|passwd|pwd)\s*[:=]\s*['\"]?([^\s'\",;]+)"),
        "High",
        "Passwords must never be written to logs. Remove the line and force "
        "a password reset for the affected account.",
    ),
    (
        "API Key / Token",
        re.compile(
            r"(?i)(?:api[_-]?key|apikey|secret|token|access[_-]?key)"
            r"\s*[:=]\s*['\"]?([A-Za-z0-9_\-]{8,})"
        ),
        "High",
        "Revoke this key/token and store it in a secrets manager or "
        "environment variable instead of code or logs.",
    ),
    (
        "CNIC Number",
        re.compile(r"\b\d{5}-\d{7}-\d\b"),
        "High",
        "CNIC numbers are sensitive personal data. Mask them in logs and "
        "store them encrypted, only where legally required.",
    ),
    (
        "Credit Card Number",
        re.compile(r"\b\d{4}[- ]?\d{4}[- ]?\d{4}[- ]?\d{4}\b"),
        "High",
        "Never store or log full card numbers. Use a payment gateway's token "
        "instead and delete this record.",
    ),
    (
        "Pakistani Phone Number",
        re.compile(r"(?:\+92[- ]?|0)3\d{2}[- ]?\d{7}"),
        "Medium",
        "Phone numbers are personal data. Avoid logging them; mask them if "
        "they must appear in records.",
    ),
    (
        "Email Address",
        re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}"),
        "Low",
        "Email addresses are personal data. Only log them when needed and "
        "keep logs access-controlled.",
    ),
]

SEVERITY_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}

# ---------------------------------------------------------------------------
# Common passwords (top of the usual leaked-password lists)
# ---------------------------------------------------------------------------

COMMON_PASSWORDS = {
    "123456", "password", "123456789", "12345678", "12345", "1234567",
    "111111", "123123", "qwerty", "abc123", "password1", "1234",
    "1234567890", "000000", "654321", "1qaz2wsx", "dragon", "monkey",
    "letmein", "football", "iloveyou", "admin", "welcome", "login",
    "sunshine", "master", "hello", "freedom", "whatever", "trustno1",
    "starwars", "admin123", "pakistan", "123321", "qwerty123",
}

SEQUENTIAL = ("012", "123", "234", "345", "456", "567", "678", "789",
              "abc", "bcd", "cde", "def", "qwerty", "asdf")


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def mask_value(value):
    """Mask a secret: show only the first and last 2 characters.

    Example: 'MyM3d!cine2026' -> 'My...26'. Short values become '****'.
    """
    if len(value) <= 4:
        return "****"
    return "%s...%s" % (value[:2], value[-2:])


def scan_text(text, source_name):
    """Scan one block of text. Return a list of finding dictionaries."""
    findings = []
    seen = set()  # avoid double-counting the same leak on the same line
    for line_no, line in enumerate(text.splitlines(), start=1):
        for label, pattern, severity, advice in PATTERNS:
            for match in pattern.finditer(line):
                # The secret is group 1 when present, otherwise the whole match.
                value = match.group(1) if pattern.groups else match.group(0)
                key = (line_no, label, value)
                if key in seen:
                    continue
                seen.add(key)
                findings.append({
                    "file": source_name,
                    "line": line_no,
                    "type": label,
                    "severity": severity,
                    "masked_value": mask_value(value),
                    "advice": advice,
                })
    return findings


def scan_file(path):
    """Read a file and scan it. Raises OSError if the file cannot be read."""
    with open(path, "r", encoding="utf-8", errors="replace") as handle:
        return scan_text(handle.read(), os.path.basename(path))


def severity_summary(findings):
    """Count findings per severity level."""
    counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
    for finding in findings:
        counts[finding["severity"]] += 1
    return counts


# ---------------------------------------------------------------------------
# Password strength checker
# ---------------------------------------------------------------------------

def check_password(password):
    """Score one password (0-100) and return a full strength report."""
    tips = []
    score = 0
    lowered = password.lower()

    # 1. Length matters most.
    length = len(password)
    if length < 8:
        tips.append("Use at least 8 characters (12 or more is much better).")
    elif length < 12:
        score += 20
        tips.append("Good length — 12 or more characters would be even stronger.")
    elif length < 16:
        score += 30
    else:
        score += 40

    # 2. Character variety: upper, lower, digit, symbol.
    classes = {
        "uppercase letter (A-Z)": any(ch.isupper() for ch in password),
        "lowercase letter (a-z)": any(ch.islower() for ch in password),
        "digit (0-9)": any(ch.isdigit() for ch in password),
        "symbol (!@#$...)": any(not ch.isalnum() for ch in password),
    }
    for name, present in classes.items():
        if present:
            score += 10
        else:
            tips.append("Add a %s." % name)

    # 3. Common passwords are weak no matter how they look.
    if lowered in COMMON_PASSWORDS:
        score = min(score, 10)
        tips.append("This is one of the most common passwords in the world — "
                    "never use it.")
    elif any(common in lowered for common in COMMON_PASSWORDS if len(common) >= 6):
        score = min(score, 25)
        tips.append("This password is built on a very common password — "
                    "choose something original.")

    # 4. Repeated characters (aaa, 111) and sequences (123, abc, qwerty).
    if re.search(r"(.)\1\1", password):
        score -= 10
        tips.append("Avoid repeating the same character three or more times.")
    if any(seq in lowered for seq in SEQUENTIAL):
        score -= 10
        tips.append("Avoid number/letter sequences like 123 or abc.")

    score = max(0, min(100, score))

    if score < 20:
        rating = "Very Weak"
    elif score < 40:
        rating = "Weak"
    elif score < 60:
        rating = "Fair"
    elif score < 80:
        rating = "Strong"
    else:
        rating = "Very Strong"

    if not tips:
        tips.append("Excellent — keep it unique and never reuse it elsewhere.")

    return {
        "password_length": length,
        "score": score,
        "rating": rating,
        "has_uppercase": classes["uppercase letter (A-Z)"],
        "has_lowercase": classes["lowercase letter (a-z)"],
        "has_digit": classes["digit (0-9)"],
        "has_symbol": classes["symbol (!@#$...)"],
        "is_common_password": lowered in COMMON_PASSWORDS,
        "tips": tips,
    }


# ---------------------------------------------------------------------------
# Report formatting
# ---------------------------------------------------------------------------

def format_scan_report(findings, files):
    """Render the scan findings as a readable plain-text security report."""
    lines = []
    lines.append("=" * 64)
    lines.append("MedVault Privacy Guard — Security Report")
    lines.append("Files scanned: %s" % ", ".join(files))
    lines.append("=" * 64)
    counts = severity_summary(findings)
    lines.append("Total findings: %d  (Critical: %d, High: %d, Medium: %d, Low: %d)"
                 % (len(findings), counts["Critical"], counts["High"],
                    counts["Medium"], counts["Low"]))
    lines.append("")

    if not findings:
        lines.append("No sensitive data found. Good hygiene — keep it that way!")
        lines.append("=" * 64)
        return "\n".join(lines)

    ordered = sorted(findings,
                     key=lambda f: (SEVERITY_ORDER[f["severity"]], f["line"]))
    lines.append("%-6s %-10s %-28s %s" % ("Line", "Severity", "Type", "Masked value"))
    lines.append("-" * 64)
    for finding in ordered:
        lines.append("%-6d %-10s %-28s %s" % (
            finding["line"], finding["severity"],
            finding["type"], finding["masked_value"]))
    lines.append("")
    lines.append("What to do next:")
    seen_advice = []
    for finding in ordered:
        if finding["advice"] not in seen_advice:
            seen_advice.append(finding["advice"])
            lines.append("  • [%s] %s" % (finding["type"], finding["advice"]))
    lines.append("")
    lines.append("Remember: rotate every leaked credential and never commit "
                 "secrets to Git or logs again.")
    lines.append("=" * 64)
    return "\n".join(lines)


def format_password_report(report):
    """Render a password strength report as readable plain text."""
    lines = []
    lines.append("=" * 64)
    lines.append("MedVault Privacy Guard — Password Check")
    lines.append("=" * 64)
    lines.append("Length : %d characters" % report["password_length"])
    lines.append("Score  : %d / 100 — Strength: %s"
                 % (report["score"], report["rating"]))
    lines.append("Checks : uppercase=%s, lowercase=%s, digit=%s, symbol=%s"
                 % ("yes" if report["has_uppercase"] else "no",
                    "yes" if report["has_lowercase"] else "no",
                    "yes" if report["has_digit"] else "no",
                    "yes" if report["has_symbol"] else "no"))
    if report["is_common_password"]:
        lines.append("Warning: this is a very common password!")
    lines.append("-" * 64)
    lines.append("How to improve it:")
    for tip in report["tips"]:
        lines.append("  • %s" % tip)
    lines.append("  • Use a different password for every account.")
    lines.append("  • Turn on two-factor authentication (2FA) wherever possible.")
    lines.append("=" * 64)
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Command-line interface
# ---------------------------------------------------------------------------

def build_parser():
    """Build the argument parser."""
    parser = argparse.ArgumentParser(
        description="MedVault_Privacy_Guard — scan files for leaked secrets "
                    "and check password strength."
    )
    parser.add_argument("--file", dest="files", action="append",
                        metavar="FILE",
                        help="text/log file to scan (can be used more than once)")
    parser.add_argument("--password", metavar="PASSWORD",
                        help="check the strength of one password")
    parser.add_argument("--report", metavar="FILE",
                        help="save the report to this file as well as printing it")
    parser.add_argument("--json", action="store_true",
                        help="print the result as JSON instead of plain text")
    return parser


def main(argv=None):
    """Entry point: parse arguments, run the scan/check, print the report."""
    args = build_parser().parse_args(argv)

    if not args.files and not args.password:
        print("Nothing to do. Use --file to scan a file or --password to "
              "check a password.", file=sys.stderr)
        print("Example: python3 medvault.py --file sample_log.txt",
              file=sys.stderr)
        return 2

    output_text = ""
    output_data = {}

    # --- Password check -------------------------------------------------
    if args.password:
        report = check_password(args.password)
        output_data["password_check"] = report
        output_text = format_password_report(report)

    # --- File scan ------------------------------------------------------
    if args.files:
        findings = []
        for path in args.files:
            try:
                findings.extend(scan_file(path))
            except OSError as exc:
                print("Error: cannot read file '%s': %s" % (path, exc),
                      file=sys.stderr)
                return 1
        counts = severity_summary(findings)
        output_data["scan"] = {
            "files": [os.path.basename(p) for p in args.files],
            "total_findings": len(findings),
            "by_severity": counts,
            "findings": findings,
        }
        scan_text_report = format_scan_report(findings, args.files)
        output_text = (output_text + "\n\n" + scan_text_report
                       if output_text else scan_text_report)

    # --- Print / save ---------------------------------------------------
    if args.json:
        print(json.dumps(output_data, indent=2, ensure_ascii=False))
        if args.report:
            with open(args.report, "w", encoding="utf-8") as handle:
                json.dump(output_data, handle, indent=2, ensure_ascii=False)
            print("Report also saved to %s" % args.report, file=sys.stderr)
    else:
        print(output_text)
        if args.report:
            with open(args.report, "w", encoding="utf-8") as handle:
                handle.write(output_text + "\n")
            print("Report saved to %s" % args.report, file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
