#!/usr/bin/env python3
"""
PhishShield_Daily — Smart Scam & Phishing Link Detector
========================================================
A small Python 3 command-line tool (standard library only) that analyses a
suspicious URL or message text and tells an ordinary person, in plain
language, how risky it is.

What it checks
--------------
* Suspicious / urgency keywords ("verify now", "account blocked", "you won",
  "act now", "OTP", "PIN", ...)
* URL tricks: IP-address hosts, URL shorteners, '@' in a URL, plain http
  instead of https, too many subdomains, suspicious top-level domains,
  lookalike / brand-impersonation domains, punycode, very long URLs.
* Threat and prize/lottery patterns.

Output: a Risk Score (0-100), a band (Low / Medium / High / Critical),
the reasons found, and human-friendly safety advice.

Usage
-----
    python3 phishshield.py "suspicious message or URL"
    python3 phishshield.py --file sample_messages.txt
    python3 phishshield.py "text" --json
    python3 phishshield.py --file sample_messages.txt --json

Author: Rehman Malik — BS Computer Science, PEEF Scholar
Context: CodeAlpha Virtual Cyber Security Internship (Nov-Dec 2026),
Student ID CA/DF1/433355.
"""

import argparse
import json
import re
import sys
from urllib.parse import urlsplit

# ---------------------------------------------------------------------------
# Knowledge bases (plain, editable lists — no external data needed)
# ---------------------------------------------------------------------------

# (keyword phrase, points) — counted once per distinct phrase found.
URGENCY_KEYWORDS = [
    ("act now", 10), ("urgent", 10), ("immediately", 10),
    ("limited time", 10), ("expires today", 10), ("last chance", 10),
    ("verify now", 10), ("account blocked", 10), ("account suspended", 10),
    ("confirm now", 10), ("click here", 10), ("hurry", 10),
    ("expires", 10), ("right now", 10),
]

PRIZE_KEYWORDS = [
    ("congratulations", 10), ("you won", 10), ("you have won", 10),
    ("prize", 10), ("lottery", 10), ("winner", 10),
    ("free gift", 10), ("claim your", 10), ("claim now", 10),
    ("reward", 10),
]

THREAT_KEYWORDS = [
    ("blocked", 10), ("suspended", 10), ("locked", 10),
    ("will be closed", 10), ("legal action", 10), ("police", 10),
    ("arrested", 10),
]

# Financial / sensitive-data lures (lower weight — these words also appear
# in genuine messages, so they only nudge the score).
FINANCIAL_KEYWORDS = [
    ("otp", 5), ("pin", 5), ("cnic", 5), ("send money", 5),
    ("payment failed", 5), ("refund", 5), ("pay now", 5),
    ("bank account", 5),
]

# Domains commonly abused to hide the real destination of a link.
URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "cutt.ly",
    "shorturl.at", "rb.gy", "ow.ly", "buff.ly", "tiny.cc",
    "rebrand.ly", "s.id",
}

# Cheap / frequently abused top-level domains.
SUSPICIOUS_TLDS = {
    "tk", "ml", "ga", "cf", "gq", "xyz", "top", "click", "buzz",
    "online", "site", "fun", "live", "loan", "work", "icu", "cyou",
    "rest", "cam", "win", "bid", "party", "trade", "review",
    "country", "stream", "gdn", "mom", "uno", "zip", "mov",
}

# Well-known brands and their real (official) domains. If a brand name
# appears inside a DIFFERENT domain, the link is probably impersonating it.
KNOWN_BRANDS = {
    "paypal": "paypal.com", "google": "google.com",
    "amazon": "amazon.com", "apple": "apple.com",
    "microsoft": "microsoft.com", "facebook": "facebook.com",
    "whatsapp": "whatsapp.com", "jazz": "jazz.com.pk",
    "easypaisa": "easypaisa.com.pk", "hbl": "hbl.com",
    "ubl": "ubl.com.pk", "meezan": "meezanbank.com",
    "tcs": "tcs.com.pk", "leopards": "leopards.com.pk",
    "daraz": "daraz.pk", "telenor": "telenor.com.pk",
    "zong": "zong.com.pk", "ufone": "ufone.com",
    "nayapay": "nayapay.com", "sadapay": "sadapay.pk",
    "foodpanda": "foodpanda.pk",
}

# Words in a URL path that scammers use to fake a "secure" login page.
SUSPICIOUS_PATH_WORDS = {
    "login", "verify", "secure", "update", "account",
    "confirm", "unlock", "signin", "password",
}

URL_REGEX = re.compile(r"https?://[^\s\"'<>]+", re.IGNORECASE)
IPV4_REGEX = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")

# Risk bands: (upper limit, label)
BANDS = [(19, "Low"), (44, "Medium"), (69, "High"), (100, "Critical")]


# ---------------------------------------------------------------------------
# URL analysis
# ---------------------------------------------------------------------------

def extract_urls(text):
    """Return every http(s) URL found in the given text."""
    return URL_REGEX.findall(text)


def _host_of(url):
    """Return the lower-cased host (domain) of a URL, or '' if unparsable."""
    try:
        return (urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


def analyze_url(url):
    """Analyse one URL and return a list of (reason, points) findings."""
    findings = []
    host = _host_of(url)
    if not host:
        return findings

    # 1. IP address used instead of a domain name — a classic phishing sign.
    if IPV4_REGEX.match(host):
        findings.append(("URL uses an IP address instead of a domain name", 25))

    # 2. URL shortener hides the real destination.
    if host in URL_SHORTENERS or host.startswith("www.") and host[4:] in URL_SHORTENERS:
        findings.append(("URL is shortened — the real destination is hidden", 30))

    # 3. '@' tricks the browser: everything before '@' is ignored.
    if "@" in url:
        findings.append(("URL contains '@' — the part before it may be fake", 15))

    # 4. Plain http (no encryption) on a page asking for details.
    try:
        scheme = urlsplit(url).scheme.lower()
    except ValueError:
        scheme = ""
    if scheme == "http":
        findings.append(("Link uses plain http, not secure https", 10))

    # 5. Suspicious top-level domain.
    tld = host.rsplit(".", 1)[-1] if "." in host else ""
    if tld in SUSPICIOUS_TLDS:
        findings.append(("Suspicious top-level domain '.%s'" % tld, 15))

    # 6. Too many subdomains, e.g. a.b.c.d.example.com.
    if len(host.split(".")) > 4:
        findings.append(("Too many subdomains — often used to hide the real site", 10))

    # 7. Brand name inside an unofficial domain (lookalike / impersonation).
    for brand, official in KNOWN_BRANDS.items():
        if brand in host and host != official and not host.endswith("." + official):
            findings.append(
                ("Brand '%s' appears in an unofficial domain — possible impersonation" % brand, 25)
            )
            break  # one impersonation finding is enough

    # 8. Punycode (xn--) can hide lookalike letters.
    if "xn--" in host:
        findings.append(("URL uses punycode (xn--) — can hide lookalike characters", 20))

    # 9. Very long URL.
    if len(url) > 100:
        findings.append(("Unusually long URL", 5))

    # 10. Lots of digits or hyphens in the domain.
    if sum(ch.isdigit() for ch in host) >= 4:
        findings.append(("Domain contains many digits", 5))
    if host.count("-") >= 3:
        findings.append(("Domain contains many hyphens", 5))

    # 11. Scam-style words in the URL path.
    try:
        path = urlsplit(url).path.lower()
    except ValueError:
        path = ""
    for word in SUSPICIOUS_PATH_WORDS:
        if word in path:
            findings.append(("URL path contains suspicious word '%s'" % word, 5))
            break

    return findings


# ---------------------------------------------------------------------------
# Message-text analysis
# ---------------------------------------------------------------------------

def analyze_text(text):
    """Scan message text for scam keyword patterns. Returns findings.

    Phrases are matched on word boundaries, and a shorter phrase is not
    counted twice when it sits inside a longer phrase that already
    matched (e.g. 'expires' inside 'expires today', or 'locked' inside
    the word 'BLOCKED').
    """
    findings = []
    lowered = text.lower()
    used_spans = []  # (start, end) ranges already counted

    def overlaps(start, end):
        """True if a span overlaps any span already counted."""
        return any(start < used_end and end > used_start
                   for used_start, used_end in used_spans)

    # Longest phrases first, so they claim their span before shorter ones.
    # Each distinct phrase is counted at most once, even if it appears in
    # several places (e.g. 'prize' in the text and inside a URL).
    all_phrases = []
    for group in (URGENCY_KEYWORDS, PRIZE_KEYWORDS, THREAT_KEYWORDS,
                  FINANCIAL_KEYWORDS):
        all_phrases.extend(group)
    for phrase, points in sorted(all_phrases, key=lambda item: -len(item[0])):
        pattern = re.compile(r"\b" + re.escape(phrase) + r"\b")
        for match in pattern.finditer(lowered):
            if overlaps(match.start(), match.end()):
                continue
            used_spans.append((match.start(), match.end()))
            findings.append(("Message contains suspicious phrase '%s'" % phrase,
                             points))
            break  # count each phrase once
    return findings


# ---------------------------------------------------------------------------
# Scoring, bands and advice
# ---------------------------------------------------------------------------

def score_to_band(score):
    """Map a 0-100 score to its risk band."""
    for limit, label in BANDS:
        if score <= limit:
            return label
    return "Critical"


def advice_for(band):
    """Human-friendly safety advice for a given risk band."""
    if band == "Low":
        return [
            "Looks OK, but stay alert: only open links from senders you trust.",
            "If a message ever asks for your OTP, PIN or password, treat it as a scam.",
        ]
    if band == "Medium":
        return [
            "Be careful — something here looks off. Do not click the link yet.",
            "Verify through the official app or website by typing the address yourself.",
            "Never share your OTP, PIN, CNIC number or passwords in a reply.",
        ]
    if band == "High":
        return [
            "This is very likely a scam. Do NOT click the link or reply.",
            "Do NOT share your OTP, PIN, bank details or CNIC with anyone.",
            "Report the message as spam and delete it.",
            "If you already clicked, change your passwords and call your bank.",
        ]
    return [
        "This is almost certainly a scam. Do NOT click, reply or share anything.",
        "Block the sender and report the message as spam/phishing.",
        "Never share OTPs, PINs, passwords or CNIC details — no real bank asks for them.",
        "If you already shared details, call your bank immediately and change passwords.",
    ]


def analyze_input(text):
    """Analyse one message/URL and return a full result dictionary."""
    findings = []
    urls = extract_urls(text)
    for url in urls:
        findings.extend(analyze_url(url))
    findings.extend(analyze_text(text))

    # Add up points, capped at 100.
    score = min(100, sum(points for _, points in findings))
    band = score_to_band(score)
    reasons = [reason for reason, _ in findings] or ["No suspicious signs found."]
    return {
        "input": text,
        "urls_found": urls,
        "score": score,
        "band": band,
        "reasons": reasons,
        "advice": advice_for(band),
    }


# ---------------------------------------------------------------------------
# Output formatting
# ---------------------------------------------------------------------------

def format_result(result):
    """Render one result as readable plain text."""
    lines = []
    lines.append("=" * 60)
    lines.append("Input : %s" % result["input"])
    if result["urls_found"]:
        lines.append("Links : %s" % ", ".join(result["urls_found"]))
    lines.append("Score : %d / 100  —  Risk: %s" % (result["score"], result["band"]))
    lines.append("-" * 60)
    lines.append("Why this score?")
    for reason in result["reasons"]:
        lines.append("  • %s" % reason)
    lines.append("-" * 60)
    lines.append("What should you do?")
    for tip in result["advice"]:
        lines.append("  • %s" % tip)
    lines.append("=" * 60)
    return "\n".join(lines)


def batch_summary(results):
    """Count results per band for the batch summary line."""
    counts = {label: 0 for _, label in BANDS}
    for result in results:
        counts[result["band"]] += 1
    parts = ["%s: %d" % (label, counts[label]) for _, label in BANDS]
    return "Summary: %d checked — %s" % (len(results), ", ".join(parts))


# ---------------------------------------------------------------------------
# Command-line interface
# ---------------------------------------------------------------------------

def build_parser():
    """Build the argument parser."""
    parser = argparse.ArgumentParser(
        description="PhishShield_Daily — detect scam/phishing messages and links."
    )
    parser.add_argument("input", nargs="?",
                        help="a suspicious message or URL to analyse")
    parser.add_argument("--file", dest="file", metavar="FILE",
                        help="analyse every line of a text file (one message per line)")
    parser.add_argument("--json", action="store_true",
                        help="print the result as JSON instead of plain text")
    return parser


def main(argv=None):
    """Entry point: parse arguments, analyse, print results."""
    args = build_parser().parse_args(argv)

    # Gather the inputs: either one argument, or a whole file of lines.
    inputs = []
    if args.file:
        try:
            with open(args.file, "r", encoding="utf-8") as handle:
                inputs = [line.strip() for line in handle if line.strip()]
        except OSError as exc:
            print("Error: cannot read file '%s': %s" % (args.file, exc), file=sys.stderr)
            return 1
        if not inputs:
            print("The file '%s' has no messages to check." % args.file, file=sys.stderr)
            return 1
    elif args.input:
        inputs = [args.input]
    else:
        print("Nothing to analyse. Give a message/URL or use --file.",
              file=sys.stderr)
        print("Example: python3 phishshield.py \"Your parcel is on hold: http://bit.ly/abc\"",
              file=sys.stderr)
        return 2

    results = [analyze_input(text) for text in inputs]

    if args.json:
        if len(results) == 1:
            print(json.dumps(results[0], indent=2, ensure_ascii=False))
        else:
            print(json.dumps({"results": results}, indent=2, ensure_ascii=False))
        return 0

    for result in results:
        print(format_result(result))
        print()
    if len(results) > 1:
        print(batch_summary(results))
    return 0


if __name__ == "__main__":
    sys.exit(main())
