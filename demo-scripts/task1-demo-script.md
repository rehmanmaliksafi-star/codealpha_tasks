# Demo Script — Task 1: PhishShield_Daily (30–45 seconds)

**Format:** screen recording of the terminal + voice-over narration.
Record in one take, at a calm pace. Total target: ~40 seconds.

## 0:00–0:05 — Hook (show the problem)

**On screen:** open `sample_messages.txt` (or show a phone-style fake bank
alert message on screen).
**Say:** "Every day we get fake bank alerts and parcel links on WhatsApp
and SMS. One click can empty your account — so I built PhishShield, a
tool that checks any suspicious message for you."

## 0:05–0:15 — Run the single check

**On screen:** in the terminal, type and run:

```bash
python3 phishshield.py "ALERT: Your HBL account will be BLOCKED! Verify now: http://hbl-secure-login.tk/verify"
```

**Say:** "I paste in a suspicious bank message, and the tool gives it a
risk score out of 100 — here it is 80, Critical — and tells me exactly
why: fake domain, plain http, and urgency words."

## 0:15–0:28 — Run the batch check

**On screen:** run:

```bash
python3 phishshield.py --file sample_messages.txt
```

Scroll through the results as they print.
**Say:** "It can also check a whole file of messages at once — scams get
flagged High or Critical, while genuine messages like a Daraz order or a
hospital appointment stay Low."

## 0:28–0:40 — Close with the advice

**On screen:** show the "What should you do?" advice section of one result.
**Say:** "Best of all, it tells ordinary people what to do next in simple
words. Built with Python, standard library only. Link in the comments —
stay safe online!"

## Recording tips

- Terminal font size 14+ so text is readable on video.
- Keep the terminal window maximised; hide personal files.
- Speak slowly and clearly; you can re-record any section.
- Optional: add captions with the risk score at the end.
