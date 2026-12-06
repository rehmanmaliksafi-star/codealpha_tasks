# Demo Script — Task 2: MedVault_Privacy_Guard (30–45 seconds)

**Format:** screen recording of the terminal + voice-over narration.
Record in one take, at a calm pace. Total target: ~40 seconds.

## 0:00–0:05 — Hook (show the problem)

**On screen:** open `sample_log.txt` (a fake app log).
**Say:** "Apps and hospitals write logs all day — and one careless line
can leak a password, an API key, or a patient's CNIC. I built MedVault
to find those leaks before attackers do."

## 0:05–0:18 — Run the log scan

**On screen:** in the terminal, type and run:

```bash
python3 medvault.py --file sample_log.txt
```

Scroll through the findings table as it prints.
**Say:** "I scan a log file and MedVault lists every leak — line number,
type, and severity. Notice the secrets are masked — it never prints a
real password or key, only the first and last two characters."

## 0:18–0:30 — Check a password

**On screen:** run:

```bash
python3 medvault.py --password 'password123'
```

then:

```bash
python3 medvault.py --password 'MyStr0ng!Pass'
```

**Say:** "It also checks password strength. 'password123' scores ten out
of a hundred — Very Weak. A strong password with mixed characters scores
much higher, with tips to improve."

## 0:30–0:40 — Close with the advice

**On screen:** show the "What to do next" advice section of the report.
**Say:** "Every report ends with clear fixes — rotate leaked keys, move
secrets to environment variables. Built with Python, standard library
only. Link in the comments!"

## Recording tips

- Terminal font size 14+ so text is readable on video.
- Keep the terminal window maximised; hide personal files.
- Speak slowly and clearly; you can re-record any section.
- The sample log uses only FAKE secrets — safe to show on screen.
