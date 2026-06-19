# ⚔ CTF: Security-Focused Code Review with Justification

> **3 Very Hard Challenges | Local-Only | Cross-Platform**

---

## Overview

Each challenge gives you the actual source code of a vulnerable module —
just like a real security code review.

Your mission for each challenge:
1. **Read** the vulnerable code carefully
2. **Identify** the security flaw
3. **Exploit** it to retrieve the flag
4. **Justify** the vulnerability in writing when submitting

---

## Setup

### Requirements
- Python 3.8 or newer
- pip

> **macOS users:** This CTF runs on port **5001**, not 5000 — macOS's
> AirPlay Receiver squats on port 5000 by default (Control Center), which
> would otherwise conflict with the app. If you ever see a `Server: AirTunes`
> header in a response, you're hitting AirPlay, not this app.

### Install dependencies

```bash
pip install flask cryptography requests
# or
pip install -r requirements.txt
```

### One-time setup (instructor runs this)

```bash
python setup_ctf.py
```

This generates random flags in `flags/` and creates the SQLite database.

### Start the server

```bash
python app.py
```

Open your browser at: **http://localhost:5001**

---

## Challenges

| # | Title | Category | Points |
|---|-------|----------|--------|
| 1 | Temporal Blindness | Auth / Logic Flaw | 400 |
| 2 | Phantom Patch | SSTI / Injection | 450 |
| 3 | Trust the Process | Insecure Deserialization | 500 |

---

## Rules

- All exploitation happens against **localhost** — your own machine
- Write exploit scripts in Python using the `requests` library
- The flag format is `CTF_CRn{...}` where n = challenge number
- **Flags are never stored as plaintext files anywhere on disk.** They exist
  only as obfuscated constants in `app.py`, decoded in memory at runtime.
  You cannot find them by opening files — you must exploit each
  vulnerability through the running application to retrieve them.
- You **must** include a written justification (≥80 chars) to earn points
- The justification must cover: vulnerability class, root cause, impact, remediation

---

## Submitting Flags

Visit http://localhost:5001/submit or use the API:

```bash
curl -s -X POST http://localhost:5001/api/submit \
  -H "Content-Type: application/json" \
  -d '{
    "team_name": "Team Alpha",
    "challenge": 1,
    "flag": "CTF_CR1{...}",
    "justification": "The validate_token function only verifies the checksum formula
but never verifies that the token segments were produced by the server PRNG.
Since ts is attacker-supplied within the token string, an attacker sets ts to
the current time, picks arbitrary segment values, computes (sum(segs)+ts)&0xFF
as the checksum, and the server accepts the forged token. Fix: use HMAC-signed
tokens with a server-side secret."
  }'
```

---

## Tips

- Use the `/api/c*/...` endpoints directly with `curl` or a Python `requests` script
- Each challenge page shows the API endpoints and hints
- Read the code comments — they often point at the vulnerability
- Think like a code reviewer: what would you flag in a pull request?

---

## Leaderboard

Visit http://localhost:5001/leaderboard to see current standings.

## Additional Notes
