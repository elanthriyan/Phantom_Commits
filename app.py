#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════════════════════╗
║   CTF: Security-Focused Code Review with Justification              ║
║   3 Very Hard Challenges | Local Only | Cross-Platform              ║
╚══════════════════════════════════════════════════════════════════════╝
  Usage:  python setup_ctf.py   (once)
          python app.py
  URL:    http://localhost:5001
"""

import os
import sys
import base64
import hashlib
import hmac as hmac_lib
import html
import json
import pickle
import random
import sqlite3
import time
from datetime import datetime
from pathlib import Path

import jinja2
from flask import Flask, request, jsonify, render_template_string, redirect, url_for

# ─────────────────────────────────────────────────────────────────────────────
#  Bootstrap
# ─────────────────────────────────────────────────────────────────────────────
BASE_DIR  = Path(__file__).parent.resolve()
DB_PATH   = BASE_DIR / "ctf.db"
os.chdir(BASE_DIR)          # keep relative paths consistent

app = Flask(__name__)
app.secret_key = os.urandom(32)


# ─────────────────────────────────────────────────────────────────────────────
#  Flags — obfuscated in source, decoded only in memory at runtime.
#  No plaintext flag files are ever written to disk. Opening this source
#  file, or any file on disk, does NOT reveal a flag — flags only surface
#  through successful exploitation of each challenge's vulnerability.
# ─────────────────────────────────────────────────────────────────────────────
_OBF_KEY = b"CR_CTF_2026_K3Y"

_OBF_FLAGS = {
    1: "AAYZHBcUbklkA3tsGGdtDgIAcgcZEX1kbQIAGAIeDWYLFgYDIg==",
    2: "AAYZHBcUbUljYWIWFHEcAgYMHBUTCwJ1YXUeG3YGBgQaEQ0ZCwN9d0s=",
    3: "AAYZHBcUbEl4BmQbCAMdBhYAEGcFDXdkbX1uB38KHBoSAhcZC2BlYWIi",
}


def _deobfuscate(b64_str: str, key: bytes) -> str:
    raw = base64.b64decode(b64_str)
    return bytes(b ^ key[i % len(key)] for i, b in enumerate(raw)).decode()


FLAG_1 = _deobfuscate(_OBF_FLAGS[1], _OBF_KEY)
FLAG_2 = _deobfuscate(_OBF_FLAGS[2], _OBF_KEY)
FLAG_3 = _deobfuscate(_OBF_FLAGS[3], _OBF_KEY)
CORRECT_FLAGS = {1: FLAG_1, 2: FLAG_2, 3: FLAG_3}

# ─────────────────────────────────────────────────────────────────────────────
#  Database
# ─────────────────────────────────────────────────────────────────────────────
def get_db():
    db = sqlite3.connect(str(DB_PATH))
    db.row_factory = sqlite3.Row
    return db

def init_db():
    with get_db() as db:
        db.executescript("""
            CREATE TABLE IF NOT EXISTS submissions (
                id           INTEGER PRIMARY KEY AUTOINCREMENT,
                team_name    TEXT    NOT NULL,
                challenge    INTEGER NOT NULL,
                flag_submitted TEXT,
                justification  TEXT,
                correct      INTEGER DEFAULT 0,
                submitted_at DATETIME DEFAULT CURRENT_TIMESTAMP
            );
            CREATE TABLE IF NOT EXISTS solves (
                team_name    TEXT    NOT NULL,
                challenge    INTEGER NOT NULL,
                solved_at    DATETIME DEFAULT CURRENT_TIMESTAMP,
                PRIMARY KEY (team_name, challenge)
            );
        """)

# ─────────────────────────────────────────────────────────────────────────────
#  HTML base template
# ─────────────────────────────────────────────────────────────────────────────
CSS = """
:root{--bg:#0d1117;--sf:#161b22;--b2:#21262d;--border:#30363d;
  --tx:#c9d1d9;--mu:#8b949e;--green:#3fb950;--red:#f85149;
  --yellow:#e3b341;--blue:#388bfd;--purple:#bc8cff;--cyan:#39d353;}
*{margin:0;padding:0;box-sizing:border-box;}
body{background:var(--bg);color:var(--tx);font-family:'Consolas','Courier New',monospace;min-height:100vh;}
a{color:var(--blue);text-decoration:none;}a:hover{text-decoration:underline;}
nav{background:var(--sf);border-bottom:1px solid var(--border);
  padding:12px 32px;display:flex;align-items:center;gap:28px;position:sticky;top:0;z-index:100;}
.logo{color:var(--green);font-size:1rem;font-weight:700;letter-spacing:2px;flex-shrink:0;}
nav a{color:var(--mu);font-size:.85rem;transition:color .2s;}
nav a:hover{color:var(--tx);text-decoration:none;}
.container{max-width:1080px;margin:0 auto;padding:40px 24px;}
.card{background:var(--sf);border:1px solid var(--border);border-radius:8px;padding:24px;margin-bottom:20px;}
h1{font-size:1.6rem;margin-bottom:8px;}
h2{font-size:1.15rem;margin-bottom:12px;color:var(--tx);}
h3{font-size:.8rem;color:var(--mu);text-transform:uppercase;letter-spacing:1.5px;margin-bottom:12px;}
p{color:var(--mu);line-height:1.75;margin-bottom:12px;}
code{background:#010409;border:1px solid var(--border);border-radius:4px;
  padding:2px 7px;font-size:.82rem;color:#e6edf3;font-family:inherit;}
pre{background:#010409;border:1px solid var(--border);border-radius:6px;
  padding:18px;font-size:.78rem;overflow-x:auto;line-height:1.65;color:#e6edf3;
  font-family:'Consolas','Courier New',monospace;}
.comment{color:#6e7681;font-style:italic;}
.kw{color:#ff7b72;}
.fn{color:#d2a8ff;}
.st{color:#a5d6ff;}
.num{color:#79c0ff;}
.badge{display:inline-block;padding:3px 10px;border-radius:12px;font-size:.72rem;font-weight:700;letter-spacing:.6px;}
.b-hard{background:#3d1212;color:#ff7b72;border:1px solid #6b2424;}
.b-solved{background:#0f2e18;color:var(--green);border:1px solid #1f5c31;}
.b-open{background:#2b2118;color:var(--yellow);border:1px solid #5c4218;}
.b-pts{background:#1b1f36;color:var(--blue);border:1px solid #3356a0;}
.grid3{display:grid;grid-template-columns:repeat(3,1fr);gap:20px;}
.grid2{display:grid;grid-template-columns:1fr 1fr;gap:20px;}
.ep{background:#010409;border:1px solid var(--border);border-radius:6px;
  padding:10px 14px;margin:6px 0;font-size:.83rem;}
.m-post{color:var(--yellow);font-weight:700;margin-right:8px;}
.m-get{color:var(--green);font-weight:700;margin-right:8px;}
.path{color:var(--blue);}
label{display:block;color:var(--mu);font-size:.82rem;margin-bottom:5px;}
input,textarea,select{background:#010409;border:1px solid var(--border);color:var(--tx);
  padding:10px 12px;border-radius:6px;font-family:inherit;font-size:.88rem;
  width:100%;outline:none;transition:border .2s;}
input:focus,textarea:focus{border-color:var(--blue);}
textarea{min-height:130px;resize:vertical;}
button,.btn{background:var(--green);color:#000;border:none;padding:10px 22px;
  border-radius:6px;font-family:inherit;font-size:.9rem;font-weight:700;
  cursor:pointer;letter-spacing:.5px;transition:opacity .2s;}
button:hover,.btn:hover{opacity:.82;}
.btn-sec{background:var(--sf);color:var(--tx);border:1px solid var(--border);}
.alert{padding:12px 16px;border-radius:6px;margin:12px 0;font-size:.88rem;}
.al-ok{background:#0f2e18;border:1px solid #1f5c31;color:var(--green);}
.al-err{background:#2d1212;border:1px solid #6b2424;color:var(--red);}
.al-info{background:#0d1f36;border:1px solid #1b3a6b;color:var(--blue);}
table{width:100%;border-collapse:collapse;}
th{text-align:left;padding:10px 14px;border-bottom:1px solid var(--border);
  color:var(--mu);font-size:.75rem;text-transform:uppercase;letter-spacing:1px;}
td{padding:10px 14px;border-bottom:1px solid var(--b2);font-size:.88rem;}
tr:last-child td{border-bottom:none;}
.mono{font-family:inherit;letter-spacing:.5px;}
.dim{color:var(--mu);}
.red{color:var(--red);}
.green{color:var(--green);}
.yellow{color:var(--yellow);}
.purple{color:var(--purple);}
.cyan{color:var(--cyan);}
.big{font-size:2.2rem;font-weight:700;}
.sep{border:none;border-top:1px solid var(--border);margin:20px 0;}
.tag{display:inline-block;background:var(--b2);border:1px solid var(--border);
  border-radius:4px;padding:1px 8px;font-size:.75rem;color:var(--mu);margin:2px;}
@media(max-width:760px){.grid3,.grid2{grid-template-columns:1fr;}}
"""

def page(title: str, body: str) -> str:
    return render_template_string("""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{{ title }} — Code Review CTF</title>
<style>{{ css }}</style>
</head>
<body>
<nav>
  <span class="logo">&#x2694; CODE REVIEW CTF</span>
  <a href="/">Challenges</a>
  <a href="/leaderboard">Leaderboard</a>
  <a href="/submit">Submit Flag</a>
</nav>
{{ body|safe }}
</body>
</html>""", title=title, body=body, css=CSS)


# ═════════════════════════════════════════════════════════════════════════════
#  CHALLENGE 1 — "Temporal Blindness"
#  Vulnerability: Token validator checks only checksum; timestamp (ts) is
#  attacker-supplied, so PRNG-seed validation is never actually enforced.
# ═════════════════════════════════════════════════════════════════════════════

C1_CODE = """\
import random, time

# ─── review_auth.py — Code Review Portal Authentication ───────────────────

def generate_review_token(username: str) -> str:
    \"\"\"
    Generate a time-scoped authentication token for the review portal.
    Format:  username | unix_ts | seg0-seg1-seg2-seg3 | checksum
    \"\"\"
    ts = int(time.time())
    random.seed(ts)                                    # Seed with current time
    segments = [random.randint(0, 0xFFFF) for _ in range(4)]
    checksum  = (sum(segments) + ts) & 0xFF            # ts folded into checksum
    return f"{username}|{ts}|{'-'.join(f'{s:04x}' for s in segments)}|{checksum:02x}"


def validate_token(token: str, expected_user: str) -> bool:
    \"\"\"
    Validate an authentication token.
    Checks: correct user | token freshness (±60 s) | checksum integrity
    \"\"\"
    try:
        parts = token.split("|")
        if len(parts) != 4:
            return False

        username, ts_str, segs_str, chk_str = parts
        if username != expected_user:
            return False                               # Wrong user

        ts = int(ts_str)
        if abs(int(time.time()) - ts) > 60:
            return False                               # Stale token

        segs = [int(s, 16) for s in segs_str.split("-")]
        if len(segs) != 4:
            return False

        expected_chk = (sum(segs) + ts) & 0xFF
        if int(chk_str, 16) != expected_chk:
            return False                               # Bad checksum

        # ── Token passes all checks ──────────────────────────────────────
        # REVIEWER NOTE: Does this function actually verify that `segs`
        # were produced by our PRNG at time `ts`?  Read carefully.
        return True

    except (ValueError, IndexError):
        return False


# Endpoint usage:
#   POST /api/c1/request-token   {"username": "alice"}      → token
#   POST /api/c1/admin-panel     {"token": "<token>"}       → flag (admin only)
#   GET  /api/c1/reviewer-status                             → server info
"""


def _c1_make_token(username: str) -> str:
    ts = int(time.time())
    random.seed(ts)
    segs = [random.randint(0, 0xFFFF) for _ in range(4)]
    chk  = (sum(segs) + ts) & 0xFF
    return f"{username}|{ts}|{'-'.join(f'{s:04x}' for s in segs)}|{chk:02x}"


def _c1_validate(token: str, expected: str) -> bool:
    try:
        parts = token.split("|")
        if len(parts) != 4:
            return False
        username, ts_str, segs_str, chk_str = parts
        if username != expected:
            return False
        ts = int(ts_str)
        if abs(int(time.time()) - ts) > 60:
            return False
        segs = [int(s, 16) for s in segs_str.split("-")]
        if len(segs) != 4:
            return False
        expected_chk = (sum(segs) + ts) & 0xFF
        return int(chk_str, 16) == expected_chk
    except (ValueError, IndexError):
        return False


@app.route("/api/c1/request-token", methods=["POST"])
def c1_request_token():
    data = request.get_json(silent=True) or {}
    username = str(data.get("username", "")).strip()
    if not username or len(username) > 48 or "|" in username:
        return jsonify({"error": "Invalid username"}), 400
    return jsonify({"token": _c1_make_token(username),
                    "note": "Tokens are valid for 60 seconds"})


@app.route("/api/c1/admin-panel", methods=["POST"])
def c1_admin_panel():
    data = request.get_json(silent=True) or {}
    token = str(data.get("token", ""))
    if _c1_validate(token, "admin"):
        return jsonify({"status": "ACCESS GRANTED",
                        "flag": FLAG_1,
                        "message": "Welcome, Code Review Admin."})
    return jsonify({"status": "ACCESS DENIED",
                    "error": "Invalid or expired admin token"}), 403


@app.route("/api/c1/reviewer-status")
def c1_status():
    return jsonify({"active_reviewers": 3,
                    "server_time": int(time.time()),
                    "token_lifetime_secs": 60})


# ═════════════════════════════════════════════════════════════════════════════
#  CHALLENGE 2 — "Phantom Patch"
#  Vulnerability: The "XSS sanitiser" strips < > & only.  Jinja2 delimiters
#  {{ }} pass through unchanged, so reviewer_name is injected into the
#  template STRING (not as a variable) — enabling Server-Side Template
#  Injection even with autoescape enabled.
# ═════════════════════════════════════════════════════════════════════════════

C2_CODE = """\
import html as html_module, jinja2

# ─── review_renderer.py — Annotation HTML Report Generator ────────────────

def _sanitise(name: str) -> str:
    \"\"\"
    Prevent XSS by stripping dangerous HTML characters from reviewer names.
    Quotes are allowed — they appear in real names (O'Brien, "The Doctor").
    \"\"\"
    name = name.replace('&', '&amp;')
    name = name.replace('<', '&lt;')
    name = name.replace('>', '&gt;')
    return name                    # { } ' " . _ [ ] ( ) are untouched ←


class ReviewAnnotationRenderer:
    \"\"\"
    Renders code-review annotations into signed HTML report cards.
    Uses Jinja2 with autoescape=True for XSS safety.
    \"\"\"

    def __init__(self):
        self.env = jinja2.Environment(
            autoescape=jinja2.select_autoescape(['html', 'xml'])
        )
        self._cache: dict = {}   # reviewer_id → compiled Template

    def register_reviewer(self, reviewer_id: str, reviewer_name: str) -> None:
        \"\"\"
        Pre-compile a personalised template badge for this reviewer.
        reviewer_name has already been sanitised for XSS — safe to embed.
        \"\"\"
        safe_name = _sanitise(reviewer_name)   # 'XSS-safe'... is it?

        template_src = (
            "<div class='review-card'>"
            f"  <span class='badge'>{safe_name}</span>"   # ← f-string injection
            "  <span class='comment'>{{ comment | e }}</span>"
            "  <span class='sev'>{{ severity | e }}</span>"
            "</div>"
        )
        # Compile once, cache for reuse
        self._cache[reviewer_id] = self.env.from_string(template_src)

    def render(self, reviewer_id: str, comment: str, severity: str) -> str:
        \"\"\"Render a cached reviewer template with the given annotation data.\"\"\"
        tmpl = self._cache.get(reviewer_id)
        if tmpl is None:
            return "<div class='review-card'>Unknown reviewer</div>"
        return tmpl.render(comment=comment, severity=severity)


# ANALYSIS PROMPT:
#   The developer patched the original XSS bug and closed the ticket.
#   They believe autoescape=True + _sanitise() makes the code secure.
#
#   Question: Which characters must appear in a payload to achieve SSTI,
#   and does _sanitise() escape any of them? Once you have code execution
#   inside the Flask process, what data is reachable in that process's
#   memory / module namespace?
#
# Endpoints:
#   POST /api/c2/register-reviewer  {"reviewer_id":"r1","reviewer_name":"..."}
#   POST /api/c2/annotate           {"reviewer_id":"r1","comment":"...","severity":"low"}
"""

# Server-side state for C2
_c2_cache: dict = {}

def _c2_sanitise(name: str) -> str:
    name = name.replace('&', '&amp;')
    name = name.replace('<', '&lt;')
    name = name.replace('>', '&gt;')
    return name

_c2_jinja_env = jinja2.Environment(
    autoescape=jinja2.select_autoescape(['html', 'xml'])
)


def _c2_register(reviewer_id: str, reviewer_name: str) -> None:
    safe_name = _c2_sanitise(reviewer_name)
    template_src = (
        "<div class='review-card'>"
        f"  <span class='badge'>{safe_name}</span>"          # BUG: f-string
        "  <span class='comment'>{{ comment | e }}</span>"
        "  <span class='sev'>{{ severity | e }}</span>"
        "</div>"
    )
    _c2_cache[reviewer_id] = _c2_jinja_env.from_string(template_src)


def _c2_render(reviewer_id: str, comment: str, severity: str):
    tmpl = _c2_cache.get(reviewer_id)
    if tmpl is None:
        return None
    return tmpl.render(comment=comment, severity=severity)


@app.route("/api/c2/register-reviewer", methods=["POST"])
def c2_register():
    data = request.get_json(silent=True) or {}
    rid  = str(data.get("reviewer_id",   "")).strip()
    name = str(data.get("reviewer_name", "")).strip()
    if not rid or not name:
        return jsonify({"error": "reviewer_id and reviewer_name required"}), 400
    if len(name) > 512:
        return jsonify({"error": "Name too long"}), 400
    # "Security" filter — blocks obvious XSS, misses SSTI
    blocked = ["<script", "javascript:", "onerror=", "onload="]
    if any(b in name.lower() for b in blocked):
        return jsonify({"error": "Blocked pattern in reviewer name"}), 400
    _c2_register(rid, name)
    return jsonify({"status": "registered", "reviewer_id": rid})


@app.route("/api/c2/annotate", methods=["POST"])
def c2_annotate():
    data     = request.get_json(silent=True) or {}
    rid      = str(data.get("reviewer_id", ""))
    comment  = str(data.get("comment",     ""))
    severity = str(data.get("severity",    "low"))
    result   = _c2_render(rid, comment, severity)
    if result is None:
        return jsonify({"error": "Unknown reviewer_id — register first"}), 404
    return jsonify({"rendered": result})


# ═════════════════════════════════════════════════════════════════════════════
#  CHALLENGE 3 — "Trust the Process"
#  Vulnerability 1: HMAC secret is derived from a hardcoded constant visible
#                   in the source — any code reviewer can compute it.
#  Vulnerability 2: pickle.loads() on HMAC-verified data → arbitrary RCE.
#  Combined: attacker computes secret, signs malicious pickle, gets RCE.
# ═════════════════════════════════════════════════════════════════════════════

C3_CODE = """\
import pickle, hmac, hashlib, base64

# ─── review_snapshot.py — Save / Restore In-Progress Reviews ──────────────

# Derived from an internal constant — "sufficiently random-looking" for devs
# who haven't considered that reviewers have READ ACCESS to this file.
_SNAP_SECRET = hashlib.md5(b"codereviewer_v1").hexdigest()


class ReviewSnapshot:
    \"\"\"
    Persist and restore in-progress code-review sessions.
    Snapshots are HMAC-SHA256 signed to prevent tampering.
    \"\"\"

    @staticmethod
    def save(state: dict) -> str:
        \"\"\"Pickle and sign the review state for later restoration.\"\"\"
        payload = pickle.dumps(state)
        sig     = hmac.new(
            _SNAP_SECRET.encode(), payload, hashlib.sha256
        ).hexdigest()
        blob = sig + ":" + base64.b64encode(payload).decode()
        return base64.b64encode(blob.encode()).decode()

    @staticmethod
    def restore(snapshot_b64: str):
        \"\"\"
        Restore a snapshot after verifying its HMAC signature.
        The signature check prevents tampering — so deserialisation is safe.
        \"\"\"
        try:
            blob              = base64.b64decode(snapshot_b64).decode()
            sig, payload_b64  = blob.split(":", 1)
            payload           = base64.b64decode(payload_b64)

            expected = hmac.new(
                _SNAP_SECRET.encode(), payload, hashlib.sha256
            ).hexdigest()

            if not hmac.compare_digest(sig, expected):
                raise ValueError("Signature mismatch — snapshot rejected")

            # Signature verified ✓ — safe to deserialise ... right?
            return pickle.loads(payload)                   # ← RCE if secret known

        except Exception as e:
            return {"error": str(e)}


# ANALYSIS QUESTIONS for reviewers:
#   1. Where is _SNAP_SECRET defined, and what is its actual value?
#   2. Does HMAC verification prevent malicious pickle payloads
#      if the secret key is derivable from source code?
#   3. What primitives does Python's pickle protocol expose to an
#      attacker who controls the serialised byte stream? What data
#      is reachable in the running process once you have one?
#
# Endpoints:
#   POST /api/c3/save-snapshot    {"state": {"file":"app.py","line":42}}
#   POST /api/c3/restore-snapshot {"snapshot": "<base64>"}
"""

# Real secret (matches vulnerable code exactly)
_C3_SECRET = hashlib.md5(b"codereviewer_v1").hexdigest()


def _c3_save(state: dict) -> str:
    payload = pickle.dumps(state)
    sig     = hmac_lib.new(_C3_SECRET.encode(), payload, hashlib.sha256).hexdigest()
    blob    = sig + ":" + base64.b64encode(payload).decode()
    return base64.b64encode(blob.encode()).decode()


def _c3_restore(snap_b64: str):
    blob             = base64.b64decode(snap_b64).decode()
    sig, payload_b64 = blob.split(":", 1)
    payload          = base64.b64decode(payload_b64)
    expected = hmac_lib.new(_C3_SECRET.encode(), payload, hashlib.sha256).hexdigest()
    if not hmac_lib.compare_digest(sig, expected):
        raise ValueError("Signature mismatch — snapshot rejected")
    return pickle.loads(payload)


@app.route("/api/c3/save-snapshot", methods=["POST"])
def c3_save():
    data  = request.get_json(silent=True) or {}
    state = data.get("state", {})
    if not isinstance(state, dict):
        return jsonify({"error": "state must be a JSON object"}), 400
    return jsonify({"snapshot": _c3_save(state)})


@app.route("/api/c3/restore-snapshot", methods=["POST"])
def c3_restore():
    data = request.get_json(silent=True) or {}
    snap = str(data.get("snapshot", ""))
    if not snap:
        return jsonify({"error": "snapshot required"}), 400
    try:
        result = _c3_restore(snap)
        if isinstance(result, dict):
            return jsonify({"status": "restored", "data": result})
        return jsonify({"status": "restored", "data": str(result)})
    except Exception as e:
        return jsonify({"error": str(e)}), 400


# ─────────────────────────────────────────────────────────────────────────────
#  Submission + Leaderboard API
# ─────────────────────────────────────────────────────────────────────────────

JUSTIFICATION_KEYWORDS = {
    1: ["prng", "random", "seed", "timestamp", "checksum", "forge", "attacker"],
    2: ["ssti", "template injection", "jinja", "f-string", "sanitise", "sanitize", "renderer"],
    3: ["pickle", "deserialization", "deserialization", "hmac", "secret", "hardcode", "rce"],
}


def _check_justification(challenge: int, text: str) -> bool:
    text_lower = text.lower()
    keywords   = JUSTIFICATION_KEYWORDS.get(challenge, [])
    hits       = sum(1 for kw in keywords if kw in text_lower)
    return len(text) >= 80 and hits >= 2


@app.route("/api/submit", methods=["POST"])
def api_submit():
    data          = request.get_json(silent=True) or {}
    team          = str(data.get("team_name",    "")).strip()
    challenge     = data.get("challenge")
    flag          = str(data.get("flag",          "")).strip()
    justification = str(data.get("justification", "")).strip()

    if not team or challenge not in [1, 2, 3] or not flag or not justification:
        return jsonify({"error": "team_name, challenge (1-3), flag, justification all required"}), 400
    if len(justification) < 80:
        return jsonify({"error": "Justification too short — explain the vulnerability properly (≥80 chars)"}), 400

    correct      = flag == CORRECT_FLAGS.get(challenge)
    just_quality = _check_justification(challenge, justification)

    with get_db() as db:
        existing = db.execute(
            "SELECT 1 FROM solves WHERE team_name=? AND challenge=?", (team, challenge)
        ).fetchone()

        if existing:
            return jsonify({"status": "already_solved",
                            "message": f"Challenge {challenge} already solved!"})

        db.execute(
            "INSERT INTO submissions (team_name,challenge,flag_submitted,justification,correct) VALUES(?,?,?,?,?)",
            (team, challenge, flag, justification, 1 if correct else 0),
        )
        if correct:
            db.execute(
                "INSERT OR IGNORE INTO solves (team_name,challenge) VALUES(?,?)",
                (team, challenge),
            )

    if correct and just_quality:
        return jsonify({"status": "correct",
                        "message": f"🎉 Correct flag + quality justification! Challenge {challenge} solved."})
    elif correct:
        return jsonify({"status": "correct_flag",
                        "message": f"✅ Flag accepted. Instructor will review your justification for full credit."})
    else:
        return jsonify({"status": "incorrect",
                        "message": "Wrong flag. Keep reviewing the code."})


@app.route("/api/leaderboard")
def api_leaderboard():
    with get_db() as db:
        rows = db.execute("""
            SELECT team_name, COUNT(*) AS solves,
                   GROUP_CONCAT(challenge ORDER BY solved_at) AS challenges,
                   MIN(solved_at) AS first_solve
            FROM solves
            GROUP BY team_name
            ORDER BY solves DESC, first_solve ASC
        """).fetchall()
        return jsonify([dict(r) for r in rows])


@app.route("/api/code/<int:n>")
def api_code(n):
    codes = {1: C1_CODE, 2: C2_CODE, 3: C3_CODE}
    return jsonify({"code": codes.get(n, "Not found")})


# ─────────────────────────────────────────────────────────────────────────────
#  Web UI Routes
# ─────────────────────────────────────────────────────────────────────────────

CHALLENGE_META = {
    1: {
        "title":       "Temporal Blindness",
        "subtitle":    "Authentication Token Forgery",
        "tags":        ["Cryptography", "Logic Flaw", "Token Forgery"],
        "points":      400,
        "description": (
            "The Code Review Portal recently deployed a new reviewer authentication system. "
            "You've been assigned to audit <code>review_auth.py</code> before it goes to production.<br><br>"
            "A senior dev insists tokens are secure: <em>\"We seed with the current timestamp and fold it "
            "into the checksum — it's tamper-proof.\"</em><br><br>"
            "Your job: read the validation logic carefully, identify the flaw, forge a valid "
            "<code>admin</code> token <em>without</em> knowing the PRNG seed, access the admin panel, "
            "and write a justification explaining the exact vulnerability and how to fix it."
        ),
        "endpoints": [
            ("POST", "/api/c1/request-token",    '{"username": "yourname"}'),
            ("POST", "/api/c1/admin-panel",       '{"token": "<forged_token>"}'),
            ("GET",  "/api/c1/reviewer-status",   ""),
        ],
        "hints": [
            "What fields in the token format are supplied by the SERVER vs. the CLIENT?",
            "The checksum is verified — but what is the checksum actually proving?",
            "Can you produce a valid checksum for arbitrary segment values?",
        ],
    },
    2: {
        "title":       "Phantom Patch",
        "subtitle":    "Second-Order Server-Side Template Injection",
        "tags":        ["SSTI", "Jinja2", "Injection"],
        "points":      450,
        "description": (
            "A junior developer patched an XSS bug in the annotation renderer and closed the ticket. "
            "Their commit message: <em>\"Fixed XSS — added sanitiser + autoescape=True. All clear.\"</em><br><br>"
            "Management is satisfied. The security ticket is closed.<br><br>"
            "Your job: review <code>review_renderer.py</code>, show that the patch is inadequate, "
            "achieve code execution via template injection, retrieve the flag from the running "
            "application's process memory, and write a justification detailing <em>why</em> the "
            "developer's assumptions were wrong."
        ),
        "endpoints": [
            ("POST", "/api/c2/register-reviewer", '{"reviewer_id":"r1","reviewer_name":"<payload>"}'),
            ("POST", "/api/c2/annotate",          '{"reviewer_id":"r1","comment":"test","severity":"low"}'),
        ],
        "hints": [
            "List every character escaped by the _sanitise() function. What's NOT on that list?",
            "The reviewer name ends up in the Jinja2 template as a Python f-string, not as a template variable.",
            "autoescape prevents XSS in OUTPUT — it doesn't prevent SSTI in the TEMPLATE ITSELF.",
        ],
    },
    3: {
        "title":       "Trust the Process",
        "subtitle":    "Insecure Deserialization via HMAC Secret Recovery",
        "tags":        ["Pickle RCE", "Crypto", "Deserialization"],
        "points":      500,
        "description": (
            "The team built a snapshot system so reviewers can save and resume long reviews. "
            "The tech lead says: <em>\"We HMAC-sign every snapshot with SHA-256. "
            "Without the key, an attacker can't forge a payload.\"</em><br><br>"
            "You have read access to the source code — just like any code reviewer would.<br><br>"
            "Your job: audit <code>review_snapshot.py</code>, recover the HMAC secret from the code, "
            "craft a malicious serialised payload that retrieves the flag from the running application's "
            "memory when restored, sign it with the recovered secret, and submit a justification covering "
            "both vulnerabilities and their combined impact."
        ),
        "endpoints": [
            ("POST", "/api/c3/save-snapshot",    '{"state": {"file":"app.py","line":1}}'),
            ("POST", "/api/c3/restore-snapshot", '{"snapshot": "<base64_blob>"}'),
        ],
        "hints": [
            "Compute _SNAP_SECRET yourself in a Python REPL. What is it?",
            "Python's pickle protocol calls __reduce__ during deserialisation. What can __reduce__ return?",
            "The HMAC check prevents tampering ONLY if the secret is secret.",
        ],
    },
}


@app.route("/")
def index():
    with get_db() as db:
        solved_rows = db.execute("SELECT DISTINCT challenge FROM solves").fetchall()
    solved = {r["challenge"] for r in solved_rows}

    cards = ""
    for n, m in CHALLENGE_META.items():
        status_badge = (
            '<span class="badge b-solved">✓ SOLVED</span>'
            if n in solved else
            '<span class="badge b-open">OPEN</span>'
        )
        tags = "".join(f'<span class="tag">{t}</span>' for t in m["tags"])
        cards += f"""
        <div class="card" style="border-left:3px solid {'#3fb950' if n in solved else '#bc8cff'}">
          <div style="display:flex;align-items:flex-start;justify-content:space-between;gap:16px">
            <div>
              <div style="display:flex;align-items:center;gap:10px;margin-bottom:8px">
                <span class="big purple">0{n}</span>
                <div>
                  <div style="font-size:1.1rem;font-weight:700">{m['title']}</div>
                  <div class="dim" style="font-size:.82rem">{m['subtitle']}</div>
                </div>
              </div>
              <div style="margin-bottom:10px">{tags}</div>
              <p style="font-size:.85rem">{m['description'][:160]}…</p>
            </div>
            <div style="flex-shrink:0;text-align:right">
              {status_badge}<br>
              <span class="badge b-hard" style="margin-top:6px">VERY HARD</span><br>
              <span class="badge b-pts" style="margin-top:6px">{m['points']} pts</span>
            </div>
          </div>
          <a href="/challenge/{n}" class="btn btn-sec" style="display:inline-block;margin-top:12px;font-size:.82rem">
            View Challenge →
          </a>
        </div>"""

    body = f"""<div class="container">
  <div style="margin-bottom:32px">
    <h1>&#x26A1; Security-Focused Code Review CTF</h1>
    <p>Three very hard challenges built around a single theme: <strong>reading vulnerable code,
    understanding why it fails, exploiting it, and justifying your findings.</strong>
    Each challenge ships the actual vulnerable module source. No guessing — read, reason, exploit.</p>
    <div style="display:flex;gap:10px;flex-wrap:wrap;margin-top:16px">
      <span class="badge b-hard">3 Challenges</span>
      <span class="badge b-pts">1350 pts total</span>
      <span class="badge b-open">Local-Only</span>
      <span class="badge" style="background:#1b2a1b;color:#3fb950;border:1px solid #2d5a2d">Cross-Platform</span>
    </div>
  </div>
  {cards}
  <div class="card" style="background:#010409">
    <h3>How to Submit</h3>
    <p>Exploit the challenge endpoint to retrieve the flag, then visit
    <a href="/submit">Submit Flag</a> and include a written justification
    (≥80 chars) covering: vulnerability class, root cause, impact, and remediation.</p>
    <p>Flags format: <code>CTF_CRn{{...}}</code> where n = challenge number.</p>
  </div>
</div>"""
    return page("Challenges", body)


@app.route("/challenge/<int:n>")
def challenge_view(n: int):
    if n not in CHALLENGE_META:
        return redirect("/")
    m = CHALLENGE_META[n]
    codes = {1: C1_CODE, 2: C2_CODE, 3: C3_CODE}

    tags = "".join(f'<span class="tag">{t}</span>' for t in m["tags"])

    endpoint_rows = ""
    for method, path, body in m["endpoints"]:
        cls = "m-post" if method == "POST" else "m-get"
        sample = f"<br><span class='dim' style='font-size:.75rem;padding-left:16px'>{body}</span>" if body else ""
        endpoint_rows += f"""
        <div class="ep">
          <span class="{cls}">{method}</span><span class="path">{path}</span>{sample}
        </div>"""

    hints_html = "".join(
        f'<li style="margin:6px 0;color:var(--mu);font-size:.85rem">&#128161; {h}</li>'
        for h in m["hints"]
    )

    # Syntax-highlight the vulnerable code (simple but effective)
    raw_code = codes[n]

    body = f"""<div class="container">
  <div style="margin-bottom:16px">
    <a href="/" class="dim" style="font-size:.82rem">← Back to Challenges</a>
  </div>

  <div style="display:flex;align-items:center;gap:14px;margin-bottom:20px">
    <span class="big purple">0{n}</span>
    <div>
      <h1>{m['title']}</h1>
      <div class="dim">{m['subtitle']}</div>
      <div style="margin-top:6px">{tags}
        <span class="badge b-hard" style="margin-left:4px">VERY HARD</span>
        <span class="badge b-pts" style="margin-left:4px">{m['points']} pts</span>
      </div>
    </div>
  </div>

  <div class="grid2">
    <div class="card">
      <h3>Mission Brief</h3>
      <p style="font-size:.88rem">{m['description']}</p>
      <hr class="sep">
      <h3>API Endpoints</h3>
      {endpoint_rows}
      <hr class="sep">
      <h3>Hints</h3>
      <ul style="padding-left:0;list-style:none">
        {hints_html}
      </ul>
    </div>

    <div>
      <div class="card" style="padding:0;overflow:hidden">
        <div style="background:var(--b2);padding:10px 16px;border-bottom:1px solid var(--border);
                    display:flex;align-items:center;justify-content:space-between">
          <span style="font-size:.82rem;color:var(--mu)">&#x1F4C4; Vulnerable Source</span>
          <span class="badge b-hard">REVIEW THIS</span>
        </div>
        <pre style="border:none;border-radius:0;max-height:560px;overflow-y:auto">{html.escape(raw_code)}</pre>
      </div>
    </div>
  </div>

  <div class="card" style="margin-top:0">
    <h3>Submit Your Flag</h3>
    <p style="font-size:.85rem">Found the flag? Submit it below along with your written justification.</p>
    <a href="/submit?challenge={n}" class="btn" style="display:inline-block">Submit Flag for Challenge {n} →</a>
  </div>
</div>"""
    return page(f"Challenge {n} — {m['title']}", body)


@app.route("/leaderboard")
def leaderboard():
    with get_db() as db:
        teams = db.execute("""
            SELECT team_name, COUNT(*) AS solves,
                   MIN(solved_at) AS first_solve
            FROM solves
            GROUP BY team_name
            ORDER BY solves DESC, first_solve ASC
        """).fetchall()

        recent = db.execute("""
            SELECT s.team_name, s.challenge, s.solved_at
            FROM solves s
            ORDER BY s.solved_at DESC
            LIMIT 10
        """).fetchall()

    medal = ["🥇", "🥈", "🥉"]
    rows  = ""
    for i, t in enumerate(teams):
        solves   = t["solves"]
        stars    = "★" * solves + "☆" * (3 - solves)
        m_icon   = medal[i] if i < 3 else f"{i+1}."
        rows    += f"""<tr>
          <td>{m_icon}</td>
          <td><strong>{html.escape(t['team_name'])}</strong></td>
          <td class="green">{stars}</td>
          <td class="dim">{t['first_solve'] or '—'}</td>
        </tr>"""

    if not rows:
        rows = "<tr><td colspan='4' class='dim' style='text-align:center;padding:32px'>No solves yet. Be the first!</td></tr>"

    recent_html = ""
    for r in recent:
        recent_html += f"""<div style="padding:8px 0;border-bottom:1px solid var(--b2);font-size:.84rem">
          <span class="green">✓</span>&nbsp;
          <strong>{html.escape(r['team_name'])}</strong>
          solved <span class="purple">Challenge {r['challenge']}</span>
          <span class="dim" style="float:right">{r['solved_at']}</span>
        </div>"""
    if not recent_html:
        recent_html = '<div class="dim" style="padding:16px 0;font-size:.85rem">No activity yet.</div>'

    body = f"""<div class="container">
  <h1 style="margin-bottom:24px">&#x1F3C6; Leaderboard</h1>
  <div class="grid2">
    <div class="card">
      <h3>Rankings</h3>
      <table>
        <thead><tr>
          <th>#</th><th>Team</th><th>Solves</th><th>First Solve</th>
        </tr></thead>
        <tbody>{rows}</tbody>
      </table>
    </div>
    <div class="card">
      <h3>Recent Activity</h3>
      {recent_html}
    </div>
  </div>
</div>"""
    return page("Leaderboard", body)


@app.route("/submit", methods=["GET", "POST"])
def submit_page():
    msg     = ""
    default = request.args.get("challenge", "1")

    if request.method == "POST":
        team          = request.form.get("team_name", "").strip()
        challenge     = int(request.form.get("challenge", 0))
        flag          = request.form.get("flag", "").strip()
        justification = request.form.get("justification", "").strip()

        import requests as req_lib
        r   = req_lib.post(
            f"http://localhost:{_PORT}/api/submit",
            json={"team_name": team, "challenge": challenge,
                  "flag": flag, "justification": justification},
        )
        res = r.json()
        status = res.get("status", "")
        text   = html.escape(res.get("message", res.get("error", "Unknown error")))
        if "correct" in status:
            msg = f'<div class="alert al-ok">&#x2705; {text}</div>'
        elif status == "already_solved":
            msg = f'<div class="alert al-info">&#x2139;&#xfe0f; {text}</div>'
        else:
            msg = f'<div class="alert al-err">&#x274C; {text}</div>'

    body = f"""<div class="container" style="max-width:680px">
  <h1 style="margin-bottom:8px">Submit Flag</h1>
  <p style="margin-bottom:24px">Include a written justification — the flag alone is not enough for full credit.</p>
  {msg}
  <div class="card">
    <form method="POST" action="/submit">
      <div>
        <label>Team Name</label>
        <input name="team_name" placeholder="e.g. Team Alpha" required>
      </div>
      <div>
        <label>Challenge</label>
        <select name="challenge">
          <option value="1" {'selected' if default=='1' else ''}>Challenge 1 — Temporal Blindness</option>
          <option value="2" {'selected' if default=='2' else ''}>Challenge 2 — Phantom Patch</option>
          <option value="3" {'selected' if default=='3' else ''}>Challenge 3 — Trust the Process</option>
        </select>
      </div>
      <div>
        <label>Flag <span class="dim">(format: CTF_CRn{{...}})</span></label>
        <input name="flag" class="mono" placeholder="CTF_CR1{{...}}" required>
      </div>
      <div>
        <label>Justification <span class="dim">(min 80 chars — vulnerability, root cause, impact, fix)</span></label>
        <textarea name="justification"
          placeholder="Describe: (1) the exact vulnerability, (2) why the existing code fails, (3) impact / what an attacker gains, (4) how to remediate."
          required></textarea>
      </div>
      <button type="submit">Submit →</button>
    </form>
  </div>
</div>"""
    return page("Submit Flag", body)


# ─────────────────────────────────────────────────────────────────────────────
#  Startup
# ─────────────────────────────────────────────────────────────────────────────
_PORT = 5001

if __name__ == "__main__":
    if not DB_PATH.exists():
        print("[!] DB not found — running init_db(). Run setup_ctf.py for proper flag generation.")
        init_db()
    else:
        init_db()  # idempotent — creates tables only if missing

    print("=" * 60)
    print("  CODE REVIEW CTF — starting on http://localhost:5001")
    print("=" * 60)
    app.run(host="0.0.0.0", port=_PORT, debug=False)
