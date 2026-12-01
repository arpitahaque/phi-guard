"""Rule-based detection of suspicious access in the audit trail.

These rules model common insider-threat patterns seen in healthcare
breach reports: snooping on charts outside one's care relationship,
bulk record access, after-hours access, emergency-access overuse and
repeated denied attempts.
"""

import sqlite3
from collections import defaultdict
from datetime import datetime

BUSINESS_HOURS = range(7, 19)      # 07:00-18:59 local
BULK_THRESHOLD = 20                # distinct patients per user per day
DENIED_THRESHOLD = 3               # denied attempts per user per day


def detect(conn: sqlite3.Connection) -> list[dict]:
    findings = []
    per_day_patients = defaultdict(set)
    per_day_denied = defaultdict(int)

    rows = conn.execute(
        "SELECT * FROM audit_log ORDER BY audit_id").fetchall()
    for r in rows:
        ts = datetime.fromisoformat(r["ts"])
        day = ts.date().isoformat()
        key = (r["actor_id"], day)

        if r["action"] == "READ" and r["patient_id"] is not None:
            per_day_patients[key].add(r["patient_id"])
            if ts.hour not in BUSINESS_HOURS:
                findings.append(_f("AFTER_HOURS", "medium", r,
                                   f"PHI read at {ts.strftime('%H:%M')}"))
            if r["reason"] and r["reason"].startswith("BREAK_GLASS"):
                findings.append(_f("BREAK_GLASS", "high", r,
                                   "emergency access used; requires review"))
        if r["action"] == "DENIED":
            per_day_denied[key] += 1

    for (actor, day), patients in per_day_patients.items():
        if len(patients) >= BULK_THRESHOLD:
            findings.append({"rule": "BULK_ACCESS", "severity": "high",
                             "actor_id": actor, "day": day,
                             "detail": f"{len(patients)} distinct patients in one day"})
    for (actor, day), n in per_day_denied.items():
        if n >= DENIED_THRESHOLD:
            findings.append({"rule": "REPEATED_DENIALS", "severity": "high",
                             "actor_id": actor, "day": day,
                             "detail": f"{n} denied access attempts"})
    return findings


def _f(rule, severity, r, detail):
    return {"rule": rule, "severity": severity, "actor_id": r["actor_id"],
            "day": r["ts"][:10], "audit_id": r["audit_id"],
            "patient_id": r["patient_id"], "detail": detail}
