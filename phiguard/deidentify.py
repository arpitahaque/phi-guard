"""HIPAA Safe Harbor de-identification (45 CFR 164.514(b)(2)).

Removes or generalizes the 18 Safe Harbor identifiers that appear in this
schema, and scrubs common identifiers from free-text clinical notes.
Patient IDs are replaced with keyed pseudonyms (HMAC-SHA256) so records can
still be linked inside a research dataset without revealing identity.
"""

import hashlib
import hmac
import re
import sqlite3
from datetime import date

# 3-digit ZIP prefixes with population <= 20,000 must become "000".
# (Illustrative subset; a real deployment should load the current Census list.)
RESTRICTED_ZIP3 = {"036", "059", "063", "102", "203", "556", "692", "790",
                   "821", "823", "830", "831", "878", "879", "884", "890", "893"}

TEXT_PATTERNS = [
    (re.compile(r"\b\d{3}-\d{2}-\d{4}\b"), "[SSN]"),
    (re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.]+\b"), "[EMAIL]"),
    (re.compile(r"\(?\b\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}\b"), "[PHONE]"),
    (re.compile(r"\bMRN[-:\s]*\w+\b", re.I), "[MRN]"),
    (re.compile(r"\b\d{1,2}/\d{1,2}/\d{2,4}\b"), "[DATE]"),
    (re.compile(r"\b\d{4}-\d{2}-\d{2}\b"), "[DATE]"),
    (re.compile(r"\bhttps?://\S+"), "[URL]"),
    (re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b"), "[IP]"),
]


def pseudonym(patient_id: int, key: bytes) -> str:
    return "P-" + hmac.new(key, str(patient_id).encode(), hashlib.sha256).hexdigest()[:12]


def generalize_zip(zip_code: str | None) -> str | None:
    if not zip_code:
        return None
    z3 = zip_code[:3]
    return "000" if z3 in RESTRICTED_ZIP3 else z3


def age_bucket(birth_date: str, as_of: date) -> str:
    b = date.fromisoformat(birth_date)
    age = as_of.year - b.year - ((as_of.month, as_of.day) < (b.month, b.day))
    return "90+" if age >= 90 else str(age)


def scrub_text(text: str, names: list[str]) -> str:
    for pattern, token in TEXT_PATTERNS:
        text = pattern.sub(token, text)
    for name in names:
        for part in name.split():
            if len(part) > 1:
                text = re.sub(rf"\b{re.escape(part)}\b", "[NAME]", text)
    return text


def export_research_dataset(conn: sqlite3.Connection, key: bytes,
                            as_of: date | None = None) -> list[dict]:
    """Return one de-identified row per clinical note, ready for research use."""
    as_of = as_of or date.today()
    all_names = [r["full_name"] for r in conn.execute("SELECT full_name FROM patients")]
    all_names += [r["name"] for r in conn.execute("SELECT name FROM providers")]
    out = []
    q = """SELECT n.note_id, n.note_date, n.note_text, p.patient_id, p.birth_date,
                  p.zip, p.state
           FROM clinical_notes n JOIN patients p USING (patient_id)"""
    for r in conn.execute(q):
        out.append({
            "subject": pseudonym(r["patient_id"], key),
            "age": age_bucket(r["birth_date"], as_of),
            "zip3": generalize_zip(r["zip"]),
            "state": r["state"],                 # state level is permitted
            "note_year": r["note_date"][:4],     # dates reduced to year
            "note_text": scrub_text(r["note_text"], all_names),
        })
    return out


def residual_identifier_check(rows: list[dict]) -> list[str]:
    """Simple verification pass: flag any row that still looks identifying."""
    problems = []
    for i, row in enumerate(rows):
        for pattern, token in TEXT_PATTERNS:
            if pattern.search(row["note_text"]):
                problems.append(f"row {i}: residual {token}")
    return problems
