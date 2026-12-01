"""HIPAA Safe Harbor de-identification (45 CFR 164.514(b)(2)).

Removes or generalizes the Safe Harbor identifiers that appear in this
schema, and scrubs identifiers from free-text clinical notes.
Patient IDs are replaced with keyed pseudonyms (HMAC-SHA256) so records can
still be linked inside a research dataset without revealing identity.

Free-text scrubbing works in two steps: ``find_phi`` locates identifier spans
(so they can be measured, see ``phiguard.evaluation``), and ``scrub_text``
replaces each span with a type token such as ``[DATE]``.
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

_MONTH = (r"(?:Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|May|June?|July?|"
          r"Aug(?:ust)?|Sep(?:t(?:ember)?)?|Oct(?:ober)?|Nov(?:ember)?|Dec(?:ember)?)")
_ORD = r"(?:st|nd|rd|th)?"
_RELATION = (r"(?:mother|father|mom|dad|sister|brother|wife|husband|daughter|son|"
             r"partner|spouse|girlfriend|boyfriend|fianc[ée]e?|friend|roommate|"
             r"grandmother|grandfather|grandma|grandpa|aunt|uncle|niece|nephew|"
             r"cousin|guardian|caregiver|coworker|co-worker|boss|neighbor|stepmother|"
             r"stepfather|child)")
_CAP_NAME = r"[A-Z][a-z]+(?:[-'][A-Z][a-z]+)?(?:\s+[A-Z][a-z]+(?:[-'][A-Z][a-z]+)?)?"

# Version 0.1 patterns, kept so the evaluation can compare against them.
BASELINE_PATTERNS = [
    ("SSN", re.compile(r"\b\d{3}-\d{2}-\d{4}\b")),
    ("EMAIL", re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.]+\b")),
    ("PHONE", re.compile(r"\(?\b\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}\b")),
    ("MRN", re.compile(r"\bMRN[-:\s]*\w+\b", re.I)),
    ("DATE", re.compile(r"\b\d{1,2}/\d{1,2}/\d{2,4}\b")),
    ("DATE", re.compile(r"\b\d{4}-\d{2}-\d{2}\b")),
    ("URL", re.compile(r"\bhttps?://\S+")),
    ("IP", re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")),
]

# Current patterns. A pattern with a named group "phi" redacts only that group.
PATTERNS = [
    ("SSN", re.compile(r"\b\d{3}-\d{2}-\d{4}\b")),
    ("SSN", re.compile(r"\b\d{3} \d{2} \d{4}\b")),
    ("SSN", re.compile(r"(?i:\b(?:SSN|social security(?: number)?)\s*[:#]?\s*)(?P<phi>\d{9})\b")),
    ("EMAIL", re.compile(r"\b[\w.+-]+@[\w-]+(?:\.[\w-]+)+\b")),
    ("URL", re.compile(r"\b(?:https?://|www\.)[^\s)]*[^\s).,;:]")),
    ("PHONE", re.compile(r"(?:\+?1[-.\s]?)?(?:\(\d{3}\)\s?|\b\d{3}[-.\s]?)\d{3}[-.\s]?\d{4}\b")),
    ("MRN", re.compile(r"(?i:\b(?:MRN|medical record(?:\s+(?:number|no\.?|#))?)\s*[-:#]?\s*)"
                       r"(?P<phi>[A-Za-z]*-?\d[\w-]*)")),
    ("ID", re.compile(r"(?i:\b(?:member|insurance|policy|subscriber|plan)\s*"
                      r"(?:id|#|no\.?|number)\s*[:#]?\s*)(?P<phi>[A-Z0-9][A-Z0-9-]{4,})\b")),
    ("DATE", re.compile(r"\b\d{1,2}/\d{1,2}/\d{2,4}\b")),
    ("DATE", re.compile(r"\b\d{1,2}-\d{1,2}-\d{4}\b")),
    ("DATE", re.compile(r"\b\d{4}-\d{2}-\d{2}\b")),
    ("DATE", re.compile(rf"\b{_MONTH}\.?\s+\d{{1,2}}{_ORD}(?:,?\s+\d{{4}})?\b")),
    ("DATE", re.compile(rf"\b(?:the\s+)?\d{{1,2}}{_ORD}\s+(?:of\s+)?{_MONTH}\.?(?:,?\s+\d{{4}})?\b")),
    ("DATE", re.compile(rf"\b{_MONTH}\s+\d{{4}}\b")),
    ("AGE", re.compile(r"\b(?:9\d|1[01]\d)[- ](?:years?[- ]old|yo|y/o)\b", re.I)),
    ("AGE", re.compile(r"\b(?:age[ds]?|aged)\s+(?:9\d|1[01]\d)\b", re.I)),
    ("ADDRESS", re.compile(r"\b\d{1,5}\s+(?:[NSEW]\.?\s+)?(?:(?:\d+(?:st|nd|rd|th)|[A-Z][a-z]+)\s+){1,3}"
                           r"(?:St|Street|Ave|Avenue|Rd|Road|Blvd|Boulevard|Dr|Drive|Ln|Lane|Way|"
                           r"Ct|Court|Pl|Place|Pkwy|Parkway)\b(?:\s+[NSEW]\b)?"
                           r"(?:,?\s+(?:Apt|Unit|Suite|#)\.?\s*\w+)?")),
    ("IP", re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")),
    ("NAME", re.compile(rf"\b(?:Mr|Mrs|Ms|Miss|Mx)\.?\s+(?P<phi>{_CAP_NAME})")),
    ("NAME", re.compile(rf"(?i:\b{_RELATION}(?:'s)?(?:\s+named)?,?\s+)(?P<phi>{_CAP_NAME})")),
]

# Backward-compatible (pattern, token) list used by residual_identifier_check.
TEXT_PATTERNS = [(p, f"[{label}]") for label, p in PATTERNS if label != "NAME"]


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


def find_phi(text: str, names: list[str], patterns=None) -> list[tuple[int, int, str]]:
    """Return non-overlapping (start, end, label) spans of identifiers in text.

    ``names`` are known names (patients, providers) matched word by word.
    ``patterns`` defaults to PATTERNS; pass BASELINE_PATTERNS for version 0.1.
    """
    patterns = PATTERNS if patterns is None else patterns
    spans = []
    for label, pat in patterns:
        for m in pat.finditer(text):
            if "phi" in pat.groupindex and m.group("phi") is not None:
                spans.append((m.start("phi"), m.end("phi"), label))
            else:
                spans.append((m.start(), m.end(), label))
    for name in names:
        for part in name.split():
            if len(part) > 1:
                for m in re.finditer(rf"\b{re.escape(part)}\b", text):
                    spans.append((m.start(), m.end(), "NAME"))
    # Keep the longest span at each position; drop spans that overlap a kept one.
    spans.sort(key=lambda s: (s[0], -(s[1] - s[0])))
    kept: list[tuple[int, int, str]] = []
    for s in spans:
        if kept and s[0] < kept[-1][1]:
            if s[1] > kept[-1][1]:
                kept[-1] = (kept[-1][0], s[1], kept[-1][2])
            continue
        kept.append(s)
    return kept


def scrub_text(text: str, names: list[str], patterns=None) -> str:
    out, pos = [], 0
    for start, end, label in find_phi(text, names, patterns):
        out.append(text[pos:start])
        out.append(f"[{label}]")
        pos = end
    out.append(text[pos:])
    return "".join(out)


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
