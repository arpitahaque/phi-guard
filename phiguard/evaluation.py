"""Evaluate how well the free-text scrubber finds PHI.

Builds clinical-style notes with known (gold) PHI spans, runs the scrubber,
and reports precision, recall and F1, plus recall for each PHI type.

Two note sets come from different sentence templates:
  * ``dev``  - used while writing the detection patterns
  * ``test`` - held out; also uses some surface forms the dev set never shows
Results reported in the README come from the held-out test set.

Everything is synthetic. Names, numbers and addresses are invented.
"""

import random
import re
from collections import defaultdict
from dataclasses import dataclass, field

from . import deidentify

ROSTER_FIRST = ["Alex", "Jordan", "Taylor", "Morgan", "Casey", "Riley", "Avery",
                "Jamie", "Quinn", "Rowan", "Skyler", "Parker", "Reese", "Drew"]
ROSTER_LAST = ["Smith", "Lee", "Garcia", "Nguyen", "Patel", "Brown", "Khan",
               "Olsen", "Miller", "Davis", "Lopez", "Wilson", "Ahmed", "Novak"]
# Names of relatives and contacts. They are NOT in the clinic's patient roster,
# so a roster lookup cannot find them; only context rules can.
OTHER_FEMALE = ["Maya", "Priya", "Leah", "Sofia", "Grace", "Elena", "Nadia", "Aisha"]
OTHER_MALE = ["Ethan", "Omar", "Noah", "Daniel", "Hassan", "Marcus", "Tomas", "Victor"]
OTHER_FIRST = OTHER_FEMALE + OTHER_MALE
OTHER_LAST = ["Brennan", "Okafor", "Lindqvist", "Moreau", "Haddad", "Castillo", "Fischer"]
STREETS = ["Maple", "River", "Oak Grove", "Elm", "Prairie", "Lincoln", "Cedar"]
SUFFIXES = ["St", "Ave", "Rd", "Dr", "Ln", "Blvd", "Street", "Avenue"]
MONTHS = ["January", "February", "March", "April", "May", "June", "July",
          "August", "September", "October", "November", "December"]
DR_NAMES = ["Rivera", "Holm", "Bauer", "Sato"]

TYPES = ["NAME", "OTHER_NAME", "DATE", "PHONE", "SSN", "EMAIL", "MRN",
         "HEALTH_PLAN_ID", "ADDRESS", "AGE_OVER_89", "URL", "IP"]


@dataclass
class Note:
    text: str
    gold: list = field(default_factory=list)   # (start, end, type)
    split: str = ""


class _Builder:
    def __init__(self):
        self.parts, self.gold, self.pos = [], [], 0

    def add(self, s, phi_type=None):
        if phi_type:
            self.gold.append((self.pos, self.pos + len(s), phi_type))
        self.parts.append(s)
        self.pos += len(s)

    def note(self, split):
        return Note("".join(self.parts), self.gold, split)


def _ord(n):
    return {1: "st", 2: "nd", 3: "rd"}.get(n if n < 20 else n % 10, "th")


class _Forms:
    """Surface forms for each PHI type. ``held_out`` forms appear only in test."""

    def __init__(self, rng, roster, held_out):
        self.r, self.roster, self.held_out = rng, roster, held_out

    def pick(self, forms):
        return self.r.choice(forms)

    def NAME(self, b):
        first, last = self.r.choice(self.roster).split()
        kind = self.r.choice(["full", "full", "first", "title"])
        if kind == "full":
            b.add(f"{first} {last}", "NAME")
        elif kind == "first":
            b.add(first, "NAME")
        else:
            b.add(self.r.choice(["Mr. ", "Ms. ", "Mrs. "]))
            b.add(last, "NAME")

    def OTHER_NAME(self, b):
        rel, pool = self.r.choice([
            ("pt's sister", OTHER_FEMALE), ("pt's mother", OTHER_FEMALE),
            ("pt's daughter", OTHER_FEMALE), ("pt's wife", OTHER_FEMALE),
            ("pt's brother", OTHER_MALE), ("pt's father", OTHER_MALE),
            ("pt's son", OTHER_MALE), ("pt's husband", OTHER_MALE),
            ("pt's partner", OTHER_FIRST), ("a friend named", OTHER_FIRST),
            ("pt's roommate", OTHER_FIRST)])
        name = self.r.choice(pool)
        if self.r.random() < 0.3:
            name += " " + self.r.choice(OTHER_LAST)
        forms = ["rel_name", "rel_name", "rel_comma"]
        if self.held_out:
            forms += ["name_paren", "colleague", "met_with"]
        f = self.pick(forms)
        if f == "rel_name":
            b.add(rel + " "); b.add(name, "OTHER_NAME")
        elif f == "rel_comma":
            b.add(rel.replace(" named", "") + ", "); b.add(name, "OTHER_NAME"); b.add(",")
        elif f == "name_paren":
            b.add(name, "OTHER_NAME"); b.add(f" ({rel.replace(' named', '').replace("pt's", "pt's")})")
        elif f == "colleague":
            b.add("a colleague, "); b.add(name, "OTHER_NAME"); b.add(",")
        else:
            b.add("someone called "); b.add(name, "OTHER_NAME")

    def DATE(self, b):
        y, m, d = 2026, self.r.randint(1, 12), self.r.randint(1, 28)
        forms = [f"{m:02d}/{d:02d}/{y}", f"{y}-{m:02d}-{d:02d}",
                 f"{MONTHS[m-1]} {d}, {y}", f"{MONTHS[m-1][:3]} {d}", f"{d} {MONTHS[m-1]} {y}"]
        if self.held_out:
            forms += [f"{m}-{d}-{y}", f"the {d}{_ord(d)} of {MONTHS[m-1]}", f"{MONTHS[m-1]} {y}",
                      f"{MONTHS[m-1][:3]}{'.' if len(MONTHS[m-1]) > 3 else ''} {d}"]
        b.add(self.pick(forms), "DATE")

    def PHONE(self, b):
        a, p, s = self.r.randint(201, 989), self.r.randint(200, 999), self.r.randint(0, 9999)
        forms = [f"{a}-{p}-{s:04d}", f"({a}) {p}-{s:04d}", f"{a}.{p}.{s:04d}", f"+1 {a} {p} {s:04d}"]
        if self.held_out:
            forms += [f"{a} {p} {s:04d}", f"{a}{p}{s:04d}", f"{p}-{s:04d}"]
        b.add(self.pick(forms), "PHONE")

    def SSN(self, b):
        a, g, s = self.r.randint(100, 899), self.r.randint(10, 99), self.r.randint(1000, 9999)
        f = self.pick(["dash", "space", "bare"] + (["last4"] if self.held_out else []))
        if f == "dash":
            b.add("SSN "); b.add(f"{a}-{g}-{s}", "SSN")
        elif f == "space":
            b.add("SSN "); b.add(f"{a} {g} {s}", "SSN")
        elif f == "bare":
            b.add("SSN "); b.add(f"{a}{g}{s}", "SSN")
        else:
            b.add("social ending in "); b.add(f"{s}", "SSN")

    def EMAIL(self, b):
        n = self.r.choice(OTHER_FIRST + ROSTER_FIRST).lower()
        b.add(self.pick([f"{n}.{self.r.randint(1, 99)}@example.com",
                         f"{n[0]}{self.r.choice(ROSTER_LAST).lower()}@mail.example.org"]), "EMAIL")

    def MRN(self, b):
        num = str(self.r.randint(1000000, 9999999))
        forms = [("MRN ", num), ("MRN: ", "A-" + num[:5]), ("medical record # ", num)]
        if self.held_out:
            forms += [("chart number ", num), ("record no. ", num)]
        pre, val = self.pick(forms)
        b.add(pre); b.add(val, "MRN")

    def HEALTH_PLAN_ID(self, b):
        forms = [("member ID ", f"BCX{self.r.randint(10**7, 10**8 - 1)}"),
                 ("insurance ID: ", f"UHC-{self.r.randint(10**6, 10**7 - 1)}"),
                 ("policy number ", str(self.r.randint(10**7, 10**8 - 1)))]
        if self.held_out:
            forms += [("Medicaid ID ", f"MN{self.r.randint(10**7, 10**8 - 1)}")]
        pre, val = self.pick(forms)
        b.add(pre); b.add(val, "HEALTH_PLAN_ID")

    def ADDRESS(self, b):
        n = self.r.randint(12, 4999)
        street = self.r.choice(STREETS)
        forms = [f"{n} {street} {self.r.choice(SUFFIXES)}",
                 f"{n} W {street} {self.r.choice(SUFFIXES)}",
                 f"{n} {self.r.randint(2, 40)}th St S, Apt {self.r.randint(1, 30)}"]
        if self.held_out:
            forms += [f"{n} {street} Circle", f"PO Box {n}"]
        b.add(self.pick(forms), "ADDRESS")

    def AGE_OVER_89(self, b):
        a = self.r.randint(90, 104)
        forms = [f"{a}-year-old", f"age {a}", f"{a} yo"]
        if self.held_out:
            forms += [f"{a} years of age", f"in the {a}{_ord(a)} year of life"]
        b.add(self.pick(forms), "AGE_OVER_89")

    def URL(self, b):
        b.add(self.pick([f"https://portal.example-health.org/p/{self.r.randint(1000, 99999)}",
                         f"www.example-patient-{self.r.randint(1, 99)}.com"]), "URL")

    def IP(self, b):
        b.add(".".join(str(self.r.randint(1, 254)) for _ in range(4)), "IP")


DECOYS = ["PHQ-9 score of 14", "GAD-7 total of 11", "sertraline 50 mg daily", "ICD-10 F41.1",
          "BP 118/76", "session 6 of 12", "a 45-year-old", "room 204", "follow up in 2 weeks",
          "CPT 90837", "sleep 6.5 hours", "Score 7/21"]

# Slot syntax: {TYPE} is a PHI slot, {DECOY} is a look-alike that is NOT PHI,
# {DR} is a clinician name (not patient PHI under Safe Harbor).
DEV_TEMPLATES = [
    "Patient {NAME} seen on {DATE}. {DECOY}. Callback number {PHONE}.",
    "{NAME} reports conflict with {OTHER_NAME}. Plan to revisit on {DATE}.",
    "Intake for {NAME}, {MRN}. Lives at {ADDRESS}. {DECOY}.",
    "Billing verified {SSN} and {HEALTH_PLAN_ID} for {NAME}.",
    "{NAME} is a {AGE_OVER_89} referred by Dr. {DR}. Email {EMAIL}.",
    "Telehealth link sent to {EMAIL}; session logged from {IP}.",
    "Discussed caregiver stress with {OTHER_NAME}. Next visit {DATE}. {DECOY}.",
    "Shared coping resources at {URL} with {NAME}.",
    "{NAME} called from {PHONE} on {DATE} asking to reschedule.",
    "Emergency contact is {OTHER_NAME} at {PHONE}. {DECOY}.",
    "Records request for {MRN} mailed to {ADDRESS} on {DATE}.",
    "{NAME} ({AGE_OVER_89}) attended with {OTHER_NAME}. {DECOY}.",
]
TEST_TEMPLATES = [
    "On {DATE}, {NAME} described sleep problems; {DECOY}.",
    "Spoke with {OTHER_NAME} about {NAME}'s safety plan. Reach at {PHONE}.",
    "New patient packet: {NAME}, {SSN}, {HEALTH_PLAN_ID}, {MRN}.",
    "{NAME} moved to {ADDRESS} last month and gave {EMAIL} for reminders.",
    "Collateral from {OTHER_NAME} by phone ({PHONE}). {DECOY}. Follow-up {DATE}.",
    "Portal message from {NAME} via {URL} (client IP {IP}).",
    "{AGE_OVER_89} patient {NAME} reviewed by Dr. {DR}; {DECOY}.",
    "Discharge summary for {MRN} sent {DATE}; {DECOY}.",
    "{NAME} lives with {OTHER_NAME} at {ADDRESS}.",
    "Prior authorization {HEALTH_PLAN_ID} approved {DATE} for {NAME}.",
    "Invoice for {NAME}, {SSN}, mailed {DATE}. {DECOY}.",
    "Family meeting with {OTHER_NAME} and {OTHER_NAME} on {DATE}.",
]


def build_notes(split: str, n: int = 200, seed: int | None = None):
    """Return (notes, roster) for the 'dev' or 'test' split."""
    seed = (1 if split == "dev" else 2) if seed is None else seed
    rng = random.Random(seed)
    roster = [f"{f} {l}" for f, l in zip(rng.sample(ROSTER_FIRST, 12), rng.sample(ROSTER_LAST, 12))]
    forms = _Forms(rng, roster, held_out=(split == "test"))
    templates = DEV_TEMPLATES if split == "dev" else TEST_TEMPLATES
    notes = []
    for i in range(n):
        b = _Builder()
        for piece in re.split(r"(\{[A-Z_0-9]+\})", templates[i % len(templates)]):
            if not piece:
                continue
            if piece == "{DECOY}":
                b.add(rng.choice(DECOYS))
            elif piece == "{DR}":
                b.add(rng.choice(DR_NAMES))
            elif piece.startswith("{"):
                getattr(forms, piece[1:-1])(b)
            else:
                b.add(piece)
        notes.append(b.note(split))
    return notes, roster


def _covered(span, preds, text):
    """Fraction of the gold span's alphanumeric characters covered by predictions."""
    s, e = span[0], span[1]
    idx = [i for i in range(s, e) if text[i].isalnum()]
    if not idx:
        return 1.0
    hit = sum(1 for i in idx if any(p[0] <= i < p[1] for p in preds))
    return hit / len(idx)


def score(notes, roster, patterns=None) -> dict:
    """Entity-level scores. A PHI span counts as caught only if fully covered."""
    tp_gold = 0
    partial = 0
    pred_tp = pred_fp = 0
    per_type = defaultdict(lambda: [0, 0])   # type -> [caught, total]
    leaked_chars = total_chars = 0
    misses, false_pos = [], []
    for note in notes:
        preds = deidentify.find_phi(note.text, roster, patterns)
        for g in note.gold:
            frac = _covered(g, preds, note.text)
            per_type[g[2]][1] += 1
            alnum = [i for i in range(g[0], g[1]) if note.text[i].isalnum()]
            total_chars += len(alnum)
            leaked_chars += sum(1 for i in alnum if not any(p[0] <= i < p[1] for p in preds))
            if frac == 1.0:
                tp_gold += 1
                per_type[g[2]][0] += 1
            else:
                if frac > 0:
                    partial += 1
                misses.append((g[2], note.text[g[0]:g[1]], note.text))
        for p in preds:
            if any(p[0] < g[1] and g[0] < p[1] for g in note.gold):
                pred_tp += 1
            else:
                pred_fp += 1
                false_pos.append((p[2], note.text[p[0]:p[1]], note.text))
    n_gold = sum(t for _, t in per_type.values())
    recall = tp_gold / n_gold if n_gold else 0.0
    precision = pred_tp / (pred_tp + pred_fp) if (pred_tp + pred_fp) else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return {
        "notes": len(notes), "phi_spans": n_gold, "caught": tp_gold, "partial": partial,
        "precision": precision, "recall": recall, "f1": f1,
        "char_leak_rate": leaked_chars / total_chars if total_chars else 0.0,
        "per_type": {t: tuple(per_type[t]) for t in TYPES if t in per_type},
        "misses": misses, "false_positives": false_pos,
    }


def run(n: int = 200) -> dict:
    """Score baseline (v0.1) and current patterns on the dev and test splits."""
    results = {}
    for split in ("dev", "test"):
        notes, roster = build_notes(split, n)
        results[split] = {
            "baseline": score(notes, roster, deidentify.BASELINE_PATTERNS),
            "current": score(notes, roster, deidentify.PATTERNS),
        }
    return results


def _pct(x):
    return f"{100 * x:.1f}%"


def markdown(results: dict) -> str:
    t = results["test"]
    b, c = t["baseline"], t["current"]
    lines = [
        "# De-identification evaluation",
        "",
        f"Held-out **test set**: {c['notes']} synthetic clinical notes containing "
        f"{c['phi_spans']} labeled PHI spans across {len(c['per_type'])} identifier types, "
        "plus look-alike text that is not PHI (scores, doses, codes, vital signs, clinician names). "
        "A PHI span counts as caught only if it is removed completely.",
        "",
        "## Overall",
        "",
        "| Scrubber | Precision | Recall | F1 | PHI characters left in text |",
        "|---|---|---|---|---|",
        f"| v0.1 baseline (8 regex rules + roster names) | {_pct(b['precision'])} | {_pct(b['recall'])} "
        f"| {_pct(b['f1'])} | {_pct(b['char_leak_rate'])} |",
        f"| Current (format + context rules) | {_pct(c['precision'])} | {_pct(c['recall'])} "
        f"| {_pct(c['f1'])} | {_pct(c['char_leak_rate'])} |",
        "",
        "## Recall by identifier type (test set)",
        "",
        "| Identifier | Spans | v0.1 baseline | Current |",
        "|---|---|---|---|",
    ]
    for typ in TYPES:
        if typ in c["per_type"]:
            cc, tot = c["per_type"][typ]
            bc, _ = b["per_type"][typ]
            lines.append(f"| {typ} | {tot} | {_pct(bc / tot)} | {_pct(cc / tot)} |")
    d = results["dev"]["current"]
    lines += [
        "",
        f"For reference, the current rules score {_pct(d['recall'])} recall and "
        f"{_pct(d['precision'])} precision on the dev set they were written against. "
        "The gap to the test set shows how much the rules depend on the surface forms they were tuned on.",
        "",
        "## What the current scrubber still misses (test set)",
        "",
    ]
    seen = set()
    by_type = defaultdict(list)
    for typ, span, _ in c["misses"]:
        if (typ, span) not in seen:
            seen.add((typ, span))
            by_type[typ].append(span)
    if not by_type:
        lines.append("Nothing in this test set.")
    for typ in TYPES:
        if typ in by_type:
            ex = ", ".join(f"`{s}`" for s in by_type[typ][:4])
            lines.append(f"- **{typ}** ({len(by_type[typ])} distinct): {ex}")
    lines += ["", "## False positives (test set)", ""]
    fps = sorted({(typ, s) for typ, s, _ in c["false_positives"]})
    if not fps:
        lines.append("None: no look-alike text was redacted.")
    for typ, s in fps[:10]:
        lines.append(f"- `{s}` redacted as {typ}")
    lines += [
        "",
        "## Method and limitations",
        "",
        "- Notes are generated from sentence templates with seeded randomness "
        "(`phiguard evaluate` reproduces these numbers exactly). Dev and test use different "
        "templates, and the test set adds surface forms never seen in dev "
        "(for example `the 14th of March`, `chart number`, `PO Box`, names introduced without a "
        "relationship word).",
        "- Recall is strict: a span that is only partly removed counts as a miss. "
        "Precision counts a redaction as correct if it overlaps any labeled PHI span.",
        "- The notes are synthetic and were written by the same author as the rules, so these "
        "scores are an upper bound. Real clinical text is messier; a next step is testing on a "
        "public de-identification benchmark such as the i2b2/n2c2 2014 corpus (access requires a "
        "data use agreement) and comparing with NLP-based PHI detection.",
        "",
    ]
    return "\n".join(lines)
