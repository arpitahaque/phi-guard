"""Generate a Markdown compliance report mapped to the HIPAA Security Rule."""

import sqlite3
from collections import Counter
from datetime import date

from .anomaly import detect
from .audit import verify_chain
from .deidentify import export_research_dataset, residual_identifier_check

CONTROLS = [
    ("164.312(a)(1)", "Access control",
     "Role-based policy limits each role to the minimum necessary columns; "
     "researchers and admins get no direct PHI access."),
    ("164.312(b)", "Audit controls",
     "Every read, write and denied attempt is recorded in an append-only, "
     "SHA-256 hash-chained audit log."),
    ("164.312(c)(1)", "Integrity",
     "Triggers block UPDATE/DELETE on the audit log; the hash chain detects tampering."),
    ("164.308(a)(1)(ii)(D)", "Information system activity review",
     "Automated rules flag bulk access, after-hours access, break-the-glass use "
     "and repeated denials for human review."),
    ("164.514(b)(2)", "De-identification (Safe Harbor)",
     "Research export removes direct identifiers, keyed-pseudonymizes subjects, "
     "reduces dates to year, ages 90+ to '90+', ZIP to 3 digits, and scrubs notes."),
]


def build(conn: sqlite3.Connection, key: bytes, as_of: date | None = None) -> str:
    ok, bad = verify_chain(conn)
    actions = Counter(r["action"] for r in conn.execute("SELECT action FROM audit_log"))
    findings = detect(conn)
    rows = export_research_dataset(conn, key, as_of=as_of)
    residual = residual_identifier_check(rows)
    by_rule = Counter(f["rule"] for f in findings)

    lines = ["# PHI-Guard Compliance Report", "",
             "_Synthetic data only. Mapped to the HIPAA Security Rule (45 CFR Part 164)._", "",
             "## Summary", "",
             f"- Audit events: **{sum(actions.values())}** "
             f"({', '.join(f'{k} {v}' for k, v in sorted(actions.items()))})",
             f"- Audit chain integrity: **{'VERIFIED' if ok else f'BROKEN at audit_id {bad}'}**",
             f"- Access anomalies flagged: **{len(findings)}** "
             f"({', '.join(f'{k} {v}' for k, v in sorted(by_rule.items())) or 'none'})",
             f"- De-identified research rows: **{len(rows)}**, residual identifiers found: "
             f"**{len(residual)}**", "",
             "## Control mapping", "",
             "| HIPAA reference | Safeguard | How PHI-Guard implements it |",
             "|---|---|---|"]
    lines += [f"| {ref} | {name} | {how} |" for ref, name, how in CONTROLS]
    lines += ["", "## Flagged access for review", "",
              "| Rule | Severity | User | Day | Detail |", "|---|---|---|---|---|"]
    seen = set()
    for f in findings:
        k = (f["rule"], f["actor_id"], f["day"])
        if k in seen and f["rule"] == "AFTER_HOURS":
            continue  # collapse repeated after-hours rows per user/day
        seen.add(k)
        lines.append(f"| {f['rule']} | {f['severity']} | {f['actor_id']} | {f['day']} | {f['detail']} |")
    lines += ["", "## Sample de-identified record", ""]
    if rows:
        lines += ["```", str(rows[0]), "```"]
    return "\n".join(lines) + "\n"
