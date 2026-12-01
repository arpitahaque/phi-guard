# PHI-Guard Compliance Report

_Synthetic data only. Mapped to the HIPAA Security Rule (45 CFR Part 164)._

## Summary

- Audit events: **232** (DENIED 4, READ 228)
- Audit chain integrity: **VERIFIED**
- Access anomalies flagged: **28** (AFTER_HOURS 25, BREAK_GLASS 1, BULK_ACCESS 1, REPEATED_DENIALS 1)
- De-identified research rows: **117**, residual identifiers found: **0**

## Control mapping

| HIPAA reference | Safeguard | How PHI-Guard implements it |
|---|---|---|
| 164.312(a)(1) | Access control | Role-based policy limits each role to the minimum necessary columns; researchers and admins get no direct PHI access. |
| 164.312(b) | Audit controls | Every read, write and denied attempt is recorded in an append-only, SHA-256 hash-chained audit log. |
| 164.312(c)(1) | Integrity | Triggers block UPDATE/DELETE on the audit log; the hash chain detects tampering. |
| 164.308(a)(1)(ii)(D) | Information system activity review | Automated rules flag bulk access, after-hours access, break-the-glass use and repeated denials for human review. |
| 164.514(b)(2) | De-identification (Safe Harbor) | Research export removes direct identifiers, keyed-pseudonymizes subjects, reduces dates to year, ages 90+ to '90+', ZIP to 3 digits, and scrubs notes. |

## Flagged access for review

| Rule | Severity | User | Day | Detail |
|---|---|---|---|---|
| AFTER_HOURS | medium | 4 | 2026-11-05 | PHI read at 21:48 |
| BREAK_GLASS | high | 2 | 2026-11-04 | emergency access used; requires review |
| BULK_ACCESS | high | 4 | 2026-11-05 | 27 distinct patients in one day |
| REPEATED_DENIALS | high | 2 | 2026-11-04 | 3 denied access attempts |

## Sample de-identified record

```
{'subject': 'P-5b8c75792258', 'age': '88', 'zip3': '560', 'state': 'MN', 'note_year': '2026', 'note_text': 'Reviewed safety plan with [NAME] [NAME]. Next visit [DATE]. SSN on file [SSN] verified for billing.'}
```
