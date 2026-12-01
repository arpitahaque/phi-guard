"""PHI-Guard: HIPAA-aligned database security and auditing toolkit.

A teaching/research toolkit that demonstrates, on a synthetic mental-health
clinic database:

* role-based access control (minimum-necessary principle),
* tamper-evident audit logging of every read and write,
* access-anomaly detection over the audit trail,
* HIPAA Safe Harbor de-identification of records and free-text notes,
* a compliance report mapped to the HIPAA Security Rule (45 CFR 164.312).

All data is synthetic. Never load real patient data into this project.
"""

__version__ = "0.1.0"
