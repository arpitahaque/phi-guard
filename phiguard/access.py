"""Role-based access control enforcing the 'minimum necessary' standard.

HIPAA 164.312(a)(1) Access control and 164.502(b) minimum necessary.
Every request goes through `AccessLayer`, which checks the role policy,
returns only the columns that role may see, and writes an audit event
(including denied attempts).
"""

import sqlite3

from .audit import log_event

# Columns each role may read, per table. Anything not listed is hidden.
POLICY = {
    "clinician": {
        "patients": ["patient_id", "mrn", "full_name", "birth_date", "phone",
                     "assigned_clinician"],
        "clinical_notes": ["note_id", "patient_id", "provider_id", "note_date", "note_text"],
        "appointments": ["appointment_id", "patient_id", "provider_id", "visit_date",
                         "diagnosis_code"],
    },
    "billing": {
        "patients": ["patient_id", "mrn", "full_name", "street", "city", "state",
                     "zip", "insurance_id"],
        "appointments": ["appointment_id", "patient_id", "visit_date",
                         "diagnosis_code", "billed_amount"],
    },
    "front_desk": {
        "patients": ["patient_id", "full_name", "phone", "email"],
        "appointments": ["appointment_id", "patient_id", "provider_id", "visit_date"],
    },
    "admin": {},          # administers the system, does not need PHI
    "researcher": {},     # must use the de-identified export instead
}


class AccessDenied(Exception):
    pass


class AccessLayer:
    def __init__(self, conn: sqlite3.Connection, actor_id: int, ts=None):
        self.conn = conn
        row = conn.execute("SELECT role FROM providers WHERE provider_id=?",
                           (actor_id,)).fetchone()
        if row is None:
            raise AccessDenied(f"unknown user {actor_id}")
        self.actor_id = actor_id
        self.role = row["role"]
        self.ts = ts  # allow simulated timestamps

    def _deny(self, table, patient_id, reason):
        log_event(self.conn, actor_id=self.actor_id, actor_role=self.role,
                  action="DENIED", table_name=table, patient_id=patient_id,
                  reason=reason, ts=self.ts)
        self.conn.commit()
        raise AccessDenied(reason)

    def read_patient_record(self, table: str, patient_id: int,
                            reason: str = "treatment",
                            break_glass: bool = False) -> list[dict]:
        cols = POLICY.get(self.role, {}).get(table)
        if not cols:
            self._deny(table, patient_id, f"role '{self.role}' has no access to {table}")

        # Clinicians may only open charts of their own patients unless they
        # explicitly 'break the glass' (emergency access), which is flagged.
        if self.role == "clinician" and table == "clinical_notes" and not break_glass:
            owner = self.conn.execute(
                "SELECT assigned_clinician FROM patients WHERE patient_id=?",
                (patient_id,)).fetchone()
            if owner is None or owner["assigned_clinician"] != self.actor_id:
                self._deny(table, patient_id, "not the assigned clinician")

        rows = self.conn.execute(
            f"SELECT {', '.join(cols)} FROM {table} WHERE patient_id=?",
            (patient_id,)).fetchall()
        for r in rows or [None]:
            log_event(self.conn, actor_id=self.actor_id, actor_role=self.role,
                      action="READ", table_name=table,
                      record_id=(r[cols[0]] if r else None),
                      patient_id=patient_id,
                      reason=("BREAK_GLASS: " + reason) if break_glass else reason,
                      ts=self.ts)
        self.conn.commit()
        return [dict(r) for r in rows]

    def add_note(self, patient_id: int, note_date: str, text: str) -> int:
        if self.role != "clinician":
            self._deny("clinical_notes", patient_id, "only clinicians may write notes")
        cur = self.conn.execute(
            "INSERT INTO clinical_notes (patient_id, provider_id, note_date, note_text) "
            "VALUES (?,?,?,?)", (patient_id, self.actor_id, note_date, text))
        log_event(self.conn, actor_id=self.actor_id, actor_role=self.role,
                  action="INSERT", table_name="clinical_notes",
                  record_id=cur.lastrowid, patient_id=patient_id,
                  reason="documentation", ts=self.ts)
        self.conn.commit()
        return cur.lastrowid
