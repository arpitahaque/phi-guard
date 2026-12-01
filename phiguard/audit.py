"""Tamper-evident audit logging (HIPAA 164.312(b) Audit controls)."""

import hashlib
import sqlite3
from datetime import datetime, timezone

GENESIS = "0" * 64


def _hash_row(fields: tuple) -> str:
    payload = "|".join("" if f is None else str(f) for f in fields)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def log_event(conn: sqlite3.Connection, *, actor_id, actor_role, action, table_name,
              record_id=None, patient_id=None, reason=None, ts=None) -> None:
    """Append one event to the hash-chained audit log."""
    ts = ts or datetime.now(timezone.utc).isoformat(timespec="seconds")
    last = conn.execute(
        "SELECT row_hash FROM audit_log ORDER BY audit_id DESC LIMIT 1"
    ).fetchone()
    prev_hash = last["row_hash"] if last else GENESIS
    fields = (ts, actor_id, actor_role, action, table_name, record_id,
              patient_id, reason, prev_hash)
    row_hash = _hash_row(fields)
    conn.execute(
        """INSERT INTO audit_log
           (ts, actor_id, actor_role, action, table_name, record_id,
            patient_id, reason, prev_hash, row_hash)
           VALUES (?,?,?,?,?,?,?,?,?,?)""",
        fields + (row_hash,),
    )


def verify_chain(conn: sqlite3.Connection) -> tuple[bool, int | None]:
    """Recompute the hash chain. Returns (ok, first_bad_audit_id)."""
    prev = GENESIS
    for r in conn.execute("SELECT * FROM audit_log ORDER BY audit_id"):
        fields = (r["ts"], r["actor_id"], r["actor_role"], r["action"],
                  r["table_name"], r["record_id"], r["patient_id"],
                  r["reason"], r["prev_hash"])
        if r["prev_hash"] != prev or _hash_row(fields) != r["row_hash"]:
            return False, r["audit_id"]
        prev = r["row_hash"]
    return True, None
