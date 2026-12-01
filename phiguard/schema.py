"""Database schema for the synthetic clinic, plus write-audit triggers."""

import sqlite3

SCHEMA = """
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS providers (
    provider_id   INTEGER PRIMARY KEY,
    name          TEXT NOT NULL,
    role          TEXT NOT NULL CHECK (role IN ('clinician','billing','front_desk','admin','researcher'))
);

CREATE TABLE IF NOT EXISTS patients (
    patient_id    INTEGER PRIMARY KEY,
    mrn           TEXT NOT NULL UNIQUE,      -- medical record number (identifier)
    full_name     TEXT NOT NULL,
    birth_date    TEXT NOT NULL,             -- YYYY-MM-DD
    ssn           TEXT,                      -- identifier
    phone         TEXT,
    email         TEXT,
    street        TEXT,
    city          TEXT,
    state         TEXT,
    zip           TEXT,
    insurance_id  TEXT,
    assigned_clinician INTEGER REFERENCES providers(provider_id)
);

CREATE TABLE IF NOT EXISTS appointments (
    appointment_id INTEGER PRIMARY KEY,
    patient_id     INTEGER NOT NULL REFERENCES patients(patient_id),
    provider_id    INTEGER NOT NULL REFERENCES providers(provider_id),
    visit_date     TEXT NOT NULL,
    diagnosis_code TEXT,                    -- ICD-10 style code
    billed_amount  REAL
);

CREATE TABLE IF NOT EXISTS clinical_notes (
    note_id        INTEGER PRIMARY KEY,
    patient_id     INTEGER NOT NULL REFERENCES patients(patient_id),
    provider_id    INTEGER NOT NULL REFERENCES providers(provider_id),
    note_date      TEXT NOT NULL,
    note_text      TEXT NOT NULL
);

-- Append-only audit trail. Each row stores the hash of the previous row,
-- forming a hash chain so tampering can be detected.
CREATE TABLE IF NOT EXISTS audit_log (
    audit_id     INTEGER PRIMARY KEY AUTOINCREMENT,
    ts           TEXT NOT NULL,
    actor_id     INTEGER,
    actor_role   TEXT,
    action       TEXT NOT NULL,      -- READ / INSERT / UPDATE / DELETE / DENIED
    table_name   TEXT NOT NULL,
    record_id    INTEGER,
    patient_id   INTEGER,
    reason       TEXT,
    prev_hash    TEXT NOT NULL,
    row_hash     TEXT NOT NULL
);

-- Block edits/deletes on the audit trail itself.
CREATE TRIGGER IF NOT EXISTS audit_no_update
BEFORE UPDATE ON audit_log
BEGIN
    SELECT RAISE(ABORT, 'audit_log is append-only');
END;

CREATE TRIGGER IF NOT EXISTS audit_no_delete
BEFORE DELETE ON audit_log
BEGIN
    SELECT RAISE(ABORT, 'audit_log is append-only');
END;
"""


def connect(path: str) -> sqlite3.Connection:
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def create_schema(conn: sqlite3.Connection) -> None:
    conn.executescript(SCHEMA)
    conn.commit()
