import sqlite3
from datetime import date

import pytest

from phiguard import anomaly, audit, deidentify, schema, synthetic
from phiguard.access import AccessDenied, AccessLayer

KEY = b"test-key"


@pytest.fixture
def conn():
    c = schema.connect(":memory:")
    schema.create_schema(c)
    synthetic.seed(c, n_patients=30)
    return c


def test_role_sees_only_allowed_columns(conn):
    rows = AccessLayer(conn, 5).read_patient_record("patients", 1, reason="scheduling")
    assert set(rows[0]) == {"patient_id", "full_name", "phone", "email"}
    assert "ssn" not in rows[0]


def test_researcher_denied_and_logged(conn):
    with pytest.raises(AccessDenied):
        AccessLayer(conn, 7).read_patient_record("clinical_notes", 1)
    last = conn.execute("SELECT action FROM audit_log ORDER BY audit_id DESC").fetchone()
    assert last["action"] == "DENIED"


def test_clinician_blocked_from_unassigned_chart(conn):
    pid = conn.execute(
        "SELECT patient_id FROM patients WHERE assigned_clinician != 1").fetchone()[0]
    with pytest.raises(AccessDenied):
        AccessLayer(conn, 1).read_patient_record("clinical_notes", pid)
    rows = AccessLayer(conn, 1).read_patient_record(
        "clinical_notes", pid, reason="emergency", break_glass=True)
    assert rows


def test_audit_log_is_append_only(conn):
    AccessLayer(conn, 5).read_patient_record("patients", 1)
    with pytest.raises(sqlite3.DatabaseError):
        conn.execute("DELETE FROM audit_log")
    with pytest.raises(sqlite3.DatabaseError):
        conn.execute("UPDATE audit_log SET actor_id = 99")


def test_hash_chain_detects_tampering(conn):
    for pid in (1, 2, 3):
        AccessLayer(conn, 5).read_patient_record("patients", pid)
    assert audit.verify_chain(conn) == (True, None)
    # Simulate an attacker who drops the triggers and edits history.
    conn.execute("DROP TRIGGER audit_no_update")
    conn.execute("UPDATE audit_log SET patient_id = 999 WHERE audit_id = 2")
    ok, bad = audit.verify_chain(conn)
    assert not ok and bad == 2


def test_deidentified_export_has_no_identifiers(conn):
    rows = deidentify.export_research_dataset(conn, KEY, as_of=date(2026, 11, 30))
    assert rows
    assert deidentify.residual_identifier_check(rows) == []
    names = [r["full_name"] for r in conn.execute("SELECT full_name FROM patients")]
    for row in rows:
        assert len(row["note_year"]) == 4
        assert row["subject"].startswith("P-")
        for n in names:
            assert n not in row["note_text"]


def test_safe_harbor_helpers():
    assert deidentify.generalize_zip("03601") == "000"
    assert deidentify.generalize_zip("56301") == "563"
    assert deidentify.age_bucket("1930-01-01", date(2026, 11, 30)) == "90+"
    assert deidentify.pseudonym(1, KEY) == deidentify.pseudonym(1, KEY)
    assert deidentify.pseudonym(1, KEY) != deidentify.pseudonym(1, b"other")


def test_planted_threats_are_detected(conn):
    synthetic.simulate_activity(conn)
    rules = {f["rule"] for f in anomaly.detect(conn)}
    assert {"BULK_ACCESS", "AFTER_HOURS", "BREAK_GLASS", "REPEATED_DENIALS"} <= rules


def test_scrubber_handles_extended_formats():
    text = ("Met pt's sister Maya Lopez and Mrs. Garcia on March 3, 2026 at 1420 Maple Ave. "
            "92-year-old. SSN 123456789, member ID BCX48219031, MRN: A-48219, "
            "www.example.org/x. Call (218) 555-0142.")
    out = deidentify.scrub_text(text, [])
    for leaked in ("Maya", "Garcia", "March 3", "1420 Maple", "92-year", "123456789",
                   "BCX48219031", "48219", "www.example", "555-0142"):
        assert leaked not in out, leaked
    assert "Call [PHONE]." in out          # punctuation around spans is preserved


def test_scrubber_leaves_clinical_lookalikes_alone():
    text = "PHQ-9 score of 14, BP 118/76, ICD-10 F41.1, a 45-year-old, Dr. Rivera, session 6 of 12."
    assert deidentify.scrub_text(text, []) == text


def test_evaluation_current_beats_baseline():
    from phiguard import evaluation
    res = evaluation.run(n=60)
    test = res["test"]
    assert test["current"]["recall"] > test["baseline"]["recall"]
    assert test["current"]["precision"] >= 0.95
    assert evaluation.build_notes("test", 5)[0][0].text == evaluation.build_notes("test", 5)[0][0].text
