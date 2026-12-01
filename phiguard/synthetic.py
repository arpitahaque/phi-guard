"""Synthetic clinic data and a simulated week of access activity.

Everything here is fake. Names are drawn from small generic lists and
numbers are random, so the data cannot identify a real person.
"""

import random
import sqlite3
from datetime import date, datetime, timedelta

from .access import AccessDenied, AccessLayer

FIRST = ["Alex", "Jordan", "Taylor", "Morgan", "Casey", "Riley", "Avery",
         "Jamie", "Quinn", "Rowan", "Skyler", "Parker", "Reese", "Drew"]
LAST = ["Smith", "Lee", "Garcia", "Nguyen", "Patel", "Brown", "Khan",
        "Olsen", "Miller", "Davis", "Lopez", "Wilson", "Ahmed", "Novak"]
CITIES = [("St. Cloud", "MN", "56301"), ("Fargo", "ND", "58102"),
          ("Moorhead", "MN", "56560"), ("Mankato", "MN", "56001"),
          ("Duluth", "MN", "55802")]
DX = ["F32.1", "F41.1", "F43.10", "F33.0", "F90.0", "F41.0"]
NOTE_TEMPLATES = [
    "Patient {name} reports improved sleep. Follow-up on {d}. Call {phone} if worse.",
    "{name} (MRN {mrn}) discussed anxiety triggers at work. Continue CBT plan.",
    "Session with {name}; mood stable. Emailed worksheet to {email}.",
    "Reviewed safety plan with {name}. Next visit {d}. SSN on file {ssn} verified for billing.",
    "{name} completed PHQ-9. Score decreased since last visit.",
    "{name} completed GAD-7; score in moderate range. Practiced box breathing in session.",
    "Intake for {name}, MRN {mrn}. Presenting concern: low mood and poor concentration for six weeks.",
    "{name} missed last appointment. Left voicemail at {phone} to reschedule.",
    "Medication check-in with {name}. Reports mild nausea; will reassess on {d}.",
    "{name} reports conflict with roommate. Worked on assertive communication skills.",
    "Telehealth session with {name}. Link sent to {email}. Connection stable throughout.",
    "{name} denies suicidal ideation today. Safety plan reviewed and unchanged.",
    "Family session requested by {name}. Scheduled for {d}; consent form signed.",
    "{name} journaling three times per week. Noted fewer panic episodes than last month.",
    "Insurance pre-authorization for {name} (SSN {ssn}) submitted; awaiting response.",
    "{name} discussed grief following a recent loss. Plan: weekly sessions for one month.",
    "Sleep hygiene education provided to {name}. Handout emailed to {email}.",
    "{name} reports stress about final exams. Introduced a study-break routine.",
    "Care coordination: spoke with {name}'s primary care office about lab results. Callback {phone}.",
    "{name} (MRN {mrn}) reached treatment goals; discussed step-down to biweekly visits.",
]


def seed(conn: sqlite3.Connection, n_patients: int = 60, rng_seed: int = 7) -> None:
    rng = random.Random(rng_seed)
    providers = [
        (1, "Dr. Casey Lee", "clinician"), (2, "Dr. Avery Patel", "clinician"),
        (3, "Dr. Rowan Khan", "clinician"), (4, "Jordan Billing", "billing"),
        (5, "Riley Desk", "front_desk"), (6, "Sam Admin", "admin"),
        (7, "Quinn Research", "researcher"),
    ]
    conn.executemany("INSERT INTO providers VALUES (?,?,?)", providers)

    for pid in range(1, n_patients + 1):
        name = f"{rng.choice(FIRST)} {rng.choice(LAST)}"
        city, state, z = rng.choice(CITIES)
        bdate = date(rng.randint(1932, 2006), rng.randint(1, 12), rng.randint(1, 28))
        conn.execute(
            """INSERT INTO patients VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (pid, f"MRN{100000 + pid}", name, bdate.isoformat(),
             f"{rng.randint(100,899)}-{rng.randint(10,99)}-{rng.randint(1000,9999)}",
             f"320-555-{rng.randint(1000,9999)}",
             f"{name.split()[0].lower()}{pid}@example.com",
             f"{rng.randint(10,999)} Main St", city, state, z,
             f"INS-{rng.randint(10**6, 10**7)}", rng.choice([1, 2, 3])))

    note_id = 1
    for pid in range(1, n_patients + 1):
        p = conn.execute("SELECT * FROM patients WHERE patient_id=?", (pid,)).fetchone()
        for k in range(rng.randint(1, 3)):
            d = date(2026, rng.randint(1, 10), rng.randint(1, 28)).isoformat()
            conn.execute("INSERT INTO appointments VALUES (?,?,?,?,?,?)",
                         (None, pid, p["assigned_clinician"], d, rng.choice(DX),
                          round(rng.uniform(90, 250), 2)))
            text = rng.choice(NOTE_TEMPLATES).format(
                name=p["full_name"], d=d, phone=p["phone"], mrn=p["mrn"],
                email=p["email"], ssn=p["ssn"])
            conn.execute("INSERT INTO clinical_notes VALUES (?,?,?,?,?)",
                         (note_id, pid, p["assigned_clinician"], d, text))
            note_id += 1
    conn.commit()


def simulate_activity(conn: sqlite3.Connection, rng_seed: int = 11) -> None:
    """A week of mostly normal access plus a few planted insider-threat cases."""
    rng = random.Random(rng_seed)
    start = datetime(2026, 11, 2, 8, 0)
    patients = [r["patient_id"] for r in conn.execute("SELECT patient_id FROM patients")]

    def at(day, hour, minute=0):
        return (start + timedelta(days=day)).replace(hour=hour, minute=minute).isoformat()

    # Normal daytime work.
    for day in range(5):
        for clin in (1, 2, 3):
            own = [r["patient_id"] for r in conn.execute(
                "SELECT patient_id FROM patients WHERE assigned_clinician=?", (clin,))]
            for pid in rng.sample(own, k=min(4, len(own))):
                AccessLayer(conn, clin, ts=at(day, rng.randint(8, 16), rng.randint(0, 59))
                            ).read_patient_record("clinical_notes", pid)
        for pid in rng.sample(patients, 5):
            AccessLayer(conn, 4, ts=at(day, rng.randint(9, 16))).read_patient_record(
                "appointments", pid, reason="billing")
            AccessLayer(conn, 5, ts=at(day, rng.randint(8, 17))).read_patient_record(
                "patients", pid, reason="scheduling")

    # Planted case 1: billing user pulls many charts in one evening (bulk + after hours).
    for pid in patients[:25]:
        AccessLayer(conn, 4, ts=at(3, 21, rng.randint(0, 59))).read_patient_record(
            "patients", pid, reason="billing")

    # Planted case 2: clinician tries to open a chart that isn't theirs, then breaks glass.
    other = conn.execute(
        "SELECT patient_id FROM patients WHERE assigned_clinician != 2 LIMIT 1").fetchone()[0]
    for _ in range(3):
        try:
            AccessLayer(conn, 2, ts=at(2, 13)).read_patient_record("clinical_notes", other)
        except AccessDenied:
            pass
    AccessLayer(conn, 2, ts=at(2, 13, 30)).read_patient_record(
        "clinical_notes", other, reason="patient in crisis", break_glass=True)

    # Planted case 3: researcher tries to read identified notes.
    try:
        AccessLayer(conn, 7, ts=at(4, 10)).read_patient_record("clinical_notes", patients[0])
    except AccessDenied:
        pass
