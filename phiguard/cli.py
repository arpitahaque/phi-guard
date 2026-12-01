"""Command-line interface: python -m phiguard <command>."""

import argparse
import csv
import os
import sys
from datetime import date

from . import anomaly, audit, deidentify, report, schema, synthetic


def _key() -> bytes:
    # Pseudonymization key. In practice keep it in a secrets manager, not the code.
    return os.environ.get("PHIGUARD_KEY", "demo-key-change-me").encode()


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="phiguard",
                                description="HIPAA-aligned database security & audit toolkit")
    p.add_argument("--db", default="clinic.db", help="SQLite database path")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("demo", help="create synthetic clinic, simulate a week, write report")
    sub.add_parser("verify", help="verify the audit log hash chain")
    sub.add_parser("anomalies", help="list flagged access events")
    ex = sub.add_parser("export", help="write a de-identified research CSV")
    ex.add_argument("--out", default="research_export.csv")
    rp = sub.add_parser("report", help="write the compliance report")
    rp.add_argument("--out", default="compliance_report.md")
    args = p.parse_args(argv)

    if args.cmd == "demo":
        if os.path.exists(args.db):
            os.remove(args.db)
        conn = schema.connect(args.db)
        schema.create_schema(conn)
        synthetic.seed(conn)
        synthetic.simulate_activity(conn)
        md = report.build(conn, _key(), as_of=date(2026, 11, 30))
        with open("compliance_report.md", "w") as f:
            f.write(md)
        print(md)
        print(f"Database: {args.db}  Report: compliance_report.md")
        return 0

    conn = schema.connect(args.db)
    if args.cmd == "verify":
        ok, bad = audit.verify_chain(conn)
        print("Audit chain VERIFIED" if ok else f"Audit chain BROKEN at audit_id {bad}")
        return 0 if ok else 1
    if args.cmd == "anomalies":
        for f in anomaly.detect(conn):
            print(f"[{f['severity'].upper()}] {f['rule']} user={f['actor_id']} "
                  f"day={f['day']} {f['detail']}")
        return 0
    if args.cmd == "export":
        rows = deidentify.export_research_dataset(conn, _key())
        with open(args.out, "w", newline="") as fh:
            w = csv.DictWriter(fh, fieldnames=list(rows[0].keys()))
            w.writeheader()
            w.writerows(rows)
        print(f"Wrote {len(rows)} de-identified rows to {args.out}")
        return 0
    if args.cmd == "report":
        with open(args.out, "w") as fh:
            fh.write(report.build(conn, _key()))
        print(f"Wrote {args.out}")
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
