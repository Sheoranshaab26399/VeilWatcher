"""
scripts/show_db.py
------------------
Builds a report from the database -- run it in the viva/demo to show what the
system recorded. It is read-only and modifies nothing.

How to run it (from inside the veilwatcher folder):
    python scripts/show_db.py                    # full summary
    python scripts/show_db.py --src 10.0.0.66    # forensic evidence for one source
    python scripts/show_db.py --limit 20
"""

import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import config
from vw.db import Database


def show_summary(db, limit):
    st = db.stats()
    print("=" * 70)
    print(" VeilWatcher Database Report")
    print(" file: %s" % config.DB_PATH)
    print("=" * 70)
    print(" Total events analyzed : %d" % st["events"])
    print(" Alerts (score >= %d)  : %d" % (config.MONITOR_THRESHOLD, st["alerts"]))
    print(" Block actions         : %d" % st["blocked_events"])
    print(" Evidence records      : %d" % st["evidence"])
    print(" Offenders             : %d  (permanent blocked: %d)"
          % (st["offenders"], st["permanent"]))

    rows = db.by_protocol()
    if rows:
        print("\n Per-protocol:")
        print("   %-6s %-8s %-11s %s" % ("proto", "events", "avg score", "alerts"))
        for r in rows:
            print("   %-6s %-8d %-11.1f %d"
                  % (r["proto"], r["n"], r["avg_score"] or 0, r["alerts"]))

    off = db.load_offenders()
    if off:
        print("\n Offenders (repeat-offender tracking):")
        print("   %-16s %-10s %s" % ("source", "offences", "status"))
        for src, count, perm in sorted(off, key=lambda t: -t[1]):
            print("   %-16s %-10d %s"
                  % (src, count, "PERMANENT BLOCK" if perm else "blocked"))

    alerts = db.top_alerts(limit)
    if alerts:
        print("\n Top %d alerts:" % len(alerts))
        print("   %-5s %-20s %-16s %-6s %-6s %s"
              % ("id", "detected_at", "source", "proto", "score", "action"))
        for a in alerts:
            print("   %-5d %-20s %-16s %-6s %-6d %s"
                  % (a["id"], a["detected_at"], a["src"], a["proto"],
                     a["score"], a["action"]))
    print("=" * 70)


def show_source(db, src, limit):
    print("=" * 70)
    print(" Forensic evidence -- source %s" % src)
    print("=" * 70)
    rows = db.evidence_for(src, limit)
    if not rows:
        print(" There is no evidence record for this source.")
        return
    for i, r in enumerate(rows, 1):
        print("\n [%d] %s   %s   risk %d/100   action: %s"
              % (i, r["detected_at"], r["proto"], r["score"], r["action"]))
        try:
            for reason in json.loads(r["reasons"]):
                print("      - %s" % reason)
        except Exception:
            pass
        print("      payload snippet: %s" % r["payload_snippet"])
    print("\n" + "=" * 70)


def main():
    ap = argparse.ArgumentParser(description="VeilWatcher DB report")
    ap.add_argument("--src", help="show detailed evidence for one source IP")
    ap.add_argument("--limit", type=int, default=10)
    args = ap.parse_args()

    if not os.path.exists(config.DB_PATH):
        sys.exit("Database not found. Run the detector first:\n"
                 "    python main.py --mode sim --count 300")

    db = Database()
    try:
        if args.src:
            show_source(db, args.src, args.limit)
        else:
            show_summary(db, args.limit)
    finally:
        db.close()


if __name__ == "__main__":
    main()
