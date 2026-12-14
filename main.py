"""
main.py  --  VeilWatcher entry point
------------------------------------
This decides where the traffic comes from and feeds it into the Engine.

Three modes:
    sim   -> synthetic traffic from the lab simulator (no admin rights required).
             Use this for demos and viva — it runs on any laptop.
    pcap  -> read a saved .pcap file (captured with Wireshark)
    live  -> sniffing on a real network interface (requires root/Administrator + Npcap)

Examples:
    python main.py --mode sim --count 300
    python main.py --mode sim --count 300 --reset --quiet
    python main.py --mode pcap --file capture.pcap
    python main.py --mode live --iface "Wi-Fi"
"""

import argparse
import os
import sys
import time

import config
from vw.db import Database, wipe_db_file
from vw.engine import Engine


# ---------------------------------------------------------------- printing
def print_banner(mode):
    print("=" * 74)
    print(" VeilWatcher  --  Real-Time Covert Channel Detection & Mitigation")
    print(" mode: %-10s   thresholds: monitor >= %d, block >= %d, repeat limit %d"
          % (mode, config.MONITOR_THRESHOLD, config.BLOCK_THRESHOLD, config.REPEAT_LIMIT))
    print("=" * 74)


def print_alert(event, result):
    """Prints an alert in readable form."""
    tag = {"MONITOR": "MONITOR", "BLOCK": "BLOCK  ", "PERMANENT_BLOCK": "PERM-BLK"}.get(
        result["action"], result["action"])
    print("\n[%s] risk %3d/100   %s -> %s   (%s, %s)"
          % (tag, result["score"], event.get("src"), event.get("dst"),
             event.get("proto"), event.get("direction")))
    for r in result["reasons"]:
        print("         - %s" % r)
    if result.get("correlation_bonus"):
        print("         + correlation bonus: %d points (base score %d)"
              % (result["correlation_bonus"], result["base_score"]))
    fi = result.get("file_inspection") or {}
    if fi.get("sensitive"):
        print("         + sensitive-file bonus: %d pts | categories: %s | preview: %s"
              % (result.get("file_bonus", 0), ", ".join(fi["categories"]),
                 fi.get("redacted_preview", "")[:60]))
    payload = (event.get("payload") or "")[:70]
    if payload:
        print("         payload: %s%s" % (payload, "..." if len(event.get("payload", "")) > 70 else ""))


def print_summary(engine, db, elapsed):
    s = engine.stats
    print("\n" + "=" * 74)
    print(" RUN SUMMARY")
    print("=" * 74)
    print(" Events analyzed      : %d  (%.1f sec)" % (s["total"], elapsed))
    print(" Alerts raised        : %d" % s["alerts"])
    print(" Block actions        : %d" % s["blocked"])
    print(" Packets dropped      : %d  (came from already-blocked sources)" % s["dropped"])

    r = engine.responder.summary()
    if r["blocked"]:
        print(" Blocked sources      : %s" % ", ".join(r["blocked"]))
    if r["permanent"]:
        print(" PERMANENT blocked    : %s" % ", ".join(r["permanent"]))
    if r["monitored"]:
        print(" Watchlist            : %s" % ", ".join(r["monitored"]))

    m = engine.metrics()
    if m:
        print("\n Detection quality -- PER PACKET (over %d analyzed labelled events):"
              % s["labelled"])
        print("   accuracy  %.3f   precision %.3f   recall %.3f   f1 %.3f"
              % (m["accuracy"], m["precision"], m["recall"], m["f1"]))
        print("   false positive rate %.3f" % m["fpr"])
        print("   confusion: TP=%d  FP=%d  TN=%d  FN=%d"
              % (m["tp"], m["fp"], m["tn"], m["fn"]))

        if s["prevented"] or s["collateral"]:
            print("\n Mitigation impact (packets dropped after blocking --"
                  " these are NOT counted in the metrics above):")
            print("   covert packets stopped    : %d" % s["prevented"])
            print("   benign packets stopped    : %d  (collateral damage)"
                  % s["collateral"])

    sm = engine.source_metrics()
    if sm:
        # This is the more meaningful number. Per-packet recall understates the
        # system because once an attacker is blocked, the rest of its packets get
        # dropped and are not counted as TP. The real question is: was the
        # attacker host detected? And did any genuine host get blocked by mistake?
        print("\n Detection quality -- PER SOURCE (the real operational question):")
        print("   attacker hosts detected   : %d/%d  %s"
              % (len(sm["attackers_detected"]), len(sm["attackers"]),
                 ", ".join(sm["attackers_detected"]) or "-"))
        print("   attacker hosts blocked    : %d/%d  %s"
              % (len(sm["attackers_blocked"]), len(sm["attackers"]),
                 ", ".join(sm["attackers_blocked"]) or "-"))
        print("   genuine hosts false-flag  : %d/%d  %s"
              % (len(sm["benign_flagged"]), len(sm["benign_hosts"]),
                 ", ".join(sm["benign_flagged"]) or "-"))
        print("   genuine hosts false-BLOCK : %d/%d  %s"
              % (len(sm["benign_blocked"]), len(sm["benign_hosts"]),
                 ", ".join(sm["benign_blocked"]) or "-"))
        missed = sorted(set(sm["attackers"]) - set(sm["attackers_detected"]))
        if missed:
            print("   MISSED                    : %s" % ", ".join(missed))

    if db is not None:
        st = db.stats()
        print("\n Database (%s):" % config.DB_PATH)
        print("   events %d | alerts %d | evidence records %d | offenders %d (permanent %d)"
              % (st["events"], st["alerts"], st["evidence"], st["offenders"], st["permanent"]))
        rows = db.by_protocol()
        if rows:
            print("\n Per-protocol breakdown:")
            print("   %-6s %-8s %-11s %s" % ("proto", "events", "avg score", "alerts"))
            for row in rows:
                print("   %-6s %-8d %-11.1f %d"
                      % (row["proto"], row["n"], row["avg_score"] or 0, row["alerts"]))

        top = db.top_alerts(5)
        if top:
            print("\n Top alerts:")
            for row in top:
                print("   #%-4d %-15s %-5s score %3d  %s"
                      % (row["id"], row["src"], row["proto"], row["score"], row["action"]))
    print("=" * 74)


# ---------------------------------------------------------------- modes
def run_sim(engine, args):
    from vw.simulator import stream
    for event in stream(total=args.count, benign_ratio=config.SIM_BENIGN_RATIO,
                        seed=args.seed):
        result = engine.process(event)
        if result and result["verdict"] != "NORMAL" and not args.quiet:
            print_alert(event, result)
        if args.delay > 0:
            time.sleep(args.delay)


def run_pcap(engine, args):
    from vw.sniffer import read_pcap
    if not args.file:
        sys.exit("pcap mode requires --file")
    if not os.path.exists(args.file):
        sys.exit("pcap file not found: %s" % args.file)
    for event in read_pcap(args.file):
        result = engine.process(event)
        if result and result["verdict"] != "NORMAL" and not args.quiet:
            print_alert(event, result)


def run_live(engine, args):
    from vw.sniffer import live_capture

    def on_event(event):
        result = engine.process(event)
        if result and result["verdict"] != "NORMAL" and not args.quiet:
            print_alert(event, result)

    print(" live capture running... press Ctrl+C to stop\n")
    live_capture(iface=args.iface, count=args.count if args.count else 0,
                 on_event=on_event)


# ---------------------------------------------------------------- main
def main():
    ap = argparse.ArgumentParser(description="VeilWatcher covert channel detector")
    ap.add_argument("--mode", choices=["sim", "pcap", "live"], default="sim")
    ap.add_argument("--count", type=int, default=300,
                    help="how many events to process (in live mode 0 = unlimited)")
    ap.add_argument("--file", help="path to pcap file (pcap mode)")
    ap.add_argument("--iface", help="network interface (live mode), e.g. 'Wi-Fi'")
    ap.add_argument("--delay", type=float, default=config.SIM_DELAY,
                    help="pause between events in sim mode (for demos)")
    ap.add_argument("--seed", type=int, default=None,
                    help="random seed for the simulator (for repeatable demos)")
    ap.add_argument("--no-ml", action="store_true", help="do not use ML models")
    ap.add_argument("--no-db", action="store_true", help="do not save anything to the database")
    ap.add_argument("--reset", action="store_true",
                    help="delete the old database and start fresh")
    ap.add_argument("--quiet", action="store_true",
                    help="do not print every alert, only the final summary")
    args = ap.parse_args()

    if args.reset:
        if wipe_db_file():
            print("[INIT] old database deleted, fresh run.")

    print_banner(args.mode)

    db = None if args.no_db else Database()
    engine = Engine(db=db, use_ml=not args.no_ml, verbose=True)

    start = time.time()
    try:
        if args.mode == "sim":
            run_sim(engine, args)
        elif args.mode == "pcap":
            run_pcap(engine, args)
        else:
            run_live(engine, args)
    except KeyboardInterrupt:
        print("\n[STOP] stopped by user.")
    finally:
        elapsed = time.time() - start
        engine.finish()
        print_summary(engine, db, elapsed)
        if db is not None:
            db.close()


if __name__ == "__main__":
    main()
