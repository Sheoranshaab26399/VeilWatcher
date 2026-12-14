"""
scripts/benchmark.py
--------------------
Putting a single seed's result in the report is not okay -- it looks like
cherry-picking (and it is). This script runs the simulation over several
different seeds and gives the average + range of every metric. Use these numbers
in the report/paper.

How to run it (from inside the veilwatcher folder):
    python scripts/benchmark.py
    python scripts/benchmark.py --runs 10 --count 600
    python scripts/benchmark.py --no-ml

Important: this script does not touch the database and does not overwrite
baseline.json. Every run starts from a completely fresh baseline, otherwise the
first run's learned baseline would affect the next run and the runs would not
stay independent.
"""

import argparse
import os
import statistics
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import config
from vw.baseline import Baseline
from vw.engine import Engine
from vw.simulator import stream


def one_run(seed, count, use_ml):
    """Runs a full simulation on one seed and returns the metrics."""
    eng = Engine(db=None, use_ml=use_ml, verbose=False, learn_baseline=True)

    # Fresh baseline. The Engine constructor loads the old baseline from disk
    # (which is correct in normal operation -- adaptivity should carry forward),
    # but in the benchmark every run must be independent.
    eng.baseline = Baseline()

    for event in stream(total=count, benign_ratio=config.SIM_BENIGN_RATIO, seed=seed):
        eng.process(event)

    m = eng.metrics()
    sm = eng.source_metrics()
    if m is None or sm is None:
        return None

    n_att = len(sm["attackers"])
    n_ben = len(sm["benign_hosts"])

    # Total covert packets = those analyzed (TP+FN) + those stopped by the block.
    covert_total = m["tp"] + m["fn"] + eng.stats["prevented"]
    handled = m["tp"] + eng.stats["prevented"]

    return {
        "seed": seed,
        "accuracy": m["accuracy"],
        "precision": m["precision"],
        "recall": m["recall"],
        "f1": m["f1"],
        "fpr": m["fpr"],
        "tp": m["tp"], "fp": m["fp"], "tn": m["tn"], "fn": m["fn"],
        "prevented": eng.stats["prevented"],
        "collateral": eng.stats["collateral"],
        # "coverage" = how many covert packets were either detected or blocked.
        # This differs from per-packet recall and shows the value of mitigation.
        "coverage": handled / covert_total if covert_total else 0.0,
        "att_detected": len(sm["attackers_detected"]),
        "att_total": n_att,
        "ben_blocked": len(sm["benign_blocked"]),
        "ben_total": n_ben,
    }
    # NOTE: we deliberately do not call eng.finish() -- it would write
    # baseline.json to disk, and the benchmark's baseline would overwrite your
    # real run's baseline.


def col(rows, key):
    return [r[key] for r in rows]


def line(label, values, fmt="%.3f"):
    """Prints one metric's mean and range."""
    lo, hi = min(values), max(values)
    mean = statistics.mean(values)
    sd = statistics.pstdev(values) if len(values) > 1 else 0.0
    print(("   %-22s " + fmt + "   (range " + fmt + " - " + fmt + ",  sd " + fmt + ")")
          % (label, mean, lo, hi, sd))


def main():
    ap = argparse.ArgumentParser(description="VeilWatcher multi-seed benchmark")
    ap.add_argument("--runs", type=int, default=5, help="how many different seeds to run on")
    ap.add_argument("--count", type=int, default=400, help="events per run")
    ap.add_argument("--start-seed", type=int, default=1, help="first seed")
    ap.add_argument("--no-ml", action="store_true", help="do not use the ML models")
    args = ap.parse_args()

    use_ml = not args.no_ml
    print("=" * 74)
    print(" VeilWatcher benchmark  --  %d runs x %d events, ML %s"
          % (args.runs, args.count, "on" if use_ml else "off"))
    print("=" * 74)

    rows = []
    for i in range(args.runs):
        seed = args.start_seed + i
        r = one_run(seed, args.count, use_ml)
        if r is None:
            print(" seed %d: no labelled data found, skipping" % seed)
            continue
        rows.append(r)
        print(" seed %-4d acc %.3f  prec %.3f  rec %.3f  f1 %.3f  fpr %.3f   "
              "TP=%-3d FP=%-3d FN=%-3d  prevented=%-3d collateral=%d"
              % (r["seed"], r["accuracy"], r["precision"], r["recall"], r["f1"],
                 r["fpr"], r["tp"], r["fp"], r["fn"], r["prevented"], r["collateral"]))

    if not rows:
        print(" Nothing ran.")
        return 1

    print("\n" + "-" * 74)
    print(" AVERAGE over %d runs  (put this in the report)" % len(rows))
    print("-" * 74)
    print("\n  Per packet:")
    line("accuracy", col(rows, "accuracy"))
    line("precision", col(rows, "precision"))
    line("recall", col(rows, "recall"))
    line("f1 score", col(rows, "f1"))
    line("false positive rate", col(rows, "fpr"))

    print("\n  Detection + mitigation together:")
    line("covert coverage", col(rows, "coverage"))
    print("     (covert packets that were either detected or stopped by the block)")
    line("collateral packets", [float(x) for x in col(rows, "collateral")], "%.1f")

    print("\n  Per source:")
    att = col(rows, "att_detected")
    att_t = col(rows, "att_total")
    ben_b = col(rows, "ben_blocked")
    ben_t = col(rows, "ben_total")
    print("   attacker hosts detected   %.2f / %.2f  (caught all in %d of %d runs)"
          % (statistics.mean(att), statistics.mean(att_t), len(rows),
             sum(1 for r in rows if r["att_detected"] == r["att_total"])))
    print("   genuine hosts blocked     %.2f / %.2f  (zero in %d of %d runs)"
          % (statistics.mean(ben_b), statistics.mean(ben_t), len(rows),
             sum(1 for r in rows if r["ben_blocked"] == 0)))

    print("\n" + "=" * 74)
    print(" These numbers are on the simulator's traffic. On a real network the")
    print(" thresholds (in config.py and vw/rules.py) will need re-tuning.")
    print("=" * 74)
    return 0


if __name__ == "__main__":
    sys.exit(main())
