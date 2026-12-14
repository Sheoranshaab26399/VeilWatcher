"""
scripts/generate_dataset.py
---------------------------
Builds the labelled dataset (CSV) used to train the ML models.

What it does: pull events from the simulator, extract features from each event,
and write features + label to a CSV. The feature order comes from
config.FEATURE_ORDER, so the columns are exactly the same in training and in
live detection (a very common mistake -- here the order comes from one place so
the problem does not arise).

How to run it (from inside the veilwatcher folder):
    python scripts/generate_dataset.py
    python scripts/generate_dataset.py --count 6000 --out data/dataset.csv

If you have a real pcap (from Wireshark), --pcap builds a dataset from it too,
but then you have to set the label yourself (it defaults to 0).
"""

import argparse
import csv
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import config
from vw.features import FeatureExtractor


def rows_from_simulator(count, benign_ratio, seed):
    from vw.simulator import stream
    fx = FeatureExtractor()
    for event in stream(total=count, benign_ratio=benign_ratio, seed=seed):
        feats = fx.extract(event)
        yield event, feats, event.get("label", 0)


def rows_from_pcap(path, label):
    from vw.sniffer import read_pcap
    fx = FeatureExtractor()
    for event in read_pcap(path):
        feats = fx.extract(event)
        yield event, feats, label


def main():
    ap = argparse.ArgumentParser(description="VeilWatcher dataset generator")
    ap.add_argument("--count", type=int, default=5000,
                    help="how many events to generate (sim mode)")
    ap.add_argument("--benign-ratio", type=float, default=config.SIM_BENIGN_RATIO)
    ap.add_argument("--seed", type=int, default=7, help="for a repeatable dataset")
    ap.add_argument("--pcap", help="build the dataset from this pcap file instead of sim")
    ap.add_argument("--label", type=int, default=0,
                    help="label for all events in the pcap (0=benign, 1=covert)")
    ap.add_argument("--out", default=config.DATASET_PATH)
    args = ap.parse_args()

    if args.pcap:
        gen = rows_from_pcap(args.pcap, args.label)
        source = "pcap: %s" % args.pcap
    else:
        gen = rows_from_simulator(args.count, args.benign_ratio, args.seed)
        source = "simulator (%d events, benign ratio %.2f)" % (args.count, args.benign_ratio)

    header = ["proto"] + config.FEATURE_ORDER + ["label"]
    n = 0
    counts = {0: 0, 1: 0}
    proto_counts = {}

    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
    with open(args.out, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(header)
        for event, feats, label in gen:
            row = [event.get("proto", "")] + [feats[k] for k in config.FEATURE_ORDER] + [label]
            w.writerow(row)
            n += 1
            counts[label] = counts.get(label, 0) + 1
            p = event.get("proto", "")
            proto_counts[p] = proto_counts.get(p, 0) + 1

    print("Source     : %s" % source)
    print("Dataset    : %s" % args.out)
    print("Rows       : %d" % n)
    print("Labels     : benign(0) = %d, covert(1) = %d" % (counts.get(0, 0), counts.get(1, 0)))
    print("Protocols  : %s" % ", ".join("%s=%d" % (k, v) for k, v in sorted(proto_counts.items())))
    print("Features   : %s" % ", ".join(config.FEATURE_ORDER))


if __name__ == "__main__":
    main()
