"""
baseline.py  (Phase 3)
----------------------
Adaptive baseline. It keeps learning the normal range of every feature in every
"context" (a running mean and variance) and reports how far the current value is
from normal (the deviation).

What is a context?
  - for ICMP / HTTP  -> just the protocol
  - for DNS          -> protocol + registered domain (e.g. "DNS|av-cloud.net")

Keeping DNS per-domain was essential. The reason: CDN and antivirus services
actually send hashes inside subdomains ("a3f9c2e81b4d.lookup.av-cloud.net").
This looks exactly like DNS tunneling -- a long random string, every query
unique. If the baseline lived only at the "DNS" level, these would always show
deviation and produce false alerts every day.

With a per-domain baseline the system learns that domain's own normal after the
first 4-5 queries, and stops alerting on it. An attacker's domain is new and its
traffic scores high, so it never even enters the baseline -- which also protects
against poisoning.

Why EWMA (exponentially weighted moving average)?
  - A network's normal behaviour changes over time (day/night, different load).
  - EWMA gradually forgets old data and adapts to the new.
  - Unlike a fixed threshold it tunes itself on every network.

Two-phase variance (warmup + EWMA) -- a fix we found during testing:
  In the earlier version we initialized the variance straight to 1.0 and ran
  EWMA. The problem was that EWMA takes ~1/alpha (i.e. 20+) samples to bring the
  variance close to the truth. Before that, every feature's std looked like ~1.0
  whether its real spread was 0.1 or 10. The result: if subdomain_len went from
  20 to 24 the z-score still came out 4 and the deviation 1.0 -- every CDN
  lookup became a false positive.
  Now for the first `warmup` samples we keep the exact sample variance
  (Welford's algorithm), and only after that does EWMA take over. Until warmup
  completes we report no deviation at all.

Important: the baseline must only be updated when the traffic looks normal.
Otherwise an attacker sends its own traffic and turns the baseline into
"normal". engine.py makes that decision (see: should_learn()).
"""

import json
import math
import os

import config


class Baseline:
    def __init__(self, alpha=None, cap=None, warmup=None, max_keys=5000):
        self.alpha = alpha if alpha is not None else config.BASELINE_ALPHA
        self.cap = cap if cap is not None else config.DEVIATION_CAP
        self.floor = config.DEVIATION_FLOOR
        # we keep exact variance for this many samples; below this much data we
        # report no deviation (otherwise every new context alerts constantly)
        self.warmup = warmup if warmup is not None else config.BASELINE_WARMUP

        self.max_keys = max_keys       # memory bound (for very many domains)
        # stats[key][feature] = {"mean": .., "var": .., "m2": .., "n": ..}
        self.stats = {}

    # ---------- computing the deviation ----------
    def deviation(self, key, feats):
        """
        Returns a single 0..1 signal: how far this event's features are from the
        baseline. For a new context (whose warmup is not complete) it returns 0.0
        (neutral) -- i.e. "we do not know yet", not suspicious.
        """
        pstats = self.stats.get(key)
        if not pstats:
            return 0.0

        zscores = []
        for f, val in feats.items():
            s = pstats.get(f)
            if not s or s["n"] < self.warmup:      # not enough data yet, skip
                continue
            std = math.sqrt(s["var"]) if s["var"] > 1e-9 else 0.0
            # relative floor: in a perfectly stable feature even a 0.0001
            # difference made z=1000. So we never let std go below 2% of the mean.
            std = max(std, 0.02 * abs(s["mean"]))
            if std <= 0.0:
                continue                            # truly constant feature -- skip
            z = abs(val - s["mean"]) / std
            # 2-sigma rule: in a normal distribution ~95% of the data sits within
            # 2 std of the mean. So we treat z <= floor as completely normal (0
            # deviation), and ramp between floor and cap.
            # Earlier we divided z/cap directly, which made even z=1 (perfectly
            # normal) produce a 0.25 signal -- so every normal packet looked a
            # little suspicious, and those small scores added up to false
            # positives.
            if z <= self.floor:
                zscores.append(0.0)
            else:
                zscores.append(min((z - self.floor) / (self.cap - self.floor), 1.0))

        if not zscores:
            return 0.0
        # take the average of the 3 most-deviating features, so a big jump in one
        # or two features shows up in the signal.
        zscores.sort(reverse=True)
        top = zscores[:3]
        return round(sum(top) / len(top), 4)

    # ---------- updating the baseline ----------
    def update(self, key, feats):
        """Call this only with normal-looking traffic (engine.py handles that)."""
        if key not in self.stats and len(self.stats) >= self.max_keys:
            return                      # memory bound crossed, skip the new context
        pstats = self.stats.setdefault(key, {})
        for f, val in feats.items():
            val = float(val)
            s = pstats.get(f)
            if s is None:
                pstats[f] = {"mean": val, "var": 0.0, "m2": 0.0, "n": 1}
                continue

            s["n"] += 1
            if s["n"] <= self.warmup:
                # Welford's online algorithm -- exact running mean and variance.
                # (m2 is read with .get so that a saved baseline.json in the old
                #  format also loads without crashing)
                delta = val - s["mean"]
                s["mean"] += delta / s["n"]
                s["m2"] = s.get("m2", 0.0) + delta * (val - s["mean"])
                s["var"] = s["m2"] / (s["n"] - 1)
            else:
                # warmup done -> now adapt gradually with EWMA
                a = self.alpha
                old_mean = s["mean"]
                s["mean"] = (1 - a) * old_mean + a * val
                s["var"] = (1 - a) * (s["var"] + a * (val - old_mean) ** 2)

    # ---------- for debugging / the report ----------
    def contexts(self):
        """Which contexts have been learned and from how many samples."""
        out = []
        for key, pstats in self.stats.items():
            n = max((s["n"] for s in pstats.values()), default=0)
            out.append((key, n))
        return sorted(out, key=lambda kv: -kv[1])

    # ---------- save / load to disk (keep adaptivity between runs) ----------
    def save(self, path=None):
        path = path or config.BASELINE_PATH
        with open(path, "w") as f:
            json.dump(self.stats, f, indent=2)

    def load(self, path=None):
        path = path or config.BASELINE_PATH
        if os.path.exists(path):
            with open(path) as f:
                self.stats = json.load(f)
        return self
