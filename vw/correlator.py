"""
correlator.py  (Phase 5 - cross-protocol correlation)
-----------------------------------------------------
Looking at a packet in isolation only tells you that one packet is weird. But in
a real exfiltration the attacker pushes data out of a single machine, a little at
a time, across different protocols -- sometimes DNS, sometimes ICMP, sometimes
HTTP. Each individual packet can look borderline, yet the pattern is clearly an
attack.

Detection methods in the literature are mostly limited to a single protocol, so
this pattern gets missed. This module covers exactly that gap: it keeps a small
sliding-window profile per source IP and looks at three things --

  1. Across how many different protocols this source went suspicious (multi-protocol)
  2. How many suspicious events arrived inside the sliding window (frequency / volume)
  3. How long the suspicious activity has been running continuously (sustained)

Combining all three it returns a bonus (0 to CORRELATION_MAX_BONUS) that gets
added to the scorer's score. This lets even a slow-and-low exfiltration gradually
cross the threshold.
"""

import time
from collections import defaultdict, deque

import config


class Correlator:
    def __init__(self, window_seconds=60, min_signal_score=None):
        """
        window_seconds  - the sliding window, in seconds, that we look at
        min_signal_score - only events above this score count as "suspicious"
        """
        self.window = window_seconds
        self.min_score = (min_signal_score if min_signal_score is not None
                          else config.MONITOR_THRESHOLD)
        # src -> deque of (ts, proto, score)
        self._hist = defaultdict(lambda: deque(maxlen=500))

    def _prune(self, src, now):
        h = self._hist[src]
        while h and (now - h[0][0]) > self.window:
            h.popleft()

    def observe(self, src, proto, ts, score):
        """Add a suspicious event to the window (low-score ones are ignored)."""
        if score >= self.min_score:
            self._hist[src].append((float(ts), proto, int(score)))

    def bonus(self, src, ts):
        """
        return: (bonus_points, notes_list)
        bonus 0..config.CORRELATION_MAX_BONUS
        """
        now = float(ts)
        self._prune(src, now)
        h = self._hist[src]
        if not h:
            return 0, []

        protos = {p for (_, p, _) in h}
        count = len(h)
        span = h[-1][0] - h[0][0]

        notes = []
        bonus = 0.0
        maxb = config.CORRELATION_MAX_BONUS

        # ---- 1. multi-protocol (strongest signal) : max 50% of bonus ----
        if len(protos) >= 3:
            bonus += maxb * 0.50
            notes.append("The same source shows suspicious activity on three protocols (%s)"
                         % ", ".join(sorted(protos)))
        elif len(protos) == 2:
            bonus += maxb * 0.30
            notes.append("The same source shows suspicious activity on two protocols (%s)"
                         % ", ".join(sorted(protos)))

        # ---- 2. frequency : max 30% ----
        if count >= 10:
            bonus += maxb * 0.30
            notes.append("%d suspicious events in the last %ds" % (count, self.window))
        elif count >= 5:
            bonus += maxb * 0.15
            notes.append("%d suspicious events in the last %ds" % (count, self.window))

        # ---- 3. sustained activity : max 20% ----
        if span >= self.window * 0.5 and count >= 5:
            bonus += maxb * 0.20
            notes.append("Activity has been running continuously for %.0fs" % span)

        return int(round(min(bonus, maxb))), notes

    # ---------- reporting helpers (used by the dashboard/DB) ----------
    def profile(self, src, ts=None):
        """Current window summary for a single source."""
        now = float(ts if ts is not None else time.time())
        self._prune(src, now)
        h = self._hist[src]
        if not h:
            return {"src": src, "events": 0, "protocols": [], "max_score": 0}
        return {
            "src": src,
            "events": len(h),
            "protocols": sorted({p for (_, p, _) in h}),
            "max_score": max(s for (_, _, s) in h),
        }

    def active_sources(self):
        return [s for s, h in self._hist.items() if h]
