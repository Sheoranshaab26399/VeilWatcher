"""
rules.py  (Phase 4 - rule engine)
---------------------------------
This is the "expert knowledge" part. Before ML, we run simple, interpretable
rules that catch the known signatures of covert channels. The benefit is that
every alert comes with a human-readable reason (not just "the model said so"),
and the system keeps working even when the ML model is not trained yet.

There are two kinds of rules:
  1. Per-packet rules  -> decide from a single packet's features (entropy, long
                          DNS subdomain, base64 payload, large data in ping, etc.)
  2. Timing rule       -> looks at the gap between a source's last N packets.
                          Covert timing channels have very regular gaps (low
                          variance), whereas a normal user's traffic is bursty
                          and irregular. [the regularity idea from Cabuk et al. 2004]

Each rule has a weight (how strong an indicator it is). The output is a 0..1
signal = sum of the weights of the rules that hit / total weight. scorer.py uses
this downstream.
"""

import statistics
from collections import defaultdict, deque

# ---- thresholds in one place so tuning stays easy ----
TH = {
    "dns_subdomain_len": 30,     # a single label of 30+ chars looks like tunneling
    "dns_num_labels": 5,         # far too many labels
    "dns_entropy": 3.8,          # random-looking name
    "dns_unique_ratio": 0.9,     # almost all queries unique -> cache-miss pattern
    "dns_burst": 10,             # a single source sent this many unique queries to
                                 # a single domain within 60s. A normal host does
                                 # 2-3 lookups to a CDN/antivirus domain; with
                                 # tunneling a new query goes out for every chunk,
                                 # so this number climbs fast.
                                 # NOTE: we tuned this value on our lab traffic.
                                 # Before deploying on a real network, watch the
                                 # normal traffic and set it again.

    "icmp_payload_len": 48,      # normal ping data is 32-48 bytes
    "icmp_entropy": 4.0,
    "http_entropy": 4.5,
    "encoding_score": 0.85,      # payload is clearly a base64/hex blob.
                                 # When it was 0.75, the 24-char hex hash lookups
                                 # of CDN/antivirus were also hitting (encoding_score
                                 # grows with length: 24/32 = 0.75). At 0.85 only
                                 # ~28+ char blobs match, which is what real
                                 # exfiltration needs.

    "printable_low": 0.85,       # binary-ish data inside a text protocol
    "pattern_max": 0.5,          # more pattern than this = fixed padding, not random.
                                 # the entropy rules sit behind this gate (otherwise
                                 # a normal ping's "abcdef..." padding also shows high
                                 # entropy and causes a false positive)
    "timing_min_samples": 6,     # this many packets needed for the regularity check
    "timing_cv": 0.15,           # coefficient of variation below this = suspiciously regular
    "timing_max_gap": 5.0,       # gaps larger than 5s are not counted in regularity
}

# rule name -> (weight, description)
RULE_WEIGHTS = {
    "dns_long_subdomain":  (1.0, "DNS name contains a very long subdomain label"),
    "dns_many_labels":     (0.5, "DNS name has more labels than normal"),
    "dns_high_entropy":    (0.8, "DNS query contains high-entropy (random-looking) content"),
    "dns_all_unique":      (0.7, "Almost all queries to a single domain are unique (cache bypass)"),
    "dns_domain_burst":    (1.2, "A single source sent many unique queries to one domain"),
    "icmp_large_payload":  (0.9, "ICMP payload larger than a normal ping"),
    "icmp_high_entropy":   (0.8, "ICMP payload has high entropy (random/encoded data)"),
    "http_high_entropy":   (0.7, "HTTP payload has high entropy"),
    "encoded_payload":     (1.0, "Payload looks like a base64/hex encoded blob"),
    "low_printable":       (0.5, "Non-printable (binary) data in a text protocol"),
    "regular_timing":      (1.0, "Packet timing is suspiciously regular (timing channel)"),
}
_TOTAL_WEIGHT = sum(w for w, _ in RULE_WEIGHTS.values())


class RuleEngine:
    """Keeps per-source timing history and evaluates rules on every event."""

    def __init__(self, history=12):
        # src -> last N inter-arrival times
        self._iat_hist = defaultdict(lambda: deque(maxlen=history))

    # ---------- timing / regularity ----------
    def _timing_hit(self, src, iat):
        """
        True if this source's recent gaps are very regular.
        Regularity measure: coefficient of variation (stdev / mean). The lower it
        is, the more machine-generated it looks. Human traffic is irregular.
        """
        if 0 < iat <= TH["timing_max_gap"]:
            self._iat_hist[src].append(iat)

        gaps = list(self._iat_hist[src])
        if len(gaps) < TH["timing_min_samples"]:
            return False, None

        mean = statistics.fmean(gaps)
        if mean <= 0:
            return False, None
        cv = statistics.pstdev(gaps) / mean
        return cv < TH["timing_cv"], round(cv, 4)

    # ---------- main entry ----------
    def evaluate(self, event, feats):
        """
        return: (signal, hits, info)
            signal - 0..1 float, how strongly the rules flagged it as suspicious
            hits   - list of rule names that triggered
            info   - extra details (like the timing cv) for dashboard/evidence
        """
        proto = event.get("proto", "")
        hits = []
        info = {}

        # common gate for the entropy rules: the payload must not be a fixed
        # pattern (padding). This keeps "high entropy" meaning "random data".
        looks_random = feats["pattern_score"] < TH["pattern_max"]

        # ---- DNS rules ----
        if proto == "DNS":
            if feats["subdomain_len"] >= TH["dns_subdomain_len"]:
                hits.append("dns_long_subdomain")
            if feats["num_labels"] >= TH["dns_num_labels"]:
                hits.append("dns_many_labels")
            if feats["entropy"] >= TH["dns_entropy"] and looks_random:
                hits.append("dns_high_entropy")
            # only check the unique ratio once a little history has built up
            if feats["unique_ratio"] >= TH["dns_unique_ratio"] and feats["num_labels"] >= 3:
                hits.append("dns_all_unique")
            # strongest DNS tunneling indicator: one source + one domain with
            # many unique queries (a new query for every chunk)
            if feats.get("dns_burst", 0.0) >= TH["dns_burst"]:
                hits.append("dns_domain_burst")

        # ---- ICMP rules ----
        elif proto == "ICMP":
            if feats["payload_len"] > TH["icmp_payload_len"]:
                hits.append("icmp_large_payload")
            if feats["entropy"] >= TH["icmp_entropy"] and looks_random:
                hits.append("icmp_high_entropy")

        # ---- HTTP rules ----
        elif proto == "HTTP":
            if feats["entropy"] >= TH["http_entropy"] and looks_random:
                hits.append("http_high_entropy")

        # ---- protocol-independent payload rules ----
        if feats["encoding_score"] >= TH["encoding_score"]:
            hits.append("encoded_payload")
        if feats["payload_len"] > 0 and feats["printable_ratio"] < TH["printable_low"]:
            hits.append("low_printable")

        # ---- timing rule ----
        timing, cv = self._timing_hit(event.get("src", ""), feats["iat"])
        if cv is not None:
            info["timing_cv"] = cv
        if timing:
            hits.append("regular_timing")

        # ---- weighted signal ----
        got = sum(RULE_WEIGHTS[h][0] for h in hits)
        signal = round(min(got / _TOTAL_WEIGHT * 2.0, 1.0), 4)
        # why *2.0: in one event all 10 rules never hit at once (the DNS rules and
        # the ICMP rules are mutually exclusive). So the realistic max is ~half,
        # and we scale it to bring the signal into the 0..1 range.

        info["rule_hits"] = hits
        return signal, hits, info

    def explain(self, hits):
        """Turns rule names into readable reasons (for alerts/report)."""
        return [RULE_WEIGHTS[h][1] for h in hits if h in RULE_WEIGHTS]
