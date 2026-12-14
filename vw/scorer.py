"""
scorer.py  (Phase 5 - explainable risk scoring)
-----------------------------------------------
The most important module. The other detectors each produce their own signal
(rule engine, Random Forest, Isolation Forest, adaptive baseline, payload
analysis). This module merges them into a single 0-100 risk score, and along
with it explains why the score came out that high (top reasons).

This is the direct answer to our research gap: most of the literature only gives
a binary alert ("covert / not covert"), which gives the analyst neither a
priority nor a reason. Here every alert carries a number and a breakdown behind
it, so a mitigation decision can be made automatically.

Formula:
    score = ( sum over components of  weight[c] * signal[c] ) / sum(active weights) * 100

If a component is not available (for example the ML model is not trained), we
drop its weight and normalize over the remaining weights. This keeps the
meaning of the score the same -- it does not get artificially lowered.
"""

import config

# component -> display name shown to the user
LABELS = {
    "rules":     "Rule engine",
    "ml":        "Random Forest",
    "isolation": "Isolation Forest",
    "baseline":  "Baseline deviation",
    "payload":   "Payload content",
}


def payload_signal(feats):
    """
    How much the payload looks like 'hidden data', 0..1.

    There are two ways a payload becomes suspicious:
      (a) the content looks random  -> entropy high AND pattern_score low
      (b) the content is an encoded blob -> encoding_score high

    Correcting the entropy with pattern_score is essential. A normal ping's
    padding is "abcdefghijklmnop..." -- every character is different so the
    Shannon entropy comes out high, but this is not random data at all. Without
    this correction every normal ping became a false positive.

    Finally we weight by length -- no data is exfiltrated through a 2-character
    high-entropy payload.
    """
    ent_norm = min(feats.get("entropy", 0.0) / 5.0, 1.0)     # ~5 bits/char = near random
    randomness = ent_norm * (1.0 - 0.8 * feats.get("pattern_score", 0.0))
    enc = feats.get("encoding_score", 0.0)
    length_factor = min(feats.get("payload_len", 0.0) / 40.0, 1.0)
    return round(max(randomness, enc) * length_factor, 4)


class RiskScorer:
    def __init__(self, weights=None):
        self.weights = dict(weights or config.WEIGHTS)

    def score(self, feats, rule_signal, rule_hits, ml_signal=None,
              iso_signal=None, baseline_signal=0.0, rule_engine=None):
        """
        return: dict {
            "score": 0..100 int,
            "components": {name: {"signal":..,"weight":..,"points":..}},
            "reasons": [top human-readable reasons],
        }
        ml_signal / iso_signal being None means that component is not available.
        """
        signals = {
            "rules":     rule_signal,
            "payload":   payload_signal(feats),
            "baseline":  baseline_signal,
        }
        if ml_signal is not None:
            signals["ml"] = ml_signal
        if iso_signal is not None:
            signals["isolation"] = iso_signal

        active_weight = sum(self.weights[c] for c in signals)
        if active_weight <= 0:
            active_weight = 1.0

        components = {}
        total = 0.0
        for c, sig in signals.items():
            w = self.weights[c]
            pts = (w * sig) / active_weight * 100.0
            total += pts
            components[c] = {
                "signal": round(float(sig), 4),
                "weight": w,
                "points": round(pts, 2),
            }

        score = int(round(min(max(total, 0.0), 100.0)))

        # ---- evidence score: the same score, minus the baseline component ----
        # This is needed for the baseline's learning decision. If we looked at the
        # final score to decide "should we learn or not", a circular loop would
        # form: baseline said "deviating" -> score high -> "do not learn" ->
        # baseline stays wrong forever. So the learning decision is based only on
        # evidence that did NOT come from the baseline (rules + ML + payload).
        ev_weight = active_weight - self.weights["baseline"]
        if ev_weight > 0:
            ev_points = sum(c["points"] for n, c in components.items() if n != "baseline")
            evidence = int(round(min(ev_points * active_weight / ev_weight, 100.0)))
        else:
            evidence = score

        return {
            "score": score,
            "evidence_score": evidence,
            "components": components,
            "reasons": self._reasons(components, rule_hits, rule_engine),
        }

    # ---------- explainability ----------
    def _reasons(self, components, rule_hits, rule_engine):
        """
        Builds the top 3 reasons: the components that contributed the most
        points, and if the rule engine caught something, its actual rule
        descriptions.
        """
        reasons = []

        # the rule engine's reasons are the most specific -> show them first
        if rule_hits and rule_engine is not None:
            for text in rule_engine.explain(rule_hits)[:2]:
                reasons.append(text)

        ranked = sorted(components.items(), key=lambda kv: kv[1]["points"], reverse=True)
        for name, c in ranked:
            if c["points"] < 5:
                continue
            if name == "rules" and reasons:
                continue          # already covered above
            reasons.append("%s contributed %.0f/100 points (signal %.2f)"
                           % (LABELS.get(name, name), c["points"], c["signal"]))
            if len(reasons) >= 4:
                break

        if not reasons:
            reasons.append("No strong indicator -- looks like normal traffic")
        return reasons[:4]

    # ---------- applying the correlation bonus ----------
    @staticmethod
    def apply_bonus(score, bonus):
        """Add the correlation bonus, without going above 100."""
        return int(round(min(score + bonus, 100)))

    # ---------- decision ----------
    @staticmethod
    def verdict(score):
        if score >= config.BLOCK_THRESHOLD:
            return "BLOCK"
        if score >= config.MONITOR_THRESHOLD:
            return "MONITOR"
        return "NORMAL"
