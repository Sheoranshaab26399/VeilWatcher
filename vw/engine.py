"""
engine.py  (Phase 7 - orchestration)
------------------------------------
This is the "brain" of the whole VeilWatcher system. For every event it runs all
pipeline steps in the correct order:

    event -> features -> [rules | RF | IsolationForest | baseline] -> risk score
          -> cross-protocol correlation -> final score -> response -> DB + evidence

It is kept separate from main.py because main.py only decides "where the traffic
comes from" (sim / pcap / live). The detection logic lives here, so later the
dashboard can simply import and use this same Engine class -- no need to write
separate code.
"""

import config
from vw import file_inspector
from vw.baseline import Baseline
from vw.correlator import Correlator
from vw.features import FeatureExtractor, registered_domain
from vw.ml_models import MLDetector
from vw.responder import Responder
from vw.rules import RuleEngine
from vw.scorer import RiskScorer


def baseline_key(event):
    """
    Decides which context the baseline should learn for.

    For DNS we learn per-domain, because every domain has its own normal pattern
    -- long hash subdomains of "av-cloud.net" are normal for it, while for
    "google.com" they would be completely abnormal. Keeping a single global "DNS"
    baseline used to make CDN/antivirus lookups always false positive.
    """
    proto = event.get("proto", "")
    if proto == "DNS":
        qname = (event.get("qname") or event.get("payload") or "")
        return "DNS|" + registered_domain(qname)
    return proto


def should_learn(src, rule_signal, result, responder):
    """
    Whether the baseline should learn from this event.

    Three conditions -- all three must hold:
      1. the rule engine did not call it strongly suspicious (rule_signal is low)
      2. the evidence score without baseline did not reach block level
      3. this source has never been blocked before (never learn from a known offender)

    Note: here we use `evidence_score`, not `score`. If we looked at the final
    score (which includes the baseline's own contribution) a circular loop would
    form: baseline says "deviating" -> score high -> "don't learn" -> baseline
    never converges. In testing exactly this was happening -- CDN/antivirus
    hashed DNS lookups became permanently false positive.
    """
    if rule_signal >= config.LEARN_RULE_SIGNAL_MAX:
        return False
    if result.get("evidence_score", result["score"]) >= config.BLOCK_THRESHOLD:
        return False
    return not responder.is_offender(src)


class Engine:
    def __init__(self, db=None, use_ml=True, verbose=True, learn_baseline=True):
        self.db = db
        self.verbose = verbose
        self.learn_baseline = learn_baseline

        self.features = FeatureExtractor()
        self.rules = RuleEngine()
        self.baseline = Baseline().load()
        self.scorer = RiskScorer()
        self.correlator = Correlator()
        self.responder = Responder(db=db, verbose=verbose)
        self.ml = MLDetector(verbose=verbose) if use_ml else None

        # run stats (for printing the summary at the end)
        self.stats = {
            "total": 0, "dropped": 0, "alerts": 0, "blocked": 0,
            "tp": 0, "fp": 0, "tn": 0, "fn": 0,   # only filled when labelled data exists
            "labelled": 0,
            "prevented": 0,     # covert packets stopped because of a block
            "collateral": 0,    # benign packets stopped because of a block
        }
        self.alerts = []      # (score, event, result, action) -- to show the last few
        # source-level tracking: which host was actually an attacker, and which
        # hosts we ever flagged/blocked. This is different from per-packet
        # metrics -- see the source_metrics() docstring.
        self.src_truth = {}       # src -> 1 if any packet from that src was covert
        self.src_flagged = set()  # src -> ever became MONITOR/BLOCK
        self.src_blocked = set()  # src -> ever became BLOCK/PERMANENT_BLOCK

    # ------------------------------------------------------------
    def process(self, event):
        """
        Runs one event through the entire pipeline.
        return: result dict (score, verdict, action, reasons, ...) or None if the
                packet came from a blocked source (was dropped).
        """
        self.stats["total"] += 1
        src = event.get("src", "")
        ts = event.get("ts", 0.0)

        # ---- 0. already blocked source? drop the packet, no need to process
        #         further -- the mitigation has already done its job.
        if self.responder.is_blocked(src, ts):
            self.stats["dropped"] += 1
            self.responder.note_dropped(src)
            # These packets do NOT go into detection metrics. Why: our detector
            # never even classified them, they were already stopped by the block.
            # Counting them as "TP" would falsely inflate the metrics. So we count
            # them separately -- this shows the real benefit of mitigation.
            label = event.get("label")
            if label == 1:
                self.stats["prevented"] += 1
            elif label == 0:
                self.stats["collateral"] += 1
            if label is not None:
                self.src_truth[src] = max(self.src_truth.get(src, 0), int(label))
            if self.verbose:
                print("[DROP] %s packet came from a blocked source -- discard" % src)
            return None

        # ---- 1. features
        feats = self.features.extract(event)

        # ---- 2. detection signals
        rule_signal, rule_hits, rule_info = self.rules.evaluate(event, feats)
        bkey = baseline_key(event)
        baseline_signal = self.baseline.deviation(bkey, feats)

        ml_signal = iso_signal = None
        if self.ml is not None and self.ml.available():
            ml_signal, iso_signal = self.ml.signals(feats)

        # ---- 3. risk score (explainable)
        result = self.scorer.score(
            feats, rule_signal, rule_hits,
            ml_signal=ml_signal, iso_signal=iso_signal,
            baseline_signal=baseline_signal, rule_engine=self.rules,
        )
        base_score = result["score"]

        # ---- 4. cross-protocol correlation
        self.correlator.observe(src, event.get("proto", ""), ts, base_score)
        bonus, notes = self.correlator.bonus(src, ts)
        final_score = RiskScorer.apply_bonus(base_score, bonus) if bonus else base_score

        # ---- 4b. file content inspection (mentor feedback, Phase 9) ----
        # If the event includes file_content, check it for sensitive content. We
        # run this AFTER network detection and add it as an additive bonus -- it
        # does not change the weighted score.
        finfo = file_inspector.inspect_file(event)
        result["file_inspection"] = finfo
        file_bonus = 0
        if finfo.get("sensitive"):
            high = {"aws_key", "api_key", "password", "private_key", "bearer_token"}
            if high & set(finfo["categories"]):
                file_bonus = config.FILE_BONUS_HIGH
            else:
                file_bonus = config.FILE_BONUS_LOW
            final_score = RiskScorer.apply_bonus(final_score, file_bonus)

        result.update({
            "base_score": base_score,
            "correlation_bonus": bonus,
            "correlation_notes": notes,
            "file_bonus": file_bonus,
            "score": final_score,
            "features": feats,
            "rule_hits": rule_hits,
            "rule_info": rule_info,
        })
        if notes:
            result["reasons"] = (result["reasons"] + notes)[:5]
        if finfo.get("sensitive"):
            result["reasons"] = (finfo["reasons"] + result["reasons"])[:5]

        verdict = RiskScorer.verdict(final_score)
        result["verdict"] = verdict

        # ---- 5. response
        decision = self.responder.handle(src, final_score, ts, event.get("proto"),
                                         result["reasons"])
        result["action"] = decision["action"]
        result["offence_count"] = decision["hits"]

        # ---- 6. adaptive baseline: learn only from normal traffic (to guard
        #        against poisoning). See the should_learn() docstring for details.
        if self.learn_baseline and should_learn(src, rule_signal, result, self.responder):
            self.baseline.update(bkey, feats)

        # ---- 7. storage + evidence
        if self.db is not None:
            event_id = self.db.insert_event(event, result, verdict, result["action"])
            if verdict != "NORMAL":
                self.db.insert_evidence(event_id, event, result, result["action"])

        # ---- 8. stats
        self._update_stats(event, result, verdict)
        return result

    # ------------------------------------------------------------
    def _update_stats(self, event, result, verdict):
        src = event.get("src", "")
        label = event.get("label")
        if label is not None:
            self.src_truth[src] = max(self.src_truth.get(src, 0), int(label))

        if verdict != "NORMAL":
            self.stats["alerts"] += 1
            self.alerts.append((result["score"], event, result, result["action"]))
            self.src_flagged.add(src)
        if "BLOCK" in result["action"]:
            self.stats["blocked"] += 1
            self.src_blocked.add(src)

        if label is None:
            return
        self.stats["labelled"] += 1
        flagged = verdict != "NORMAL"
        if label == 1 and flagged:
            self.stats["tp"] += 1
        elif label == 1 and not flagged:
            self.stats["fn"] += 1
        elif label == 0 and flagged:
            self.stats["fp"] += 1
        else:
            self.stats["tn"] += 1

    # ------------------------------------------------------------
    def source_metrics(self):
        """
        Source (host) level detection. This asks a different question than
        per-packet metrics: "which host was an attacker, and did we catch it?"

        It is important to look at this separately because per-packet recall
        understates the system. As soon as one attacker is blocked, all its
        remaining packets get dropped -- those packets are not counted as 'TP'
        (and should not be, otherwise the metrics would look falsely good). But
        operationally what matters is whether the attacker host was detected, and
        whether any genuine host got blocked by mistake.
        """
        if not self.src_truth:
            return None
        attackers = {s for s, lab in self.src_truth.items() if lab == 1}
        benign = {s for s, lab in self.src_truth.items() if lab == 0}
        return {
            "attackers": sorted(attackers),
            "attackers_detected": sorted(attackers & self.src_flagged),
            "attackers_blocked": sorted(attackers & self.src_blocked),
            "benign_hosts": sorted(benign),
            "benign_flagged": sorted(benign & self.src_flagged),
            "benign_blocked": sorted(benign & self.src_blocked),
        }

    # ------------------------------------------------------------
    def metrics(self):
        """
        Detection quality -- only over the packets the detector actually analyzed.
        Packets dropped after a block are not included here (they have separate
        counters: prevented / collateral).

        NOTE: these numbers are calculated from this run's actual data -- no
        hardcoded values.
        """
        s = self.stats
        tp, fp, tn, fn = s["tp"], s["fp"], s["tn"], s["fn"]
        total = tp + fp + tn + fn
        if total == 0:
            return None
        precision = tp / (tp + fp) if (tp + fp) else 0.0
        recall = tp / (tp + fn) if (tp + fn) else 0.0
        f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
        return {
            "accuracy": (tp + tn) / total,
            "precision": precision,
            "recall": recall,
            "f1": f1,
            "fpr": fp / (fp + tn) if (fp + tn) else 0.0,
            "tp": tp, "fp": fp, "tn": tn, "fn": fn,
        }

    def finish(self):
        """Save the baseline so the next run's adaptivity carries forward."""
        self.baseline.save()
        if self.db is not None:
            self.db.commit()
