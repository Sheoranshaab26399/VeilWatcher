"""
scripts/selftest.py
-------------------
VeilWatcher's self-test. It checks each module individually and finally runs the
whole pipeline end-to-end once.

How to run it (from inside the veilwatcher folder):
    python scripts/selftest.py

Why this exists:
  1. After any code change, a single command tells you whether something broke.
     Running the whole demo and checking by eye each time was not practical.
  2. For the report/viva this is proof that every component's behaviour was
     tested -- not just "it runs".
  3. It does not need scikit-learn, only the Python standard library.

There are two kinds of checks:
  [FAIL] = correctness bug. The code is wrong and must be fixed.
  [WARN] = tuning/threshold result. This can change with the traffic, so it is
           not treated as a bug -- it just draws attention.

Exit code: 0 = everything fine, 1 = some FAIL occurred.
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import config

PASS = FAIL = WARN = 0


def check(name, condition, detail=""):
    """Correctness check -- if it fails, it is a bug."""
    global PASS, FAIL
    if condition:
        PASS += 1
        print("  [PASS] %s" % name)
    else:
        FAIL += 1
        print("  [FAIL] %s   %s" % (name, detail))


def soft(name, condition, detail=""):
    """Tuning check -- failing is not a bug, just something to notice."""
    global PASS, WARN
    if condition:
        PASS += 1
        print("  [PASS] %s" % name)
    else:
        WARN += 1
        print("  [WARN] %s   %s" % (name, detail))


def section(title):
    print("\n" + "-" * 70)
    print(" " + title)
    print("-" * 70)


# ======================================================================
# 1. do all modules import?
# ======================================================================
def test_imports():
    section("1. Module imports (catches syntax / naming mistakes)")
    mods = ["vw.features", "vw.baseline", "vw.rules", "vw.scorer",
            "vw.correlator", "vw.responder", "vw.ml_models", "vw.db",
            "vw.engine", "vw.simulator", "vw.file_inspector"]
    for m in mods:
        try:
            __import__(m)
            check("import %s" % m, True)
        except Exception as e:
            check("import %s" % m, False, repr(e))


# ======================================================================
# 2. features
# ======================================================================
def test_features():
    section("2. Feature extraction")
    from vw.features import (FeatureExtractor, encoding_score, pattern_score,
                             printable_ratio, registered_domain, shannon_entropy)

    # ---- entropy ----
    check("repeating a single character gives entropy 0", shannon_entropy("aaaaaaaa") == 0.0,
          "got %s" % shannon_entropy("aaaaaaaa"))
    check("empty payload entropy is 0", shannon_entropy("") == 0.0)

    # ---- pattern_score: this is the feature that stops ping false positives ----
    ping = "abcdefghijklmnopqrstuvwabcdefghi"        # Windows ping's real padding
    blob = "9f2Kd8Lm3Qp7Xz1Rb6Tn4Wc0Vy5Hj8Gs2Ae7Ui3Op6Kl9Zx4Mq1Nd5Fb"
    check("ping padding has high pattern_score", pattern_score(ping) > 0.9,
          "got %s" % pattern_score(ping))
    check("random blob has low pattern_score", pattern_score(blob) < 0.2,
          "got %s" % pattern_score(blob))
    # both of these have high entropy -- that is why entropy alone cannot be trusted
    check("both have high entropy (which is why pattern_score was needed)",
          shannon_entropy(ping) > 4.0 and shannon_entropy(blob) > 4.0)

    # ---- encoding_score ----
    check("normal domain is not a base64 blob", encoding_score("www.google.com") == 0.0,
          "got %s" % encoding_score("www.google.com"))
    check("plain lowercase word is not a blob", encoding_score(ping) == 0.0,
          "got %s" % encoding_score(ping))
    check("a real base64 blob scores high", encoding_score(blob) > 0.9,
          "got %s" % encoding_score(blob))
    # CDN/antivirus hex hash -- this is benign and must stay below the
    # encoded_payload rule's threshold, otherwise every lookup becomes a false positive
    cdn = "a3f9c2e81b4d0f7e.lookup.av-cloud.net"
    from vw.rules import TH
    check("CDN hex hash is below the encoded_payload threshold",
          encoding_score(cdn) < TH["encoding_score"],
          "score=%s threshold=%s" % (encoding_score(cdn), TH["encoding_score"]))

    check("printable_ratio is 1.0 on normal text", printable_ratio("GET /index.html") == 1.0)
    check("registered_domain is extracted correctly",
          registered_domain("a1b2c3.data.attacker.com") == "attacker.com",
          "got %s" % registered_domain("a1b2c3.data.attacker.com"))

    # ---- DNS features + dns_burst ----
    fx = FeatureExtractor()
    last = None
    for i in range(12):
        q = "chunk%02d.tunnel.example.net" % i
        last = fx.extract({"ts": 1000.0 + i, "src": "10.0.0.9", "proto": "DNS",
                           "payload": q, "qname": q, "size": len(q) + 28})
    check("dns_burst counts unique queries on the same (source,domain)",
          last["dns_burst"] == 12.0, "got %s" % last["dns_burst"])
    check("num_labels is correct", last["num_labels"] == 4.0, "got %s" % last["num_labels"])
    check("unique_ratio is 1.0 (all queries distinct)", last["unique_ratio"] == 1.0,
          "got %s" % last["unique_ratio"])

    # the same name repeated -> not unique, no burst
    fx2 = FeatureExtractor()
    for i in range(12):
        f2 = fx2.extract({"ts": 2000.0 + i, "src": "10.0.0.9", "proto": "DNS",
                          "payload": "www.google.com", "qname": "www.google.com",
                          "size": 42})
    check("same domain repeated -> dns_burst is 1 (like a cache hit)",
          f2["dns_burst"] == 1.0, "got %s" % f2["dns_burst"])

    # DNS features must be 0 on non-DNS events
    f3 = fx2.extract({"ts": 3000.0, "src": "10.0.0.9", "proto": "ICMP",
                      "payload": ping, "size": 40})
    check("DNS features are 0 on an ICMP event",
          f3["dns_burst"] == 0.0 and f3["subdomain_len"] == 0.0)

    # every feature must be in FEATURE_ORDER (to avoid ML column mismatch)
    missing = [k for k in config.FEATURE_ORDER if k not in f3]
    extra = [k for k in f3 if k not in config.FEATURE_ORDER]
    check("features match config.FEATURE_ORDER exactly",
          not missing and not extra,
          "missing=%s extra=%s" % (missing, extra))


# ======================================================================
# 3. adaptive baseline
# ======================================================================
def test_baseline():
    section("3. Adaptive baseline")
    from vw.baseline import Baseline

    b = Baseline()
    check("new context gives deviation 0 (new != suspicious)",
          b.deviation("DNS|naya.com", {"entropy": 9.9}) == 0.0)

    # no deviation should be reported until warmup completes
    for i in range(b.warmup - 2):
        b.update("DNS|test.com", {"entropy": 3.0 + (i % 3) * 0.5})
    check("deviation is 0 before warmup completes",
          b.deviation("DNS|test.com", {"entropy": 50.0}) == 0.0,
          "warmup=%d" % b.warmup)

    # now complete the warmup
    for i in range(6):
        b.update("DNS|test.com", {"entropy": 3.0 + (i % 3) * 0.5})

    normal = b.deviation("DNS|test.com", {"entropy": 3.5})
    weird = b.deviation("DNS|test.com", {"entropy": 30.0})
    check("value inside the normal range gives deviation 0 (2-sigma rule)", normal == 0.0,
          "got %s" % normal)
    check("a far-off value gives deviation 1.0", weird == 1.0, "got %s" % weird)

    # a constant feature must not cause a divide-by-zero
    b2 = Baseline()
    for _ in range(b2.warmup + 2):
        b2.update("ICMP", {"size": 40.0})
    try:
        d = b2.deviation("ICMP", {"size": 40.0})
        check("no crash on a constant feature", d == 0.0, "got %s" % d)
    except ZeroDivisionError as e:
        check("no crash on a constant feature", False, repr(e))

    # save/load round trip
    import tempfile
    path = os.path.join(tempfile.gettempdir(), "vw_selftest_baseline.json")
    b.save(path)
    b3 = Baseline().load(path)
    check("baseline saves/loads to disk", b3.stats == b.stats)
    os.remove(path)


# ======================================================================
# 4. rule engine
# ======================================================================
def test_rules():
    section("4. Rule engine")
    from vw.features import FeatureExtractor
    from vw.rules import RuleEngine

    fx = FeatureExtractor()
    re_ = RuleEngine()

    # ---- benign ping: no rule should hit ----
    ping = "abcdefghijklmnopqrstuvwabcdefghi"
    ev = {"ts": 1.0, "src": "10.0.0.5", "proto": "ICMP", "payload": ping, "size": 40}
    sig, hits, _ = re_.evaluate(ev, fx.extract(ev))
    check("no rule hits on a normal ping (pattern gate works)",
          hits == [], "hits=%s" % hits)
    check("normal ping rule signal is 0", sig == 0.0)

    # ---- covert ICMP: at least two rules ----
    blob = "9f2Kd8Lm3Qp7Xz1Rb6Tn4Wc0Vy5Hj8Gs2Ae7Ui3Op6Kl9Zx4Mq1Nd5Fb"
    ev2 = {"ts": 2.0, "src": "10.0.0.66", "proto": "ICMP", "payload": blob,
           "size": len(blob) + 8}
    sig2, hits2, _ = re_.evaluate(ev2, fx.extract(ev2))
    check("base64 blob in ICMP is caught", len(hits2) >= 2, "hits=%s" % hits2)
    check("covert signal is higher than benign", sig2 > sig)

    # ---- dns_burst rule ----
    fx2 = FeatureExtractor()
    re2 = RuleEngine()
    burst_hit = False
    for i in range(15):
        q = "chunk%02d.tunnel-demo.net" % i
        e = {"ts": 100.0 + i, "src": "10.0.0.77", "proto": "DNS",
             "payload": q, "qname": q, "size": len(q) + 28}
        _, h, _ = re2.evaluate(e, fx2.extract(e))
        if "dns_domain_burst" in h:
            burst_hit = True
    check("many unique queries on one domain -> dns_domain_burst fires", burst_hit)

    # ---- timing rule: perfectly regular gaps ----
    fx3 = FeatureExtractor()
    re3 = RuleEngine()
    timing_hit = False
    for i in range(12):
        e = {"ts": 500.0 + i * 0.7, "src": "10.0.0.88", "proto": "HTTP",
             "payload": "GET /a", "size": 46}
        _, h, _ = re3.evaluate(e, fx3.extract(e))
        if "regular_timing" in h:
            timing_hit = True
    check("a perfectly regular beacon -> regular_timing fires", timing_hit)

    # ---- timing rule must not fire on irregular gaps ----
    import random
    random.seed(1)
    fx4 = FeatureExtractor()
    re4 = RuleEngine()
    t = 900.0
    irregular = False
    for _ in range(12):
        t += random.uniform(0.05, 2.5)
        e = {"ts": t, "src": "10.0.0.99", "proto": "HTTP", "payload": "GET /a", "size": 46}
        _, h, _ = re4.evaluate(e, fx4.extract(e))
        if "regular_timing" in h:
            irregular = True
    check("irregular (human-like) traffic does not trigger the timing rule", not irregular)


# ======================================================================
# 5. risk scorer
# ======================================================================
def test_scorer():
    section("5. Risk scoring")
    from vw.scorer import RiskScorer, payload_signal

    check("verdict NORMAL", RiskScorer.verdict(0) == "NORMAL")
    check("verdict MONITOR", RiskScorer.verdict(config.MONITOR_THRESHOLD) == "MONITOR")
    check("verdict BLOCK", RiskScorer.verdict(config.BLOCK_THRESHOLD) == "BLOCK")
    check("bonus never exceeds 100", RiskScorer.apply_bonus(95, 20) == 100)

    ping = {"entropy": 4.58, "pattern_score": 0.97, "encoding_score": 0.0,
            "payload_len": 32.0}
    blob = {"entropy": 5.2, "pattern_score": 0.05, "encoding_score": 1.0,
            "payload_len": 56.0}
    check("ping payload signal is much lower than blob",
          payload_signal(ping) < payload_signal(blob) - 0.3,
          "ping=%s blob=%s" % (payload_signal(ping), payload_signal(blob)))

    sc = RiskScorer()
    # everything normal, only the baseline says "deviating"
    res = sc.score(ping, rule_signal=0.0, rule_hits=[], baseline_signal=1.0)
    check("baseline contributes nothing to evidence_score",
          res["evidence_score"] < res["score"],
          "score=%s evidence=%s" % (res["score"], res["evidence_score"]))
    check("score stays within 0..100", 0 <= res["score"] <= 100)
    check("every alert carries a reason (explainability)", len(res["reasons"]) > 0)

    # with no ML the weights must redistribute so the score does not drop
    a = sc.score(blob, rule_signal=1.0, rule_hits=[], baseline_signal=1.0)
    b = sc.score(blob, rule_signal=1.0, rule_hits=[], baseline_signal=1.0,
                 ml_signal=1.0, iso_signal=1.0)
    check("with all signals maxed, score is 100 in both cases",
          a["score"] == 100 and b["score"] == 100,
          "without ML=%s, with ML=%s" % (a["score"], b["score"]))


# ======================================================================
# 6. responder (mitigation)
# ======================================================================
def test_responder():
    section("6. Mitigation / repeat offender")
    from vw.responder import Responder

    r = Responder(db=None, enable_os_firewall=False, verbose=False)
    src = "10.0.0.66"
    t = 1000.0

    d = r.handle(src, config.MONITOR_THRESHOLD - 1, t)
    check("low score takes no action", d["action"] == "ALLOW", d["action"])

    d = r.handle(src, config.MONITOR_THRESHOLD, t)
    check("MONITOR_THRESHOLD puts it on the watchlist", d["action"] == "MONITOR", d["action"])
    check("MONITOR does not block", not r.is_blocked(src, t))

    # ---- offence #1 ----
    d = r.handle(src, config.BLOCK_THRESHOLD, t)
    check("BLOCK_THRESHOLD blocks", d["action"] == "BLOCK", d["action"])
    check("source is blocked immediately after the block", r.is_blocked(src, t + 1))
    check("temporary block lifts once time runs out",
          not r.is_blocked(src, t + config.BLOCK_DURATION_SECONDS + 1))

    # ---- remaining offences: must become permanent at REPEAT_LIMIT ----
    actions = [d["action"]]
    for i in range(1, config.REPEAT_LIMIT):
        t += config.BLOCK_DURATION_SECONDS + 2
        r.is_blocked(src, t)                     # force expiry
        actions.append(r.handle(src, config.BLOCK_THRESHOLD, t)["action"])
    check("PERMANENT_BLOCK after %d offences" % config.REPEAT_LIMIT,
          actions[-1] == "PERMANENT_BLOCK", "actions=%s" % actions)
    check("a permanent block never expires",
          r.is_blocked(src, t + 10 ** 6))
    check("a permanent source cannot be manually unblocked", r.unblock(src) is False)
    check("is_offender reports correctly", r.is_offender(src) and not r.is_offender("10.0.0.1"))


# ======================================================================
# 7. cross-protocol correlator
# ======================================================================
def test_correlator():
    section("7. Cross-protocol correlation")
    from vw.correlator import Correlator

    c = Correlator()
    hi = config.MONITOR_THRESHOLD + 10

    # a few events on a single protocol
    for i in range(3):
        c.observe("10.0.0.5", "DNS", 100.0 + i, hi)
    single, _ = c.bonus("10.0.0.5", 103.0)

    # one source on all three protocols
    for i, p in enumerate(["DNS", "ICMP", "HTTP"] * 4):
        c.observe("10.0.0.66", p, 100.0 + i, hi)
    multi, notes = c.bonus("10.0.0.66", 112.0)

    check("multi-protocol source gets a bigger bonus", multi > single,
          "single=%s multi=%s" % (single, multi))
    check("bonus stays within the limit", multi <= config.CORRELATION_MAX_BONUS,
          "got %s" % multi)
    check("the bonus comes with an explanation", len(notes) > 0)

    # normal-score events produce no bonus
    c2 = Correlator()
    for i, p in enumerate(["DNS", "ICMP", "HTTP"] * 4):
        c2.observe("10.0.0.7", p, 100.0 + i, 5)
    quiet, _ = c2.bonus("10.0.0.7", 112.0)
    check("normal traffic gets a correlation bonus of 0", quiet == 0, "got %s" % quiet)


# ======================================================================
# 7b. file content inspection (privacy-preserving)
# ======================================================================
def test_file_inspector():
    section("7b. File content inspection (sensitive data)")
    from vw import file_inspector as fi

    # benign file - nothing found
    r = fi.inspect_file({"file_content": "meeting notes: discuss roadmap\n"})
    check("benign file is not sensitive", r["inspected"] and not r["sensitive"])
    check("benign file signal is 0", r["signal"] == 0.0)

    # no file_content -> inspected is False
    r2 = fi.inspect_file({"proto": "HTTP"})
    check("inspection is skipped when there is no file_content", not r2["inspected"])

    # sensitive file - password + api key
    content = ("user admin\npassword=Hunter2Secret\n"
               "api_key: ABCDEFGHIJKLMNOP12\nemail bob@example.com\n")
    r3 = fi.inspect_file({"file_content": content, "file_name": "creds.txt"})
    check("password is found", "password" in r3["categories"])
    check("api_key is found", "api_key" in r3["categories"])
    check("email is found", "email" in r3["categories"])
    check("sensitive file signal > 0", r3["signal"] > 0)

    # privacy: the raw password must not appear in the preview
    check("raw secret is REDACTED in the preview",
          "Hunter2Secret" not in r3["redacted_preview"]
          and "REDACTED" in r3["redacted_preview"])

    # AWS key (high severity)
    r4 = fi.inspect_file({"file_content": "AWS key: AKIAIOSFODNN7EXAMPLE ok"})
    check("AKIA... key is caught", "aws_key" in r4["categories"])
    check("high-severity item gives a high signal", r4["signal"] >= 0.8)

    # credit card - only a Luhn-valid number should be flagged
    r5 = fi.inspect_file({"file_content": "card 4111111111111111"})  # Luhn OK
    r6 = fi.inspect_file({"file_content": "card 4111111111111112"})  # Luhn fail
    check("Luhn-valid card is flagged", "credit_card" in r5["categories"])
    check("Luhn-invalid card is not flagged (fewer FP)", "credit_card" not in r6["categories"])

    # disabled config
    old = config.FILE_INSPECTION_ENABLED
    config.FILE_INSPECTION_ENABLED = False
    r7 = fi.inspect_file({"file_content": "password=Secret123"})
    config.FILE_INSPECTION_ENABLED = old
    check("inspection is skipped when config is off", not r7["inspected"])

    # content_hash is produced (raw content is never saved)
    check("content_hash is generated (for linking)", len(r3["content_hash"]) > 0)


# ======================================================================
# 8. full pipeline end-to-end
# ======================================================================
def test_end_to_end():
    section("8. End-to-end pipeline (simulator traffic)")
    from vw.baseline import Baseline
    from vw.engine import Engine
    from vw.simulator import stream

    # db=None -> nothing is written; use_ml=False -> rules+baseline only
    eng = Engine(db=None, use_ml=False, verbose=False, learn_baseline=True)
    eng.baseline = Baseline()  # deterministic fresh baseline independent of disk state
    for ev in stream(total=400, benign_ratio=config.SIM_BENIGN_RATIO, seed=7):
        eng.process(ev)

    m = eng.metrics()
    sm = eng.source_metrics()
    check("pipeline ran without crashing and produced metrics", m is not None and sm is not None)
    if not m or not sm:
        return

    print("\n   -- per packet --")
    print("   accuracy %.3f  precision %.3f  recall %.3f  f1 %.3f  FPR %.3f"
          % (m["accuracy"], m["precision"], m["recall"], m["f1"], m["fpr"]))
    print("   TP=%d FP=%d TN=%d FN=%d" % (m["tp"], m["fp"], m["tn"], m["fn"]))
    print("   covert packets blocked: %d | benign blocked by mistake: %d"
          % (eng.stats["prevented"], eng.stats["collateral"]))
    print("\n   -- per source --")
    print("   attacker hosts : %s" % ", ".join(sm["attackers"]))
    print("   detected       : %s" % (", ".join(sm["attackers_detected"]) or "-"))
    print("   blocked        : %s" % (", ".join(sm["attackers_blocked"]) or "-"))
    print("   genuine flagged: %s" % (", ".join(sm["benign_flagged"]) or "-"))
    print("   genuine BLOCKED: %s" % (", ".join(sm["benign_blocked"]) or "-"))
    print("")

    # ---- correctness (a failure here is a real bug) ----
    check("mitigation blocked some covert packets", eng.stats["prevented"] > 0)
    check("counters are internally consistent",
          m["tp"] + m["fp"] + m["tn"] + m["fn"] == eng.stats["labelled"])
    check("dropped packets are not counted in detection metrics",
          eng.stats["total"] == eng.stats["labelled"] + eng.stats["dropped"],
          "total=%d labelled=%d dropped=%d"
          % (eng.stats["total"], eng.stats["labelled"], eng.stats["dropped"]))

    # ---- tuning (can change with the traffic, so WARN) ----
    soft("both attacker hosts are detected",
         len(sm["attackers_detected"]) == len(sm["attackers"]),
         "missed: %s" % (set(sm["attackers"]) - set(sm["attackers_detected"])))
    soft("no genuine host was blocked", not sm["benign_blocked"],
         "blocked: %s" % sm["benign_blocked"])
    soft("false positive rate under 5%", m["fpr"] < 0.05, "got %.3f" % m["fpr"])


# ======================================================================
def main():
    print("=" * 70)
    print(" VeilWatcher self-test")
    print("=" * 70)

    test_imports()
    test_features()
    test_baseline()
    test_rules()
    test_scorer()
    test_responder()
    test_correlator()
    test_file_inspector()
    test_end_to_end()

    print("\n" + "=" * 70)
    print(" RESULT:  %d pass, %d fail, %d warning" % (PASS, FAIL, WARN))
    if FAIL:
        print(" Some correctness tests failed -- look at the [FAIL] lines above.")
    elif WARN:
        print(" All correctness tests passed. The warnings are about tuning,")
        print(" which depends on the traffic and thresholds (in config.py).")
    else:
        print(" Everything is fine.")
    print("=" * 70)
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
