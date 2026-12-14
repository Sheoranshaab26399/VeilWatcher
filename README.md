# VeilWatcher

**A Real-Time Adaptive Defense Framework for Detecting and Mitigating Covert
Channel-Based Data Exfiltration**

BTech CSE (Cybersecurity) Major Project

---

## 1. The problem

Normal firewalls and DLP tools look at *where* data is going. A covert-channel
attack slips past exactly this check: the attacker hides data inside a protocol
that is allowed on every network — inside a DNS query's subdomain, inside ping
(ICMP) padding, or inside an HTTP request. To the firewall this looks like
completely normal traffic, so it passes through quietly.

This problem has been studied in the literature, but three gaps showed up:

1. Most work focuses on **a single protocol** (only DNS, or only ICMP). If the
   attacker switches protocols, the detector goes blind.
2. The output is **binary** — "covert / not covert". The analyst gets neither a
   priority nor a reason. Out of 500 alerts, there is no way to know which one to
   look at first.
3. **Detection and response are separate.** So it got detected — then what? Most
   systems just raise an alert and stop there.

VeilWatcher addresses all three: multi-protocol detection, an **explainable
risk score** from 0–100, and **automatic mitigation** driven by that same score.

---

## 2. How it works (the pipeline)

```
  packet
    |
    v
 [ capture ]  sim / pcap / live
    |
    v
 [ feature extraction ]   entropy, size, IAT, payload_len, encoding_score,
    |                     printable_ratio, pattern_score, subdomain_len,
    |                     num_labels, unique_ratio, dns_burst, digit_ratio
    v
 [ 4 detectors in parallel ]
    |-- rule engine        (known signatures, every hit gives a reason)
    |-- Random Forest      (supervised: learned covert patterns)
    |-- Isolation Forest   (unsupervised: new/unseen anomalies)
    |-- adaptive baseline  (what "normal" means on this network)
    |
    v
 [ risk scorer ]   weighted sum -> 0..100  + top reasons
    |
    v
 [ cross-protocol correlator ]   same source on multiple protocols? -> +bonus
    |
    v
 [ responder ]   <40 ALLOW | 40-64 MONITOR | 65+ BLOCK | 3 strikes = PERMANENT
    |
    v
 [ SQLite ]   events + alerts + forensic evidence
    |
    v
 [ dashboard ]   FastAPI + WebSocket -> live feed in the browser
```

Each step is its own module (in the `vw/` folder), so changing one part does not
require touching the rest of the code.

---

## 3. Setup

Python 3.8+ is required. From inside the project folder:

```bash
cd VeilWatcher
pip install -r requirements.txt
```

`requirements.txt` includes `scapy` (for live/pcap capture) and `scikit-learn` +
`joblib` (for ML).

**The project still runs if some of these fail to install.** The ML models sit
behind a guarded import — without sklearn the system keeps running on rules +
baseline, and the scorer redistributes its weights across the remaining
components. Sim mode does not need scapy either.

---

## 4. How to run it

### First: the self-test

```bash
python scripts/selftest.py
```

This tests each module individually and finally runs the whole pipeline
end-to-end once. It only needs the standard library. In the output:

- `[PASS]` / `[FAIL]` — correctness. Any FAIL means there is a bug in the code.
- `[WARN]` — a tuning result (thresholds shift with traffic), not a bug.

**Run this first after every code change..**

### Mode 1 — sim (use this for the demo)

Synthetic lab traffic. No admin rights, no Npcap, no internet needed. Runs on
any laptop.

```bash
python main.py --mode sim --count 300
```

Useful flags:

| flag | purpose |
|---|---|
| `--count 400` | how many packets to process |
| `--delay 0.05` | pause between packets (to slow the demo down) |
| `--delay 0` | full speed (for testing) |
| `--seed 7` | tries to repeat traffic structure, labels and aggregate demo behaviour (payload bytes will not be identical) |
| `--reset` | wipe the old database and start fresh |
| `--quiet` | do not print every alert, only the final summary |
| `--no-ml` | ML off, rules + baseline only |
| `--no-db` | do not save anything |

### Mode 2 — pcap (a file captured with Wireshark)

```bash
python main.py --mode pcap --file capture.pcap
```

### Mode 3 — live (a real network interface)

Administrator / root is required. On Windows, Npcap must be installed.

```bash
python main.py --mode live --iface "Wi-Fi" --count 0
```

`--count 0` means unlimited live capture; press Ctrl+C to stop.

> **Only run this on your own lab/VM network.** Capturing traffic on a college
> or someone else's network is wrong.

### Looking at the database

```bash
python scripts/show_db.py                  # summary report
python scripts/show_db.py --src 10.0.0.66  # forensic evidence for one source
```

### Mode 4 — dashboard (live in the browser)

```bash
pip install fastapi uvicorn
python dashboard/server.py
```

Then open `http://127.0.0.1:8000` in your browser. Set packets/delay/seed/ML at
the top and press **Start capture** — the whole run happens in the browser; there
is no need to switch back to the terminal.

What you see on screen:

- **Live feed** — one row per packet. Normal traffic is deliberately kept dim;
  a watchlisted source turns amber, a blocked one red, and a permanent block
  magenta. Under alert rows the same reasons appear that the terminal prints.
- **Blocked sources** — how many offences on which host. Click any of them to
  open a drawer on the right showing that host's forensic evidence saved in the
  database (score, action, reasons, payload snippet).
- **Traffic by protocol**, **Detection quality** (per-packet metrics) and
  **Hosts, not packets** (per-source metrics) — all three update live.

The detection logic is **not rewritten** on the server — `dashboard/server.py`
imports the same `vw.engine.Engine` that `main.py` uses. That is why the
dashboard and the terminal always produce the same result.

If FastAPI cannot be installed, the server exits with a clean message and the
rest of the project keeps working.

### Training the ML models

```bash
python scripts/generate_dataset.py --count 6000 --seed 1
python scripts/train_models.py
```

The first command builds a labelled CSV (`data/dataset.csv`); the second trains
a Random Forest and an Isolation Forest and saves them under `data/`. The
training script does its own train/test split and prints a **classification
report, confusion matrix, FPR, ROC AUC and feature importances** — put these
numbers in the report.

> Once the models are trained, `main.py` loads them automatically. If you change
> `config.FEATURE_ORDER`, the models must be retrained — the loader detects the
> mismatch and rejects the model (otherwise it silently makes wrong
> predictions).

---

## 5. What each module does

| file | purpose |
|---|---|
| `config.py` | all thresholds, weights and paths in one place |
| `main.py` | entry point — picks the traffic source, prints the summary |
| `vw/sniffer.py` | reads live/pcap packets with scapy, turns them into event dicts |
| `vw/simulator.py` | generates lab test traffic (benign + 2 attacker types) |
| `vw/features.py` | extracts 12 numeric features from a packet |
| `vw/baseline.py` | adaptive baseline — learns per-context normal |
| `vw/rules.py` | 11 weighted rules, every hit carries a reason |
| `vw/ml_models.py` | RF + IsolationForest train/load/predict (guarded) |
| `vw/scorer.py` | combines all signals into a 0-100 risk score + reasons |
| `vw/correlator.py` | bonus for a source's multi-protocol behaviour |
| `vw/responder.py` | MONITOR / temporary BLOCK / PERMANENT block |
| `vw/db.py` | SQLite — events, offenders, evidence |
| `vw/engine.py` | runs all the modules in the right order |
| `dashboard/server.py` | FastAPI + WebSocket backend, runs the engine on a background thread |
| `dashboard/static/index.html` | live dashboard UI (a single file, no build step) |
| `scripts/selftest.py` | test suite for the whole system |
| `scripts/benchmark.py` | runs over many seeds for average metrics (for the report) |

Both `main.py` and `dashboard/server.py` use the same `Engine` class — the
detection logic is not duplicated anywhere.

---

## 6. A few design decisions (these come up in the viva)

### Why `pattern_score` was added

At first only Shannon entropy was used. The problem: Windows' normal ping
padding is `"abcdefghijklmnopqrstuvw..."`. Every character is different, so its
entropy is ~4.58 — just like encrypted data. The result: **35 false positives**
from normal ping alone.

`pattern_score` checks whether adjacent characters have an ASCII difference
≤ 1. Fixed sequential padding scores ~0.97; real random data ~0.05. Now all the
entropy rules sit behind this gate, and the payload signal uses
`randomness = entropy_norm × (1 − 0.8 × pattern_score)`.

**Lesson:** entropy alone is not proof of "randomness".

### Why the baseline is per-context

With a single global "DNS" baseline, CDN and antivirus hashed lookups
(`a3f9c2e81b4d.lookup.av-cloud.net`) always deviated — this is the biggest
real-world source of false positives. Now the baseline key is
`DNS|<registered_domain>`, so each domain learns its own normal. `av-cloud.net`'s
long hash subdomains are normal *for it*; the same thing would be abnormal for
`google.com`.

### Why baseline learning is not circular

The old rule was: "if score < LEARN_THRESHOLD, let the baseline learn". This had
a bug — the baseline said "deviating" → the score went up → "don't learn" → the
baseline never actually corrected itself. A feedback loop.

Now the learning decision is made on `evidence_score` — the same score, but with
the baseline's own contribution removed. Two more conditions go with it: the rule
signal must be low, and the source must never have been blocked
(`should_learn()` in `vw/engine.py`).

### The 2-sigma rule

Deviation used to be `z / cap`, so z=1 (which is perfectly normal) still gave a
0.25 signal — meaning every normal packet looked slightly suspicious, and these
small scores added up into false positives. Now z ≤ 2 = 0 deviation, with a ramp
between 2 and 4. In a normal distribution ~95% of data lies within 2σ.

### Why the block is temporary

Two reasons:

1. Blocking a genuine user forever over one borderline packet is wrong (fail2ban
   uses temporary bans for the same reason).
2. If the block were permanent, the source's traffic would be dropped forever and
   it would never be "caught" again — meaning repeat-offender escalation would
   never trigger. A temporary block gives the system repeated proof, and on the
   3rd offence a permanent block is applied.

### Why `dns_burst` had to be added

Testing showed that **from a single packet** it is impossible to tell a CDN
hashed lookup from a stealthy DNS tunnel — both have a long random subdomain,
both are unique, both have high entropy.

What actually separates them is **volume**: a normal host does 2-3 lookups on a
CDN domain, whereas in tunneling every data chunk sends a new unique query, so
10-20+ unique queries pile up on the same (source, domain) pair. This is a
direct application of the cache-property idea from Ishikura et al. (2021).

---

## 7. How the evaluation was done honestly

Make sure this section goes into the report — it shows that the numbers actually
mean something.

**The dataset deliberately includes hard cases.** If only obvious attacks were
included, accuracy would be 100% and that number would mean nothing:

- *Hard negatives* — CDN/antivirus hashed DNS lookups, and realistic ping
  padding. These are benign but look covert.
- *Hard positives* — a "stealthy" attacker that keeps subdomains short, uses only
  lowercase+digits, and sends slow + irregular queries.

**Blocked packets are not counted in the metrics.** As soon as a source is
blocked, its remaining packets are dropped without being analysed. Counting them
as TP would flatter the metrics dishonestly. Instead they are reported
separately — `prevented` (covert packets that were stopped) and `collateral`
(benign packets stopped by mistake).

**Metrics are given at two levels:**

- *Per packet* — accuracy, precision, recall, F1, FPR, confusion matrix.
- *Per source* — how many attacker hosts were caught, how many genuine hosts were
  blocked by mistake. This is more meaningful operationally, because an attacker
  gets blocked within ~4 packets and its other 48 packets go into `prevented`
  (not TP) — which makes per-packet recall understate the system.

**Generate the report numbers on your own machine.** This README hardcodes no
metric. Quoting a single seed's result is cherry-picking, so `benchmark.py` runs
over several seeds and gives the average and the range:

```bash
python scripts/benchmark.py --runs 5 --count 400
python scripts/generate_dataset.py --count 6000 --seed 1
python scripts/train_models.py
```

Whatever output you get is what goes in the report — include the range along
with the mean, so it is clear how stable the result is.

**The thresholds are tuned on lab traffic.** The values in `rules.py`'s `TH`
dict (especially `dns_burst`) are set for our simulator's traffic. Before
deploying on a real network they must be re-set by observing normal traffic.
This is a limitation, and it should not be hidden in the report.

---

## 8. Demo / viva script

About 6 minutes total. Open two terminals.

**Step 1 — self-test (30 sec).** "First let me show that every component is
tested."

```bash
python scripts/selftest.py
```

**Step 2 — clean run (2 min).**

```bash
python main.py --mode sim --count 300 --seed 7 --reset --delay 0.05
```

Point these things out as it scrolls:

- Every alert has a **reason**, not just a score. That is the explainability.
- `10.0.0.66` shows up on DNS, ICMP and HTTP → the **correlation bonus** kicks
  in. A single-protocol detector would miss this.
- The moment the score crosses 65, a **BLOCK**, and after it that source's
  packets start showing `[DROP]` — detection to mitigation, automatically.
- A little later a `temporary block expired` message → the source is back on the
  watchlist.
- On the third offence, a **PERMANENT BLOCK**.
- No alert fired on normal ping or CDN lookups — that is `pattern_score` and the
  per-domain baseline at work.

**Step 3 — summary (1 min).** Show both per-packet and per-source metrics, and
explain what `prevented` / `collateral` mean.

**Step 4 — database (1 min).**

```bash
python scripts/show_db.py --src 10.0.0.66
```

"Everything is stored in SQLite — per-protocol breakdown, top alerts, and each
alert's payload snippet as forensic evidence. The dashboard reads from this same
database."

**Step 5 — repeatability (30 sec).** Re-run the same command with `--seed 7` and
show that the same result comes back.

**Step 6 — dashboard (1 min).** Keep this last, because it is the most visual.

```bash
python dashboard/server.py
```

Open `http://127.0.0.1:8000` in the browser → seed 7, delay 0.05 → **Start
capture**. Say: "This is the same engine that ran in the terminal — only the
output is being pushed to the browser, over WebSocket, live." Pause when the
attacker's row turns red, read out the reasons beneath it, then click
**10.0.0.66** in the left panel to open the evidence drawer.

---

## 9. Questions the examiner might ask

**Q: How is this different from Wireshark/Snort?**
Snort is signature-based — it has to know in advance what to look for. In
VeilWatcher signatures (rules) are only one part; alongside them is an adaptive
baseline that learns *this* network's normal by itself, and an Isolation Forest
that can catch unseen techniques. And the biggest difference: Snort raises an
alert; VeilWatcher scores that alert and responds by itself.

**Q: How do you handle false positives?**
Four ways. (1) `pattern_score` — corrects entropy's wrong signal. (2) Per-domain
baseline — CDN/antivirus lookups become normal on their own domain. (3) The
2-sigma rule — normal variation gives 0 deviation. (4) Separate MONITOR and
BLOCK thresholds — a borderline case is not blocked, it only goes on the
watchlist. And the block is temporary, not permanent.

**Q: Can an attacker poison the baseline?**
Partially. The baseline only learns when the rule signal is low, the evidence
score is below block level, and the source has never been blocked. But a very
slow attacker that stays under all three from the start could shift the
baseline. That is exactly why the baseline is not the only detector — its weight
is just 0.15, and rules + RF run independently.

**Q: How were the score weights chosen?**
Rules get the most (0.30) because they are explainable and reliable; ML gets
0.25; baseline/isolation/payload get 0.15 each. They sit in one place in
`config.py` and are tuneable. They are tuned, not mathematically derived — that
is a limitation.

**Q: What about encrypted traffic (HTTPS)?**
The payload cannot be read, so the entropy and encoding features become useless.
But the metadata features — packet size, inter-arrival time, timing regularity —
still work. A timing-based covert channel can be caught even inside HTTPS. This
is future scope.

**Q: Will this work on a real network?**
The detection logic stays the same, but the thresholds will need re-tuning —
right now they are set on our lab traffic. And throughput has not been tested;
on a high-speed link the Python single-threaded pipeline becomes a bottleneck.

---

## 10. What is still left to do

- Validation on a real pcap (so far only the simulator + synthetic traffic).
- Throughput / performance measurement — on a high-speed link the Python
  single-threaded pipeline becomes a bottleneck; this has not been measured.
- A metadata-only detection path for HTTPS (the payload cannot be read).
- The dashboard currently only runs in simulation mode; for live capture,
  interface selection still needs to be added to it.

---

## 11. Ethics

This project is **defensive**. `vw/simulator.py` only builds synthetic event
dictionaries — it does not steal data from any system, and it does not attack any
network. For this reason the project can be demoed safely without any real
malware. Use live capture and `ENABLE_OS_FIREWALL` only on your own lab VM.
