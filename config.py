"""
config.py
---------
All settings for the entire VeilWatcher project in one place. If you need to
change a threshold or weight, do it only here — no need to touch the rest of
the code.

Note: paths are kept relative to this file's location so the project works no
matter where it is copied.
"""

import os

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.join(BASE_DIR, "data")
os.makedirs(DATA_DIR, exist_ok=True)

# ------- files -------
DB_PATH        = os.path.join(DATA_DIR, "veilwatcher.db")
DATASET_PATH   = os.path.join(DATA_DIR, "dataset.csv")
RF_MODEL_PATH  = os.path.join(DATA_DIR, "rf_model.joblib")
IF_MODEL_PATH  = os.path.join(DATA_DIR, "iforest_model.joblib")
BASELINE_PATH  = os.path.join(DATA_DIR, "baseline.json")

# ------- feature order (this same order is used for both model training and
#         prediction, so never change it or the model will read inputs wrong) -------
FEATURE_ORDER = [
    "entropy",
    "size",
    "iat",
    "payload_len",
    "encoding_score",
    "printable_ratio",
    "pattern_score",
    "subdomain_len",
    "num_labels",
    "unique_ratio",
    "dns_burst",
    "digit_ratio",
]

# ------- risk scoring weights (in 0..1; keep their sum around 1) -------
# each component produces a 0..1 signal; final score = weighted sum * 100
WEIGHTS = {
    "rules":     0.30,   # how many rules, and how strong, the rule engine hit
    "ml":        0.25,   # Random Forest probability of being covert
    "isolation": 0.15,   # Isolation Forest anomaly signal
    "baseline":  0.15,   # how much deviation from the adaptive baseline
    "payload":   0.15,   # encoding / high-entropy content in the payload
}

# correlation bonus: if a single source looks suspicious across multiple
# protocols or at a very high rate, up to this many extra points can be added
CORRELATION_MAX_BONUS = 20

# ------- decision thresholds (0..100 risk score) -------
MONITOR_THRESHOLD = 40     # above this, "watch"
BLOCK_THRESHOLD   = 65     # above this, block

# ------- baseline learning gate (to guard against poisoning) -------
# The baseline only learns when the rule engine's signal is below this, the
# event's evidence score is below BLOCK_THRESHOLD, and the source has never
# been blocked. (all three checks happen in vw/engine.py -> should_learn())
LEARN_RULE_SIGNAL_MAX = 0.5

# ------- repeat offender / permanent block -------
REPEAT_LIMIT = 3           # after being blocked this many times, permanent

# How long a normal block lasts (seconds). This is a temporary block like
# fail2ban: when the time expires the source is unblocked and monitored again.
# If the same source is caught again its offence count increases, and once it
# reaches REPEAT_LIMIT a permanent block is applied.
# Reason for keeping it temporary: it is not right to block a genuine user
# forever over a single misunderstood packet.
BLOCK_DURATION_SECONDS = 15

# Whether to actually drive the OS firewall (iptables).
# Default False -> application-level blocklist only (safe, runs on any machine).
# If set True, a real iptables rule is installed on Linux+root. Ignored on Windows.
ENABLE_OS_FIREWALL = False

# ------- baseline (adaptive) settings -------
BASELINE_ALPHA   = 0.05    # EWMA learning rate; smaller = adapts slowly, stable
DEVIATION_FLOOR  = 2.0     # z-score below this = perfectly normal (deviation 0).
                           # 2-sigma rule: ~95% of normal data lies within 2 std
                           # of the mean, so alerting on it would be wrong.
DEVIATION_CAP    = 4.0     # at this z-score treat the deviation signal as 1.0 (max)

BASELINE_WARMUP  = 15      # exact variance is counted up to this many samples; until
                           # this much data exists we do not report deviation for that
                           # context (to avoid false alerts on a brand-new domain)

# ------- file inspection (Phase 9 - mentor feedback) -------
# Whether to check outbound files for sensitive content.
# Only applies to events that EXPLICITLY include "file_content" --
# it does not scan files on your laptop by itself. Keep True for lab/demo,
# do not run on real users without consent.
FILE_INSPECTION_ENABLED = True
# How much of a file's content to check (only the beginning of very large files).
FILE_MAX_CONTENT_CHARS = 50000
# How much redacted preview is stored in evidence (raw content is never stored).
FILE_PREVIEW_LEN = 120
# How many extra points (on the 0..100 scale) when a sensitive file is found.
# For high-severity (api_key/password/private_key/aws_key) this adds enough to
# reach the BLOCK threshold on its own (any credential leak is high-risk).
# For low-severity (email/phone/card) it is lower, only enough for MONITOR.
FILE_BONUS_HIGH = 70
FILE_BONUS_LOW = 35   # only triggers MONITOR, not BLOCK

# ------- simulator (demo traffic) settings -------
SIM_BENIGN_RATIO = 0.80    # 80% normal traffic, 20% covert (realistic imbalance)
SIM_DELAY        = 0.05    # pause this many seconds between events (demo-friendly)
SIM_BEACON_GAP   = 0.7     # attacker's beacon interval (seconds). Covert channels
                           # have regular timing -- this is what the timing rule catches.
