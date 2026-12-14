"""
features.py  (Phase 3)
----------------------
Extracts numeric features from every network event (DNS / ICMP / HTTP packet).
The rule engine, the ML model and the risk scorer all use these same features.

Feature list (as per config.FEATURE_ORDER):
  entropy         - Shannon entropy (randomness) of the payload. Encoded/encrypted
                    data has high entropy.
  size            - packet/payload size in bytes.
  iat             - inter-arrival time: the gap from the previous packet of the
                    same source+protocol. In timing channels this becomes very
                    regular.
  payload_len     - length of the payload string.
  encoding_score  - is a base64/hex blob hidden inside the payload (0..1).
  printable_ratio - how many characters are printable.
  pattern_score   - how much of a sequential/repeating pattern the payload is
                    (0..1). High for normal ping padding, very low for encoded
                    data. This corrects the false signal from entropy.
  subdomain_len   - (DNS) length of the longest label. Large in tunneling.
  num_labels      - (DNS) how many dots/labels the name has.
  unique_ratio    - (DNS) how many queries for a single domain are unique.
                    Tunneling queries are almost always unique (they miss the
                    cache) -- this idea comes from Ishikura et al. 2021
                    (cache-property features).
  dns_burst       - (DNS) how many UNIQUE queries a single source sent to a
                    single domain in the last 60 seconds. This is the strongest
                    tunneling indicator: a normal host does 2-3 lookups to a
                    CDN/antivirus domain, while tunneling sends a new query for
                    every chunk, so this number climbs fast.
  digit_ratio     - ratio of digits in the payload.

Design note: unique_ratio and iat need a little remembered history, so this is a
class that holds state. main.py creates a single instance.
"""

import math
import re
from collections import defaultdict, deque

B64_CHARS = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=")
HEX_CHARS = set("0123456789abcdefABCDEF")

# for finding base64/hex blobs. '.' and ' ' are deliberately left out so that a
# DNS name or a URL breaks apart into separate tokens.
TOKEN_RE = re.compile(r"[A-Za-z0-9+/=_-]{8,}")


def shannon_entropy(s):
    """Shannon entropy (bits per char) of a string/bytes. 0 if empty."""
    if not s:
        return 0.0
    if isinstance(s, bytes):
        data = s
    else:
        data = s.encode("utf-8", errors="ignore")
    if not data:
        return 0.0
    counts = defaultdict(int)
    for b in data:
        counts[b] += 1
    n = len(data)
    ent = 0.0
    for c in counts.values():
        p = c / n
        ent -= p * math.log2(p)
    return round(ent, 4)


def printable_ratio(s):
    if not s:
        return 1.0
    printable = sum(1 for ch in s if 32 <= ord(ch) < 127)
    return round(printable / len(s), 4)


def digit_ratio(s):
    if not s:
        return 0.0
    digits = sum(1 for ch in s if ch.isdigit())
    return round(digits / len(s), 4)


def encoding_score(s):
    """
    Is a blob of encoded data (base64 / hex) hidden somewhere in the payload? 0..1.

    The first version looked at the whole string's charset, but that had a
    problem: all the letters of normal English text are also in the base64
    alphabet, so even a domain like "cloudflare" looked like base64
    (false positive).

    So now we do two things:
      1. Pull the longest base64/hex-looking TOKEN out of the string (because in
         real exfiltration the blob hides in the middle of a URL or a DNS name,
         like "POST /upload?d=<blob>").
      2. Check that token's composition -- a real base64 blob mixes upper, lower
         and digits; hex has digits + a-f. A lowercase-only word (normal English)
         is rejected.
    The score grows with the token's length (32+ chars = full weight).
    """
    if not s:
        return 0.0

    best = 0.0
    for m in TOKEN_RE.finditer(s):
        tok = m.group(0)
        if len(tok) < 12:
            continue

        has_upper = any(c.isupper() for c in tok)
        has_lower = any(c.islower() for c in tok)
        has_digit = any(c.isdigit() for c in tok)
        all_hex = all(c in HEX_CHARS for c in tok)

        if all_hex and has_digit and (has_lower or has_upper):
            kind_weight = 1.0                      # hex blob
        elif has_upper and has_lower and has_digit:
            kind_weight = 1.0                      # base64 blob
        else:
            continue                               # normal word/path -- skip

        length_factor = min(len(tok) / 32.0, 1.0)
        best = max(best, kind_weight * length_factor)

    return round(best, 4)


def pattern_score(s):
    """
    How "patterned" the payload is, 0..1. We look at the difference between
    adjacent characters: the ratio that are 0 (repeat) or +-1 (sequential).

    This feature was added because entropy alone gives the wrong signal. A normal
    ping's padding is "abcdefghijklmnop..." -- all characters are different so the
    Shannon entropy comes out high, yet this data is not random at all, it is
    just a fixed sequence. pattern_score gives this ~1.0, and real random/encoded
    data ~0.05. The scorer uses it to correct the entropy, which removes the
    false positives on benign pings.
    """
    if not s or len(s) < 4:
        return 0.0
    hits = 0
    for a, b in zip(s, s[1:]):
        if abs(ord(b) - ord(a)) <= 1:
            hits += 1
    return round(hits / (len(s) - 1), 4)


def registered_domain(qname):
    """
    Simple 'last two labels' domain extraction, e.g.
    'a1b2c3.data.attacker.com' -> 'attacker.com'.
    (We do not use the Public Suffix List -- this is enough for a student project.)
    """
    parts = qname.strip(".").split(".")
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return qname.strip(".")


class FeatureExtractor:
    """Walks over events, extracts features and remembers the needed history."""

    def __init__(self, unique_window=50, unique_min_samples=5, burst_window=60.0):
        # (src, proto) -> last timestamp   [for iat]
        self._last_ts = {}
        # registered_domain -> last N qnames   [for unique_ratio]
        self._dns_hist = defaultdict(lambda: deque(maxlen=unique_window))
        # we do not trust unique_ratio until this many queries have been seen
        # (otherwise the first query of any domain looks 100% unique -> false
        # positive)
        self._unique_min = unique_min_samples
        # (src, registered_domain) -> deque of (ts, qname)   [for dns_burst]
        self._burst = defaultdict(deque)
        self._burst_window = burst_window

    def _dns_burst(self, src, rd, qname, ts):
        """
        How many UNIQUE queries this source sent to this domain in the last
        `burst_window` seconds.

        This feature had to be added because the entropy/length per-packet
        features truly cannot tell a CDN/antivirus hashed lookup (like
        "a3f9c2.lookup.av-cloud.net") apart from DNS tunneling -- the two look the
        same. The difference is volume: a normal host does 2-3 lookups to a
        domain, while in tunneling a new unique query goes out for every data
        chunk, so 10-20+ unique queries pile up on a single (source, domain) pair.
        """
        dq = self._burst[(src, rd)]
        dq.append((ts, qname))
        cutoff = ts - self._burst_window
        while dq and dq[0][0] < cutoff:
            dq.popleft()
        return float(len({q for _, q in dq}))

    def extract(self, event):
        """
        event: dict with at least these keys ->
            ts, src, proto, size, payload   (qname optional, for DNS)
        return: features dict (with all the keys in config.FEATURE_ORDER)
        """
        proto = event.get("proto", "")
        payload = event.get("payload", "") or ""
        src = event.get("src", "")
        ts = event.get("ts", 0.0)

        # ---- inter-arrival time (same source + protocol) ----
        key = (src, proto)
        last = self._last_ts.get(key)
        if last is None:
            iat = 1.0            # first packet -> neutral default
        else:
            iat = max(ts - last, 0.0)
        self._last_ts[key] = ts

        feats = {
            "entropy":         shannon_entropy(payload),
            "size":            float(event.get("size", len(payload))),
            "iat":             round(float(iat), 4),
            "payload_len":     float(len(payload)),
            "encoding_score":  encoding_score(payload),
            "printable_ratio": printable_ratio(payload),
            "pattern_score":   pattern_score(payload),
            "subdomain_len":   0.0,
            "num_labels":      0.0,
            "unique_ratio":    0.0,
            "dns_burst":       0.0,
            "digit_ratio":     digit_ratio(payload),
        }

        # ---- DNS specific features ----
        if proto == "DNS":
            qname = (event.get("qname") or payload or "").strip(".")
            labels = qname.split(".") if qname else []
            feats["num_labels"] = float(len(labels))
            feats["subdomain_len"] = float(max((len(l) for l in labels), default=0))

            # cache-aware unique ratio: how many of this domain's recent queries are unique
            rd = registered_domain(qname) if qname else ""
            hist = self._dns_hist[rd]
            hist.append(qname)
            if len(hist) >= self._unique_min:
                feats["unique_ratio"] = round(len(set(hist)) / len(hist), 4)

            # how many unique queries this source sent to this domain (in the window)
            feats["dns_burst"] = self._dns_burst(src, rd, qname, float(ts))

        return feats
