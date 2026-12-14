"""
simulator.py  (Phase 2)
-----------------------
This is a LAB TEST-DATA generator. Its only job is to build traffic "like" the
real thing so we can test VeilWatcher's detector -- some normal (benign) and some
covert-channel-like (high entropy, long DNS subdomains, base64 payload, regular
timing). It does not steal data from any real system and it does not attack any
network; it just builds synthetic events (dicts) that run through the pipeline.
That is why the project demos safely on any laptop, with no real malware.

Every event is a dict:
    ts, src, dst, proto, direction, size, payload, qname(optional), label
label: 0 = benign, 1 = covert   (ground truth, only for testing/training)
"""

import base64
import heapq
import os
import random

import config

# a dummy domain and IPs for the demo. No real target.
COVERT_DOMAIN = "data.exfil-demo.net"
STEALTH_DOMAIN = "cdn-metrics.net"

BENIGN_DOMAINS = [
    "www.google.com", "api.github.com", "cdn.cloudflare.com",
    "mail.microsoft.com", "img.example.com", "update.ubuntu.com",
    "www.wikipedia.org", "static.fbcdn.net",
]
BENIGN_URLS = [
    "GET /index.html", "GET /images/logo.png", "GET /style.css",
    "GET /api/user/profile", "POST /login", "GET /favicon.ico",
]
# these are like real services that send hashes inside subdomains (CDN / AV lookup)
BENIGN_HASH_DOMAINS = [
    "cdn.akamai-edge.net", "lookup.av-cloud.net", "telemetry.metrics-io.com",
]
INTERNAL_IPS = ["10.0.0.11", "10.0.0.12", "10.0.0.15", "10.0.0.21", "10.0.0.34"]
EXTERNAL_DNS = "8.8.8.8"


def _rand_b64(n):
    """base64 of n random bytes -- high entropy, base64 alphabet."""
    return base64.b64encode(os.urandom(n)).decode().rstrip("=")


def _rand_hex(n):
    return os.urandom(n).hex()


# ---------------- BENIGN events ----------------
def benign_dns(src, ts):
    name = random.choice(BENIGN_DOMAINS)
    return {"ts": ts, "src": src, "dst": EXTERNAL_DNS, "proto": "DNS",
            "direction": "out", "size": len(name) + 28, "payload": name,
            "qname": name, "label": 0}


def benign_icmp(src, ts):
    # the padding of a real ping: Windows ping sends "abcdefghijklmnopqrstuvwabcdefghi".
    # This is a fixed sequential pattern -- it looks like high entropy but is not
    # random at all. The pattern_score feature was built to catch exactly this case.
    payload = ("abcdefghijklmnopqrstuvwabcdefghi" * 2)[:random.choice([32, 40, 48])]
    return {"ts": ts, "src": src, "dst": "8.8.4.4", "proto": "ICMP",
            "direction": "out", "size": len(payload) + 8, "payload": payload,
            "label": 0}


def benign_http(src, ts):
    payload = random.choice(BENIGN_URLS)
    return {"ts": ts, "src": src, "dst": "93.184.216.34", "proto": "HTTP",
            "direction": "out", "size": len(payload) + 40, "payload": payload,
            "label": 0}


def benign_hashed_dns(src, ts):
    """
    This is BENIGN but looks covert -- and that is the biggest source of false
    positives in the real world.

    CDN, antivirus reputation lookups and telemetry services put a hash inside a
    subdomain, like "a3f9c2e81b4d.lookup.av-cloud.net". Their subdomain looks
    random, the entropy is high, and every query is unique -- all the classic
    signs of DNS tunneling. If the detector cannot tell these apart, the real
    network drowns in alerts.

    That is why it must be in the dataset. If we only kept obvious attacks the
    accuracy would be 100% and that number would mean nothing.
    """
    h = "".join(random.choice("0123456789abcdef") for _ in range(random.randint(16, 24)))
    name = h + "." + random.choice(BENIGN_HASH_DOMAINS)
    return {"ts": ts, "src": src, "dst": EXTERNAL_DNS, "proto": "DNS",
            "direction": "out", "size": len(name) + 28, "payload": name,
            "qname": name, "label": 0}


# ---------------- COVERT events (patterns only) ----------------
def covert_dns(src, ts):
    # long random subdomain (base32/hex-like) -> high entropy, unique every time
    sub = _rand_hex(random.randint(16, 24))       # 32..48 hex chars
    name = sub + "." + COVERT_DOMAIN
    return {"ts": ts, "src": src, "dst": EXTERNAL_DNS, "proto": "DNS",
            "direction": "out", "size": len(name) + 28, "payload": name,
            "qname": name, "label": 1}


def covert_icmp(src, ts):
    payload = _rand_b64(random.randint(32, 56))    # base64 blob in ping data
    return {"ts": ts, "src": src, "dst": "8.8.4.4", "proto": "ICMP",
            "direction": "out", "size": len(payload) + 8, "payload": payload,
            "label": 1}


def covert_http(src, ts):
    blob = _rand_b64(random.randint(40, 80))
    payload = "POST /upload?d=" + blob
    return {"ts": ts, "src": src, "dst": "45.66.77.88", "proto": "HTTP",
            "direction": "out", "size": len(payload) + 40, "payload": payload,
            "label": 1}


# ---------------- STEALTHY covert (the hard case) ----------------
def stealth_dns(src, ts):
    """
    This is deliberately a HARD case. The attacker is clever:
      - keeps the subdomain short (12-18 chars) so the "long subdomain" rule
        does not fire
      - uses only lowercase + digits so it does not look like a base64 blob
      - the domain name itself looks like a normal CDN
      - queries are slow and irregular so the timing rule does not fire

    Catching it from a single packet is almost impossible. To catch it we need
    the baseline deviation, the unique-query ratio (all queries to one domain are
    different) and ML. Keeping it in the dataset keeps our metrics honest -- if
    we only kept obvious attacks the accuracy would be 100% and it would mean
    nothing.
    """
    alphabet = "abcdefghijklmnopqrstuvwxyz0123456789"
    sub = "".join(random.choice(alphabet) for _ in range(random.randint(12, 18)))
    name = sub + "." + STEALTH_DOMAIN
    return {"ts": ts, "src": src, "dst": EXTERNAL_DNS, "proto": "DNS",
            "direction": "out", "size": len(name) + 28, "payload": name,
            "qname": name, "label": 1}


COVERT_BUILDERS = [covert_dns, covert_icmp, covert_http]
BENIGN_BUILDERS = [benign_dns, benign_icmp, benign_http]


# ---------------- traffic stream ----------------
def _benign_timeline(count, start_ts, hashed_share=0.12):
    """
    Traffic from normal users. Different internal hosts, and IRREGULAR timing --
    sometimes fast, sometimes slow, the way a human browses.

    hashed_share = the fraction that is CDN/antivirus hashed DNS lookups. These
    are benign but look covert (kept in deliberately).
    """
    ts = start_ts
    for _ in range(count):
        ts += random.uniform(0.02, 0.35)
        src = random.choice(INTERNAL_IPS)
        if random.random() < hashed_share:
            yield benign_hashed_dns(src, round(ts, 4))
        else:
            yield random.choice(BENIGN_BUILDERS)(src, round(ts, 4))


def _attacker_timeline(count, start_ts, attacker_ip, gap):
    """
    The attacker's covert channel. Two things are deliberately kept realistic:

      1. Timing is REGULAR (one beacon every `gap` seconds, with a little jitter).
         Covert channel tools are automated so their gap is machine-regular --
         that is exactly what the timing rule catches.
      2. The protocol rotates (DNS -> ICMP -> HTTP -> DNS ...). When one source
         exfiltrates over all three protocols it triggers the cross-protocol
         correlation. Detectors that watch a single protocol miss this.
    """
    ts = start_ts
    for i in range(count):
        ts += gap + random.uniform(-gap * 0.04, gap * 0.04)   # a little network jitter
        yield COVERT_BUILDERS[i % 3](attacker_ip, round(ts, 4))


def _stealth_timeline(count, start_ts, ip, gap):
    """Slow and irregular DNS exfiltration -- a deliberately hard case."""
    ts = start_ts
    for _ in range(count):
        ts += random.uniform(gap * 0.5, gap * 1.5)     # irregular -> defeats the timing rule
        yield stealth_dns(ip, round(ts, 4))


def stream(total=300, benign_ratio=0.8, attacker_ip="10.0.0.66",
           stealth_ip="10.0.0.23", seed=None, beacon_gap=None, stealth_share=0.35):
    """
    Builds three separate timelines and merges them in TIME ORDER into a single
    stream -- exactly the way packets arrive mixed together on a real network
    interface:

        1. normal user traffic   (irregular timing, different hosts)
        2. loud attacker         (regular beacon, all three protocols)
        3. stealthy attacker     (slow DNS-only, small subdomains)

    yields: event dict (ts increasing)
    """
    if seed is not None:
        random.seed(seed)
    gap = beacon_gap if beacon_gap is not None else config.SIM_BEACON_GAP

    n_covert = int(round(total * (1.0 - benign_ratio)))
    n_stealth = int(round(n_covert * stealth_share))
    n_beacon = n_covert - n_stealth
    n_benign = total - n_covert
    start = 1000.0

    benign = list(_benign_timeline(n_benign, start))
    # the attackers start a little later, so the baseline sees some normal
    # traffic first (otherwise the attack itself would become "normal")
    beacon = list(_attacker_timeline(n_beacon, start + 2.0, attacker_ip, gap))
    stealth = list(_stealth_timeline(n_stealth, start + 3.0, stealth_ip, gap * 2.5))

    for event in heapq.merge(benign, beacon, stealth, key=lambda e: e["ts"]):
        yield event
