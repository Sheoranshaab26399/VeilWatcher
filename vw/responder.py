"""
responder.py  (Phase 6 - mitigation & adaptive response)
--------------------------------------------------------
This module decides what to do after a detection. The literature has a lot of
work on detection, but the response is rarely tied to it -- that is the gap we
close here. The risk score directly decides the action:

    score < MONITOR_THRESHOLD    ->  ALLOW    (do nothing, normal traffic)
    score < BLOCK_THRESHOLD      ->  MONITOR  (put on the watchlist, log it)
    score >= BLOCK_THRESHOLD     ->  BLOCK    (block the source temporarily)
    repeated blocks (>= REPEAT_LIMIT) ->  PERMANENT BLOCK

One important design decision: a normal block is TEMPORARY
(config.BLOCK_DURATION_SECONDS). When the time runs out the source unblocks
itself and goes back to being monitored. If the same source is caught again its
offence count grows, and once it reaches REPEAT_LIMIT a PERMANENT block is applied.

Why do it this way? Two reasons:
  1. Blocking a genuine user forever over a borderline packet is wrong -- it
     would break the network (fail2ban uses temporary bans for the same reason).
  2. If the block were permanent from the start, all of that source's traffic
     would be dropped forever and it would never get "caught" again -- meaning
     the repeat-offender escalation would never trigger. A temporary block lets
     the system gather repeated proof that this source really is an attacker,
     and only then apply the permanent block.

Two blocking modes:
  1. App-level blocklist (DEFAULT, safe)  -> the blocked source's packets are
     dropped inside the pipeline. Runs on every machine, breaks nothing, perfect
     for the demo.
  2. OS firewall (config.ENABLE_OS_FIREWALL = True) -> on Linux, as root, applies
     a real iptables DROP rule. Only turn this on in your lab VM, not on the
     college network.
"""

import platform
import shutil
import subprocess

import config


class Responder:
    def __init__(self, db=None, enable_os_firewall=None, verbose=True,
                 block_duration=None):
        """
        db - vw.db.Database instance (optional). If provided, blocks and offender
             counts get persisted to the database.
        """
        self.db = db
        self.verbose = verbose
        self.enable_fw = (config.ENABLE_OS_FIREWALL if enable_os_firewall is None
                          else enable_os_firewall)
        self.block_duration = (config.BLOCK_DURATION_SECONDS if block_duration is None
                               else block_duration)

        self.block_until = {}         # src -> blocked until this timestamp
        self.permanent = set()        # permanently blocked (never expires)
        self.hits = {}                # src -> how many times it was blocked
        self.monitored = set()
        self.timeline = []            # (ts, src, action) -- for the report

        # reload the previous run's permanent blocks (persistence)
        if self.db is not None:
            for src, count, perm in self.db.load_offenders():
                self.hits[src] = count
                if perm:
                    self.permanent.add(src)
            if self.verbose and self.permanent:
                print("[RESP] loaded %d permanently blocked sources from the previous run: %s"
                      % (len(self.permanent), ", ".join(sorted(self.permanent))))

    # ---------------- checks ----------------
    def is_blocked(self, src, ts):
        """
        main.py / engine checks this on every packet.
        A permanent block always returns True. A temporary block removes itself
        when its time runs out (and prints an unblock message).
        """
        if src in self.permanent:
            return True
        until = self.block_until.get(src)
        if until is None:
            return False
        if float(ts) < until:
            return True
        # ---- block has expired ----
        del self.block_until[src]
        if self.verbose:
            print("[RESP] %s temporary block ended -- back on monitoring" % src)
        return False

    def blocked_sources(self):
        return sorted(set(self.block_until) | self.permanent)

    def is_offender(self, src):
        """
        Has this source ever been blocked (whether or not it is blocked now)?
        Baseline learning asks this -- once a source has been caught we must never
        learn "what normal is" from its traffic. Otherwise an attacker would shift
        the baseline in its favour by sending small amounts of traffic
        (baseline poisoning).
        """
        return self.hits.get(src, 0) > 0

    # ---------------- main decision ----------------
    def handle(self, src, score, ts, proto=None, reasons=None):
        """
        return: dict {"action": .., "permanent": bool, "hits": int, "note": str}
        action: "ALLOW" | "MONITOR" | "BLOCK" | "PERMANENT_BLOCK"
        """
        reasons = reasons or []
        ts = float(ts)

        if score < config.MONITOR_THRESHOLD:
            return {"action": "ALLOW", "permanent": False,
                    "hits": self.hits.get(src, 0), "note": ""}

        if score < config.BLOCK_THRESHOLD:
            self.monitored.add(src)
            return {"action": "MONITOR", "permanent": False,
                    "hits": self.hits.get(src, 0),
                    "note": "added to watchlist"}

        # ---- block zone ----
        self.hits[src] = self.hits.get(src, 0) + 1
        count = self.hits[src]

        permanent = count >= config.REPEAT_LIMIT
        if permanent:
            self.permanent.add(src)
            self.block_until.pop(src, None)
        else:
            self.block_until[src] = ts + self.block_duration

        note = self._apply_block(src, permanent)
        action = "PERMANENT_BLOCK" if permanent else "BLOCK"
        self.timeline.append((ts, src, action))

        if self.db is not None:
            self.db.upsert_offender(src, count, permanent)

        if self.verbose:
            if permanent:
                print("[RESP] %s -> PERMANENT BLOCK  (offence #%d, caught %d times, "
                      "score %d)  | %s" % (src, count, count, score, note))
            else:
                print("[RESP] %s -> BLOCK for %ds  (offence #%d, score %d)  | %s"
                      % (src, self.block_duration, count, score, note))

        return {"action": action, "permanent": permanent, "hits": count, "note": note}

    # ---------------- a blocked source tried again ----------------
    def note_dropped(self, src):
        """
        A blocked source's packet was dropped -- this is only for counting
        (the report shows how many packets the mitigation stopped).
        """
        self.timeline.append((None, src, "DROPPED"))

    # ---------------- actual blocking ----------------
    def _apply_block(self, src, permanent):
        """
        The app-level blocklist is always applied (it was set above).
        The OS firewall is optional.
        """
        if not self.enable_fw:
            return "app-level blocklist"

        if platform.system() != "Linux":
            return "OS firewall skipped (only supported on Linux), app-level block active"

        if shutil.which("iptables") is None:
            return "iptables not found, app-level block active"

        try:
            # -C checks first whether the rule already exists (avoids a duplicate)
            check = subprocess.run(
                ["iptables", "-C", "INPUT", "-s", src, "-j", "DROP"],
                capture_output=True, timeout=5,
            )
            if check.returncode != 0:
                subprocess.run(
                    ["iptables", "-I", "INPUT", "-s", src, "-j", "DROP"],
                    capture_output=True, timeout=5, check=True,
                )
            return "iptables DROP rule applied"
        except subprocess.CalledProcessError:
            return "iptables failed (needs root), app-level block active"
        except Exception as e:
            return "iptables error: %s, app-level block active" % e

    def unblock(self, src):
        """Manual unblock (does not remove permanent blocks). For testing."""
        if src in self.permanent:
            return False
        self.block_until.pop(src, None)
        if self.enable_fw and platform.system() == "Linux" and shutil.which("iptables"):
            subprocess.run(["iptables", "-D", "INPUT", "-s", src, "-j", "DROP"],
                           capture_output=True)
        return True

    # ---------------- summary ----------------
    def summary(self):
        ever_blocked = sorted(self.hits)
        return {
            "blocked": ever_blocked,
            "permanent": sorted(self.permanent),
            "monitored": sorted(self.monitored - set(ever_blocked)),
            "offenders": dict(sorted(self.hits.items(), key=lambda kv: -kv[1])),
        }
