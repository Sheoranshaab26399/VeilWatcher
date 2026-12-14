"""
db.py  (Phase 7 - storage & forensic evidence)
----------------------------------------------
SQLite database. We chose SQLite so that no server has to be installed -- the
whole record fits in a single file (data/veilwatcher.db), and the dashboard can
read that same file directly afterwards.

Three tables:
  events    - a record of every analyzed packet (score, verdict, features)
  offenders - how many times each source has been blocked, and whether it is
              permanent (this keeps the repeat-offender logic across runs)
  evidence  - a detailed forensic record of only the high-risk alerts: a snippet
              of the payload, which rules fired, the score breakdown, and the
              reasons. This is the part of our gap that the literature leaves out --
              after an alert the proof should be saved too.

The payload snippet is limited (default 200 chars) -- enough for forensic value
and it keeps the DB from bloating.
"""

import json
import os
import sqlite3
from datetime import datetime

import config

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    ts           REAL,
    detected_at  TEXT,
    src          TEXT,
    dst          TEXT,
    proto        TEXT,
    direction    TEXT,
    size         INTEGER,
    score        INTEGER,
    verdict      TEXT,
    action       TEXT,
    rule_hits    TEXT,
    features     TEXT,
    label        INTEGER
);
CREATE INDEX IF NOT EXISTS idx_events_src   ON events(src);
CREATE INDEX IF NOT EXISTS idx_events_score ON events(score);

CREATE TABLE IF NOT EXISTS offenders (
    src         TEXT PRIMARY KEY,
    hit_count   INTEGER,
    permanent   INTEGER,
    first_seen  TEXT,
    last_seen   TEXT
);

CREATE TABLE IF NOT EXISTS evidence (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id        INTEGER,
    detected_at     TEXT,
    src             TEXT,
    proto           TEXT,
    score           INTEGER,
    action          TEXT,
    reasons         TEXT,
    components      TEXT,
    payload_snippet TEXT,
    FOREIGN KEY(event_id) REFERENCES events(id)
);
CREATE INDEX IF NOT EXISTS idx_evidence_src ON evidence(src);
"""


def _now():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


class Database:
    def __init__(self, path=None):
        self.path = path or config.DB_PATH
        self.conn = sqlite3.connect(self.path)
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript(SCHEMA)
        self.conn.commit()

    # ---------------- events ----------------
    def insert_event(self, event, result, verdict, action):
        """
        event  - the captured dict
        result - the scorer's output dict (score, components, reasons)
        return: event id (to link evidence to)
        """
        cur = self.conn.execute(
            """INSERT INTO events
               (ts, detected_at, src, dst, proto, direction, size, score,
                verdict, action, rule_hits, features, label)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (
                float(event.get("ts", 0.0)), _now(),
                event.get("src", ""), event.get("dst", ""),
                event.get("proto", ""), event.get("direction", ""),
                int(event.get("size", 0)), int(result["score"]),
                verdict, action,
                json.dumps(result.get("rule_hits", [])),
                json.dumps(result.get("features", {})),
                event.get("label"),
            ),
        )
        return cur.lastrowid

    # ---------------- evidence ----------------
    def insert_evidence(self, event_id, event, result, action, snippet_len=200):
        payload = event.get("payload", "") or ""
        self.conn.execute(
            """INSERT INTO evidence
               (event_id, detected_at, src, proto, score, action,
                reasons, components, payload_snippet)
               VALUES (?,?,?,?,?,?,?,?,?)""",
            (
                event_id, _now(), event.get("src", ""), event.get("proto", ""),
                int(result["score"]), action,
                json.dumps(result.get("reasons", [])),
                json.dumps(result.get("components", {})),
                payload[:snippet_len],
            ),
        )

    # ---------------- offenders ----------------
    def upsert_offender(self, src, hit_count, permanent):
        row = self.conn.execute(
            "SELECT first_seen FROM offenders WHERE src=?", (src,)
        ).fetchone()
        now = _now()
        if row is None:
            self.conn.execute(
                """INSERT INTO offenders (src, hit_count, permanent, first_seen, last_seen)
                   VALUES (?,?,?,?,?)""",
                (src, int(hit_count), 1 if permanent else 0, now, now),
            )
        else:
            self.conn.execute(
                "UPDATE offenders SET hit_count=?, permanent=?, last_seen=? WHERE src=?",
                (int(hit_count), 1 if permanent else 0, now, src),
            )

    def load_offenders(self):
        """[(src, hit_count, permanent_bool), ...] -- used at responder startup."""
        rows = self.conn.execute(
            "SELECT src, hit_count, permanent FROM offenders").fetchall()
        return [(r["src"], r["hit_count"], bool(r["permanent"])) for r in rows]

    # ---------------- queries (report / dashboard ke liye) ----------------
    def top_alerts(self, limit=10):
        return self.conn.execute(
            """SELECT id, detected_at, src, proto, score, verdict, action
               FROM events WHERE score >= ?
               ORDER BY score DESC, id DESC LIMIT ?""",
            (config.MONITOR_THRESHOLD, limit),
        ).fetchall()

    def stats(self):
        c = self.conn
        total = c.execute("SELECT COUNT(*) FROM events").fetchone()[0]
        alerts = c.execute("SELECT COUNT(*) FROM events WHERE score >= ?",
                           (config.MONITOR_THRESHOLD,)).fetchone()[0]
        blocked = c.execute("SELECT COUNT(*) FROM events WHERE action LIKE '%BLOCK%'"
                            ).fetchone()[0]
        offenders = c.execute("SELECT COUNT(*) FROM offenders").fetchone()[0]
        perm = c.execute("SELECT COUNT(*) FROM offenders WHERE permanent=1").fetchone()[0]
        ev = c.execute("SELECT COUNT(*) FROM evidence").fetchone()[0]
        return {"events": total, "alerts": alerts, "blocked_events": blocked,
                "offenders": offenders, "permanent": perm, "evidence": ev}

    def by_protocol(self):
        return self.conn.execute(
            """SELECT proto, COUNT(*) AS n, AVG(score) AS avg_score,
                      SUM(CASE WHEN score >= ? THEN 1 ELSE 0 END) AS alerts
               FROM events GROUP BY proto""",
            (config.MONITOR_THRESHOLD,),
        ).fetchall()

    def evidence_for(self, src, limit=5):
        return self.conn.execute(
            """SELECT detected_at, proto, score, action, reasons, payload_snippet
               FROM evidence WHERE src=? ORDER BY score DESC LIMIT ?""",
            (src, limit),
        ).fetchall()

    # ---------------- housekeeping ----------------
    def commit(self):
        self.conn.commit()

    def close(self):
        self.conn.commit()
        self.conn.close()

    def reset(self):
        """Wipe all data (for a fresh demo)."""
        self.conn.executescript(
            "DELETE FROM events; DELETE FROM evidence; DELETE FROM offenders;")
        self.conn.commit()


def wipe_db_file(path=None):
    """Delete the DB file itself (for the --reset flag)."""
    path = path or config.DB_PATH
    if os.path.exists(path):
        os.remove(path)
        return True
    return False
