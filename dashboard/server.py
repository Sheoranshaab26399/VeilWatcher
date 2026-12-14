"""
dashboard/server.py  (Phase 8 - real-time dashboard backend)
------------------------------------------------------------
FastAPI server that shows VeilWatcher live in the browser.

It does two things:
  1. Runs a detection run on a background thread (started from the dashboard's
     Start button). This means you do not have to switch between the terminal and
     the browser during a demo.
  2. Pushes every analysed packet over a WebSocket as soon as it is processed,
     so alerts appear on screen live -- this is the "real-time" claim made in the
     synopsis.

How to run (from inside the veilwatcher folder):
    pip install fastapi "uvicorn[standard]"
    python dashboard/server.py
    then open in your browser: http://127.0.0.1:8000

Design notes (may be asked in the viva):

  * The detection logic is NOT rewritten here. The server only imports and uses
    vw.engine.Engine. This is why the dashboard and the terminal produce exactly
    the same result -- if the detection logic had been copy-pasted, the two could
    diverge and become hard to maintain.

  * The engine runs on a separate thread, not in the web server's event loop.
    If it ran in the event loop, time.sleep(delay) would block the whole server
    and the browser would freeze.

  * The SQLite connection is created inside the engine thread. A SQLite
    connection object should only be used on the thread that created it, so the
    runner thread keeps its own connection, and the read-only API calls open
    their own short-lived connections.

  * Events live in a deque (maxlen 400). An unbounded list would fill RAM on a
    long run. Each event gets an increasing `seq` number, and the client sends
    back its last seq to request only the newer events -- so a reconnect does not
    need the whole data set re-sent.

WebSocket support:
  Uvicorn needs a WebSocket library to serve /ws. We try to use "websockets"
  first (faster), then fall back to "wsproto". If neither is installed, uvicorn
  logs "No supported WebSocket library detected" and the browser shows
  ERR_CONNECTION_REFUSED. Install either one (see requirements.txt) -- the server
  still runs, but live updates then fall back to HTTP polling in the frontend.
"""

import os
import sys
import threading
import time
from collections import deque

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import config
from vw.db import Database, wipe_db_file
from vw.engine import Engine
from vw.simulator import stream

try:
    import uvicorn
    from fastapi import FastAPI, WebSocket, WebSocketDisconnect
    from fastapi.responses import FileResponse, JSONResponse
except ImportError:
    sys.exit(
        "\nFastAPI is not installed. Run:\n"
        "    pip install fastapi \"uvicorn[standard]\"\n\n"
        "If you cannot install it, the project still works without the dashboard:\n"
        "    python main.py --mode sim --count 300\n"
    )


def _pick_ws_backend():
    """
    Decide which WebSocket implementation uvicorn should use.

    Returns (ws_setting, library_name). We prefer "websockets" (faster and the
    one uvicorn installs by default with [standard]); if it is missing we use
    "wsproto". If neither is importable we return ("none", None) so the server
    still starts and the frontend falls back to HTTP polling.
    """
    try:
        import websockets  # noqa: F401
        return "websockets", "websockets"
    except ImportError:
        pass
    try:
        import wsproto  # noqa: F401
        return "wsproto", "wsproto"
    except ImportError:
        pass
    return "none", None


WS_BACKEND, WS_LIB = _pick_ws_backend()

STATIC_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static")
MAX_FEED = 400          # how many recent events to keep in memory


# ======================================================================
#  Shared run state (used by both the web thread and the engine thread)
# ======================================================================
class RunState:
    """
    The engine thread writes to this; the WebSocket handler reads it.
    Two threads are working on the same data, so every access is inside a lock.
    """

    def __init__(self):
        self.lock = threading.Lock()
        self.thread = None
        self.stop_flag = False
        self.reset()

    def reset(self):
        self.running = False
        self.seq = 0
        self.events = deque(maxlen=MAX_FEED)
        self.protos = {}          # proto -> {"n", "alerts", "score_sum"}
        self.summary = self._empty_summary()
        self.started_at = None
        self.target = 0
        self.processed = 0
        self.error = ""

    @staticmethod
    def _empty_summary():
        return {
            "running": False, "processed": 0, "target": 0, "elapsed": 0.0,
            "stats": {}, "metrics": None, "source_metrics": None,
            "responder": {"blocked": [], "permanent": [], "monitored": [],
                          "offenders": {}},
            "protocols": [], "error": "",
        }

    # ---------------- called from the engine thread ----------------
    def record(self, event, result, engine, dropped=False):
        with self.lock:
            self.seq += 1
            self.processed += 1
            proto = event.get("proto", "?")
            p = self.protos.setdefault(
                proto, {"n": 0, "scored": 0, "alerts": 0, "score_sum": 0})
            p["n"] += 1

            if dropped:
                # Packet from a blocked source -- the engine did not analyse it.
                # It is important to show this in the feed, because it is the
                # real proof that mitigation worked.
                item = {
                    "seq": self.seq, "src": event.get("src", ""),
                    "dst": event.get("dst", ""), "proto": proto,
                    "direction": event.get("direction", ""),
                    "size": int(event.get("size", 0)),
                    "score": None, "verdict": "DROPPED", "action": "DROPPED",
                    "reasons": ["packet from a blocked source -- discarded without analysis"],
                    "payload": (event.get("payload") or "")[:90],
                    "label": event.get("label"),
                }
            else:
                score = int(result["score"])
                p["scored"] += 1
                p["score_sum"] += score
                if result["verdict"] != "NORMAL":
                    p["alerts"] += 1
                item = {
                    "seq": self.seq, "src": event.get("src", ""),
                    "dst": event.get("dst", ""), "proto": proto,
                    "direction": event.get("direction", ""),
                    "size": int(event.get("size", 0)),
                    "score": score, "verdict": result["verdict"],
                    "action": result["action"],
                    "reasons": result.get("reasons", [])[:4],
                    "payload": (event.get("payload") or "")[:90],
                    "label": event.get("label"),
                    "bonus": result.get("correlation_bonus", 0),
                }
            self.events.append(item)
            self.summary = self._build_summary(engine)

    def _build_summary(self, engine):
        """Called from inside the lock only."""
        protos = []
        for name, p in sorted(self.protos.items()):
            # The average only covers packets that actually got a score. Dropped
            # packets have no score; including them in the denominator would keep
            # pulling the average down.
            scored = p["scored"]
            protos.append({
                "proto": name, "n": p["n"], "alerts": p["alerts"],
                "avg_score": round(p["score_sum"] / scored, 1) if scored else 0.0,
            })
        return {
            "running": self.running,
            "processed": self.processed,
            "target": self.target,
            "elapsed": round(time.time() - self.started_at, 1) if self.started_at else 0.0,
            "stats": dict(engine.stats),
            "metrics": engine.metrics(),
            "source_metrics": engine.source_metrics(),
            "responder": engine.responder.summary(),
            "protocols": protos,
            "error": self.error,
        }

    # ---------------- called from the web thread ----------------
    def since(self, cursor, limit=150):
        """Events after the client's last seq + a fresh summary."""
        with self.lock:
            items = [e for e in self.events if e["seq"] > cursor]
            if len(items) > limit:
                items = items[-limit:]
            new_cursor = items[-1]["seq"] if items else cursor
            summary = dict(self.summary)
            summary["running"] = self.running
            return items, summary, new_cursor

    def snapshot(self):
        with self.lock:
            summary = dict(self.summary)
            summary["running"] = self.running
            return summary


STATE = RunState()


# ======================================================================
#  Background runner
# ======================================================================
def _runner(count, delay, seed, use_ml, do_reset):
    """Run the whole detection run on a separate thread."""
    db = None
    n = 0
    try:
        if do_reset:
            wipe_db_file()
        db = Database()
        engine = Engine(db=db, use_ml=use_ml, verbose=False)

        for event in stream(total=count, benign_ratio=config.SIM_BENIGN_RATIO,
                            seed=seed):
            if STATE.stop_flag:
                break
            result = engine.process(event)
            # process() returns None when the source is already blocked (packet dropped)
            STATE.record(event, result, engine, dropped=(result is None))
            n += 1
            # Commit periodically. Otherwise evidence only reaches disk when the
            # run ends, and clicking an offender during the run would show nothing
            # (the evidence API reads through its own separate connection).
            if n % 25 == 0:
                db.commit()
            if delay > 0:
                time.sleep(delay)

        engine.finish()
    except Exception as e:                      # noqa: BLE001
        with STATE.lock:
            STATE.error = "%s: %s" % (type(e).__name__, e)
    finally:
        if db is not None:
            try:
                db.close()
            except Exception:                   # noqa: BLE001
                pass
        with STATE.lock:
            STATE.running = False
            STATE.summary["running"] = False
            STATE.summary["error"] = STATE.error


# ======================================================================
#  App
# ======================================================================
app = FastAPI(title="VeilWatcher Dashboard")


@app.get("/")
def index():
    return FileResponse(os.path.join(STATIC_DIR, "index.html"))


@app.get("/api/config")
def api_config():
    """Send the thresholds to the dashboard so it can colour-code correctly."""
    return {
        "monitor_threshold": config.MONITOR_THRESHOLD,
        "block_threshold": config.BLOCK_THRESHOLD,
        "repeat_limit": config.REPEAT_LIMIT,
        "block_duration": config.BLOCK_DURATION_SECONDS,
        "weights": config.WEIGHTS,
        "benign_ratio": config.SIM_BENIGN_RATIO,
    }


@app.post("/api/start")
def api_start(count: int = 300, delay: float = 0.05, seed: int = 7,
              ml: bool = True, reset: bool = True):
    if STATE.running:
        return JSONResponse({"ok": False, "error": "a run is already in progress"},
                            status_code=409)

    count = max(10, min(int(count), 5000))
    delay = max(0.0, min(float(delay), 1.0))

    STATE.stop_flag = False
    STATE.reset()
    STATE.running = True
    STATE.target = count
    STATE.started_at = time.time()

    STATE.thread = threading.Thread(
        target=_runner, args=(count, delay, seed, ml, reset), daemon=True)
    STATE.thread.start()
    return {"ok": True, "count": count, "seed": seed, "ml": ml}


@app.post("/api/stop")
def api_stop():
    STATE.stop_flag = True
    return {"ok": True}


@app.get("/api/summary")
def api_summary():
    """The dashboard can poll this if the WebSocket is unavailable (fallback)."""
    return STATE.snapshot()


@app.get("/api/events")
def api_events(since: int = 0):
    items, summary, cursor = STATE.since(since)
    return {"events": items, "summary": summary, "cursor": cursor}


@app.get("/api/evidence/{src}")
def api_evidence(src: str, limit: int = 6):
    """
    The forensic record for one source, read from the database. It shows that the
    system does not just raise alerts -- it also saves proof (payload snippet +
    which reasons fired). We open our own connection because the runner thread's
    connection belongs to a different thread (SQLite cross-thread use is not
    allowed).
    """
    if not os.path.exists(config.DB_PATH):
        return {"src": src, "rows": []}
    db = Database()
    try:
        rows = db.evidence_for(src, limit=limit)
        return {"src": src, "rows": [dict(r) for r in rows]}
    finally:
        db.close()


@app.websocket("/ws")
async def websocket_feed(websocket: WebSocket):
    """
    As soon as a client connects we also send the past events (backlog), so a
    page refresh does not leave the screen blank.
    """
    import asyncio

    await websocket.accept()
    cursor = 0
    try:
        while True:
            items, summary, cursor = STATE.since(cursor)
            await websocket.send_json({"events": items, "summary": summary})
            await asyncio.sleep(0.35)
    except WebSocketDisconnect:
        pass
    except Exception:                            # noqa: BLE001
        pass


# ======================================================================
def main():
    import argparse
    ap = argparse.ArgumentParser(description="VeilWatcher dashboard server")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8000)
    args = ap.parse_args()

    print("=" * 68)
    print(" VeilWatcher dashboard")
    print(" open in your browser:  http://%s:%d" % (args.host, args.port))
    print(" press Ctrl+C to stop")
    if WS_LIB:
        print(" websocket backend    :  %s (live updates enabled)" % WS_LIB)
    else:
        print(" websocket backend    :  NONE - install 'websockets' or 'wsproto'")
        print("                        the dashboard will fall back to polling")
    print("=" * 68)
    uvicorn.run(app, host=args.host, port=args.port,
                ws=WS_BACKEND, log_level="warning")


if __name__ == "__main__":
    main()
