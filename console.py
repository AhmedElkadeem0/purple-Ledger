"""The Command Center: one page over the running exercise. It shows what the systems recorded and can start a new exercise.

Decisions are not made here. They stay in Blue and GRC, under the name of the person who signs in there.
"""
import json
import os
import subprocess
import sys
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent
PORT, OUT, PAGES = 8400, ROOT / "out", ROOT / "console"
SYSTEMS = {"red": ("http://127.0.0.1:8787", "/"), "blue": ("http://127.0.0.1:8421", "/health"), "grc": ("http://127.0.0.1:8429", "/health")}
FILES = {"/": ("index.html", "text/html; charset=utf-8"), "/app.js": ("app.js", "text/javascript"), "/style.css": ("style.css", "text/css"),
         "/Geist-Variable.woff2": ("Geist-Variable.woff2", "font/woff2"), "/GeistMono-Variable.woff2": ("GeistMono-Variable.woff2", "font/woff2")}
alive, beats, lock, job = {}, {}, threading.Lock(), {"process": None}


def watch():
    while True:
        for name, (url, path) in SYSTEMS.items():
            try:
                with urllib.request.urlopen(url + path, timeout=2) as r:
                    alive[name] = r.status == 200
                    beats[name] = beats.get(name, 0) + alive[name]      # the pulse on the map: this system answered just now
            except OSError:
                alive[name] = False
        time.sleep(3)


def working():
    return job["process"] is not None and job["process"].poll() is None


def running(pid):
    try:
        os.kill(int(pid), 0)
        return True
    except (OSError, TypeError, ValueError):
        return False


def state():
    try:
        found = json.loads((OUT / "state.json").read_text())
    except (OSError, ValueError):
        found = {"status": "starting" if working() else "none"}
    if working() and found["status"] in ("done", "failed") and found.get("pid") != job["process"].pid:
        found = {"status": "starting"}      # the new exercise has not written anything yet
    if found["status"] == "starting" and not working() and not running(found.get("pid")):
        found = {"status": "failed", "problem": "The last start was interrupted."}
    if found["status"] == "running" and not running(found.get("pid")):
        found |= {"status": "failed", "waiting": None, "problem": "The exercise stopped before it was finished."}
    return found | {"systems": {k: {"url": v[0], "up": alive.get(k), "beat": beats.get(k, 0)} for k, v in SYSTEMS.items()}, "report": (OUT / "run.json").exists()}


def start(rehearse, red_live=False):
    with lock:
        if working():
            return False
        with (OUT / "console.log").open("w") as log:
            job["process"] = subprocess.Popen([sys.executable, str(ROOT / "purple.py"), "new",
                                               *(["--rehearse"] if rehearse else []), *(["--red-live"] if red_live else [])], cwd=ROOT, stdout=log, stderr=log)
        return True


class Page(BaseHTTPRequestHandler):
    def answer(self, status, body, kind="application/json"):
        body = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.send_response(status)
        for k, v in {"Content-Type": kind, "Content-Length": len(body), "Cache-Control": "no-cache", "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer",
                     "Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'" + (" 'unsafe-inline'" if self.path == "/report" else "")
                     + "; font-src 'self'; connect-src 'self'; img-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"}.items():
            self.send_header(k, str(v))
        self.end_headers()
        self.wfile.write(body)

    def local(self):
        """Refuse other names for this machine, so that a foreign website cannot reach the page through DNS."""
        ok = self.headers.get("Host") in (f"127.0.0.1:{PORT}", f"localhost:{PORT}")
        if not ok:
            self.answer(403, {"detail": "wrong host"})
        return ok

    def do_GET(self):
        if not self.local():
            return
        if self.path in FILES:
            name, kind = FILES[self.path]
            self.answer(200, (PAGES / name).read_bytes(), kind)
        elif self.path == "/api/state":
            self.answer(200, state())
        elif self.path == "/api/stream":
            self.stream()
        elif self.path == "/report" and (OUT / "run.json").exists():
            import purple
            import report
            try:
                self.answer(200, Path(report.write(OUT, purple.logins()[purple.ANALYST], purple.call, purple.GRC)).read_bytes(), "text/html; charset=utf-8")
            except (OSError, purple.Refused, StopIteration, KeyError):
                self.answer(503, b"GRC does not answer, so the report cannot be written now.", "text/plain")
        else:
            self.answer(404, {"detail": "not found"})

    def stream(self):
        """Send the state whenever something in it changes, until the page is closed."""
        self.send_response(200)
        for k, v in {"Content-Type": "text/event-stream", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"}.items():
            self.send_header(k, v)
        self.end_headers()
        last, quiet = None, 0
        try:
            while True:
                now = json.dumps(state())
                if now != last or quiet > 50:
                    self.wfile.write(f"data: {now}\n\n".encode())
                    self.wfile.flush()
                    last, quiet = now, 0
                quiet += 1
                time.sleep(.2)
        except OSError:
            pass

    def do_POST(self):
        # Another website cannot send this header without our consent, so it cannot start or delete an exercise.
        if not self.local():
            return None
        if self.path != "/api/start" or self.headers.get("X-Command-Center") != "1":
            return self.answer(403, {"detail": "refused"})
        size = int(self.headers.get("Content-Length") or 0)
        try:
            body = json.loads(self.rfile.read(min(size, 1000)))
            mode, red_live = body["mode"], bool(body.get("red"))
        except (ValueError, KeyError, TypeError):
            mode, red_live = None, False
        if mode not in ("live", "rehearse"):
            return self.answer(422, {"detail": "mode must be live or rehearse"})
        started = start(mode == "rehearse", red_live)
        self.answer(202 if started else 409, {"detail": "started" if started else "an exercise is already running"})

    def log_message(self, *_):
        pass


def serve():
    OUT.mkdir(exist_ok=True)
    threading.Thread(target=watch, daemon=True).start()
    print(f"Command Center: http://127.0.0.1:{PORT}   (Ctrl+C stops it)", flush=True)
    try:
        ThreadingHTTPServer(("127.0.0.1", PORT), Page).serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        if working():
            job["process"].terminate()
