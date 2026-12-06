#!/usr/bin/env python3
"""SecureChat web UI - run one instance per machine.

  python web.py --name alice                 -> open http://127.0.0.1:8000
  python web.py --name bob --web-port 8001   (second instance on the SAME machine)

The browser talks only to this local backend (bound to 127.0.0.1).
The backend talks to the other machine's backend over TCP (--chat-port, default 5000).
"""
import argparse
import json
import os
import threading
import webbrowser
from functools import wraps

from flask import Flask, Response, jsonify, request, send_from_directory

from securechat.engine import Engine, UserError

HERE = os.path.dirname(os.path.abspath(__file__))
app = Flask(__name__, static_folder=os.path.join(HERE, "web"), static_url_path="/static")
engine: Engine = None
CHAT_PORT = 5000


def api(fn):
    @wraps(fn)
    def wrapper(*a, **k):
        try:
            return jsonify(ok=True, **(fn(*a, **k) or {}))
        except UserError as e:
            return jsonify(ok=False, error=str(e)), 400
        except Exception as e:  # unexpected
            return jsonify(ok=False, error=f"Internal error: {e!r}"), 500
    return wrapper


@app.get("/")
def index():
    return send_from_directory(app.static_folder, "index.html")


@app.get("/api/history")
def history():
    return jsonify(engine.events)


@app.get("/api/events")
def events():
    start = int(request.headers.get("Last-Event-ID", -1)) + 1

    def gen():
        i = start
        while True:
            with engine.cond:
                if i >= len(engine.events):
                    engine.cond.wait(timeout=15)
                batch = engine.events[i:]
                i = len(engine.events)
            if not batch:
                yield ": keepalive\n\n"
            for ev in batch:
                yield f"id: {ev['id']}\ndata: {json.dumps(ev)}\n\n"

    return Response(gen(), mimetype="text/event-stream",
                    headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


@app.post("/api/connect")
@api
def connect():
    d = request.get_json(force=True)
    port = int(d.get("port") or CHAT_PORT)
    if d.get("mode") == "listen":
        engine.start_listen(port)
    else:
        engine.start_connect(d.get("ip"), port)


@app.post("/api/disconnect")
@api
def disconnect():
    engine.disconnect()


@app.post("/api/sendkey")
@api
def sendkey():
    engine.send_key()


@app.post("/api/trust")
@api
def trust():
    engine.trust()


@app.post("/api/reject")
@api
def reject():
    engine.reject()


@app.post("/api/keyagree")
@api
def keyagree():
    engine.key_agree()


@app.post("/api/mode")
@api
def mode():
    engine.set_mode(request.get_json(force=True).get("mode"))


@app.post("/api/send")
@api
def send():
    engine.send_chat(request.get_json(force=True).get("text"))


@app.post("/api/demo/tamper")
@api
def demo_tamper():
    engine.demo_tamper()


@app.post("/api/demo/replay")
@api
def demo_replay():
    engine.demo_replay()


def main():
    global engine, CHAT_PORT
    ap = argparse.ArgumentParser(description="SecureChat web UI")
    ap.add_argument("--name", default="user", help="profile name (keys in keys/<name>/)")
    ap.add_argument("--web-port", type=int, default=8000, help="port of the local web UI")
    ap.add_argument("--chat-port", type=int, default=5000, help="TCP port used between the two clients")
    ap.add_argument("--keys-dir", default="keys")
    ap.add_argument("--no-browser", action="store_true")
    a = ap.parse_args()
    CHAT_PORT = a.chat_port
    engine = Engine(a.name, a.keys_dir)
    url = f"http://127.0.0.1:{a.web_port}"
    print(f"\n  SecureChat web UI for '{a.name}'  ->  {url}")
    print(f"  Chat TCP port: {a.chat_port}   Keys: {engine.keys_dir}\n")
    if not a.no_browser:
        threading.Timer(1.0, lambda: webbrowser.open(url)).start()
    app.run(host="127.0.0.1", port=a.web_port, threaded=True, debug=False)


if __name__ == "__main__":
    main()
