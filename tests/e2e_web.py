"""End-to-end test of the WEB backend (no browser needed).
Starts two backends on localhost and drives them through the HTTP API.
Usage: python tests/e2e_web.py   -> exit code 0 when everything passes"""
import json, os, subprocess, sys, tempfile, time, urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
tmp = tempfile.mkdtemp()
A, B = 8110, 8111


def start(name, web):
    return subprocess.Popen([sys.executable, os.path.join(ROOT, "web.py"), "--name", name, "--web-port", str(web),
                             "--chat-port", "5110", "--keys-dir", tmp, "--no-browser"],
                            cwd=ROOT, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def call(port, path, body=None):
    req = urllib.request.Request(f"http://127.0.0.1:{port}{path}", data=None if path == "/api/history" else json.dumps(body or {}).encode(),
                                 headers={"Content-Type": "application/json"})
    try:
        return json.load(urllib.request.urlopen(req))
    except urllib.error.HTTPError as e:
        return json.load(e)


def hist(port):
    return call(port, "/api/history")


def state(port):
    return [e for e in hist(port) if e["type"] == "state"][-1]["state"]


def texts(port, kind="log"):
    return " | ".join(e.get("text", "") for e in hist(port) if e["type"] == kind)


pa, pb = start("alice", A), start("bob", B)
time.sleep(2.5)
S = lambda: time.sleep(0.8)
try:
    call(A, "/api/connect", {"mode": "listen"}); S()
    call(B, "/api/connect", {"mode": "connect", "ip": "127.0.0.1"}); S()
    call(A, "/api/send", {"text": "clear hello"}); call(B, "/api/send", {"text": "clear reply"}); S()
    early = call(A, "/api/keyagree")                      # must be refused
    call(A, "/api/sendkey"); S()
    sb = state(B); pending_ok = bool(sb["pending_fp"])
    call(B, "/api/trust"); S(); call(A, "/api/trust"); S()
    call(A, "/api/keyagree"); S()
    call(A, "/api/send", {"text": "top secret A"}); call(B, "/api/send", {"text": "top secret B"}); S()
    call(A, "/api/demo/tamper"); S(); call(A, "/api/demo/replay"); S()
    ha, hb = hist(A), hist(B)
    chats = lambda h: [(e["dir"], e.get("encrypted"), e["text"]) for e in h if e["type"] == "chat" and e["dir"] != "sys"]
    wire_out_a = [e for e in ha if e["type"] == "wire" and e["dir"] == "out"]
    leak = any("top secret" in json.dumps(e["frame"]) for e in ha + hb if e["type"] == "wire")
    vb = [(e["n"], e["ok"]) for e in hb if e["type"] == "verify" and e["flow"] == "responder"]
    checks = {
        "fingerprints differ & keys stored": state(A)["my_fp"] != state(B)["my_fp"],
        "clear text delivered both ways": ("in", False, "clear reply") in chats(ha) and ("in", False, "clear hello") in chats(hb),
        "key agreement refused before verification": early.get("ok") is False,
        "fingerprint prompt shown to peer": pending_ok,
        "mutual verification": state(A)["peer_verified_me"] and state(B)["peer_verified_me"],
        "session key on both sides": state(A)["session"] and state(B)["session"],
        "encrypted chat both ways": ("in", True, "top secret B") in chats(ha) and ("in", True, "top secret A") in chats(hb),
        "plaintext never on the wire after key agreement": not leak,
        "wire shows ENC_CHAT": any(e["kind"] == "ENC_CHAT" for e in wire_out_a),
        "tamper rejected (signature)": any(n == 5 and not ok for n, ok in vb),
        "replay rejected (nonce)": any(n == 4 and not ok for n, ok in vb),
        "session survives attacks": state(A)["session"] and state(B)["session"],
    }
    for k, v in checks.items():
        print(("PASS  " if v else "FAIL  ") + k)
    sys.exit(0 if all(checks.values()) else 1)
finally:
    pa.terminate(); pb.terminate()
