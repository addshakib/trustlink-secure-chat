"""End-to-end smoke test: runs two clients on localhost and drives the whole flow.
Usage:  python tests/e2e_localhost.py
Exit code 0 = all checks passed."""
import os, subprocess, sys, tempfile, threading, time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PORT = "5077"
tmp = tempfile.mkdtemp()


def start(name, args):
    p = subprocess.Popen([sys.executable, "-u", os.path.join(ROOT, "chat.py"), "--name", name,
                          "--port", PORT, "--keys-dir", tmp] + args,
                         stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                         text=True, cwd=ROOT)
    p.log = []
    threading.Thread(target=lambda: [p.log.append(l) for l in p.stdout], daemon=True).start()
    return p


def say(p, line, wait=0.6):
    p.stdin.write(line + "\n"); p.stdin.flush(); time.sleep(wait)


alice = start("alice", ["--listen"]); time.sleep(1.2)
bob = start("bob", ["--peer", "127.0.0.1"]); time.sleep(1.2)

say(alice, "hello bob (clear)"); say(bob, "hi alice (clear)")
say(alice, "/sendkey"); say(bob, "/trust", 1); say(alice, "/trust", 1)
say(alice, "/keyagree", 1.5)
say(alice, "secret from alice"); say(bob, "secret from bob")
say(alice, "/demo-tamper", 1); say(alice, "/demo-replay", 1)
say(alice, "/quit"); say(bob, "/quit", 0.5)
time.sleep(0.5)
A, B = "".join(alice.log), "".join(bob.log)

checks = {
    "clear text delivered": "hello bob (clear)" in B and "hi alice (clear)" in A,
    "key verification both sides": "Peer confirmed they VERIFIED YOUR fingerprint" in A and "Peer confirmed they VERIFIED YOUR fingerprint" in B,
    "key agreement success (bob)": "SUCCESS - session key installed" in B,
    "key agreement success (alice)": "SUCCESS - session key established" in A,
    "encrypted msg A->B": "secret from alice   [decrypted" in B,
    "encrypted msg B->A": "secret from bob   [decrypted" in A,
    "tamper rejected": "signature INVALID" in B,
    "replay rejected": "REPLAY detected" in B,
}
if os.environ.get("SHOWLOG"):
    print("--- bob ---\n" + B)
for k, v in checks.items():
    print(("PASS  " if v else "FAIL  ") + k)
if not all(checks.values()):
    print("\n--- alice ---\n" + A + "\n--- bob ---\n" + B)
sys.exit(0 if all(checks.values()) else 1)
