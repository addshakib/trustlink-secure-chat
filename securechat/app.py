"""SecureChat - console encrypted chat (CSE722 Applied Cryptography project).

Flow (matches the project steps):
  iii.  connect over TCP
  iv.   clear-text chat
  v.    /sendkey + /trust      -> exchange identity public keys, verify fingerprints (both sides)
  vi.   /keyagree              -> signed + RSA-OAEP-encrypted AES-256 key, with visible verification
  vii.  encrypted chat (AES-256-GCM)
See docs/PROTOCOL.md for the full protocol description.
"""
import base64
import os
import socket
import sys
import threading
import time

from . import crypto_utils as cu
from .network import send_msg, recv_msg

TS_WINDOW = 300          # seconds of allowed clock skew for key-agreement freshness
b64e = lambda b: base64.b64encode(b).decode()
b64d = lambda s: base64.b64decode(s.encode())

HELP = """
Commands (anything not starting with '/' is sent as a chat message):
  /help                 show this help
  /fingerprint          show YOUR identity-key fingerprint (read it aloud to the peer)
  /sendkey              send your public identity key to the peer
  /trust                accept the peer key you received (after comparing fingerprints)
  /reject               reject the peer key you received
  /keyagree             start the AES-256 key agreement (needs mutual key verification)
  /mode plain|secure    choose clear-text or encrypted sending (secure needs a session key)
  /status               show connection / trust / key state
  /demo-tamper          (demo) send a key-agreement message with a corrupted payload
  /demo-replay          (demo) re-send the previous key-agreement message (replay attack)
  /quit                 exit
"""


class ChatApp:
    def __init__(self, profile, keys_root="keys"):
        self.profile = profile
        self.priv, created = cu.load_or_create_identity(os.path.join(keys_root, profile))
        self.pub = self.priv.public_key()
        self.my_fp = cu.fingerprint(self.pub)
        self.created = created

        self.sock = None
        self.running = True
        self.connected = False
        self.peer_name = "peer"
        self.send_lock = threading.Lock()
        self.print_lock = threading.Lock()

        # public-key trust state
        self.my_key_sent = False
        self.pending_pub = None       # received, not yet verified by user
        self.peer_pub = None          # verified & trusted
        self.peer_fp = None
        self.peer_verified_me = False  # peer confirmed OUR fingerprint

        # key agreement state
        self.session_key = None
        self.pending_key = None       # (K, nonce_hex, ts) while waiting for KEY_CONFIRM
        self.seen_nonces = set()
        self.last_key_agree = None
        self.send_seq = 0
        self.recv_seq = 0
        self.mode = "auto"            # auto = encrypted if session key exists

    # ------------------------------------------------------------ output
    def out(self, text=""):
        with self.print_lock:
            sys.stdout.write("\r\033[K" + text + "\n> ")
            sys.stdout.flush()

    def step(self, n, total, ok, text):
        self.out(f"   [{n}/{total}] {'OK  ' if ok else 'FAIL'} {text}")

    # --------------------------------------------------------- transport
    def send(self, obj):
        with self.send_lock:
            send_msg(self.sock, obj)

    def listen(self, port):
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("0.0.0.0", port))
        srv.listen(1)
        print(f"[*] Listening on TCP port {port} ... waiting for the other client")
        self.sock, addr = srv.accept()
        srv.close()
        print(f"[+] Connection from {addr[0]}:{addr[1]}")
        self._start()

    def connect(self, ip, port):
        print(f"[*] Connecting to {ip}:{port} ...")
        self.sock = socket.create_connection((ip, port), timeout=15)
        self.sock.settimeout(None)
        print("[+] Connected")
        self._start()

    def _start(self):
        self.connected = True
        self.send({"type": "HELLO", "name": self.profile})
        threading.Thread(target=self._recv_loop, daemon=True).start()

    def _recv_loop(self):
        try:
            while self.running:
                self.handle(recv_msg(self.sock))
        except (ConnectionError, OSError):
            if self.running:
                self.out("[!] Connection closed. Type /quit to exit.")
        except Exception as e:  # malformed message etc.
            self.out(f"[!] Receive error: {e!r}")
        self.connected = False

    # --------------------------------------------------- message handlers
    def handle(self, m):
        t = m.get("type")
        fn = getattr(self, "on_" + str(t).lower(), None)
        if fn is None:
            self.out(f"[!] Unknown message type: {t}")
            return
        fn(m)

    def on_hello(self, m):
        self.peer_name = str(m.get("name", "peer"))[:32]
        self.out(f"[+] Peer identifies as '{self.peer_name}' (unauthenticated claim)")

    def on_bye(self, m):
        self.out("[!] Peer left the chat.")

    def on_chat(self, m):
        warn = "  <-- received in CLEAR TEXT" if self.session_key else ""
        self.out(f"[{self.peer_name}] {m.get('text', '')}{warn}")

    # ---- step v: public key exchange
    def on_pubkey(self, m):
        try:
            pub = cu.pem_to_pub(m["pem"])
        except Exception as e:
            self.out(f"[!] Invalid public key received: {e}")
            return
        fp = cu.fingerprint(pub)
        self.pending_pub = pub
        self.out("[KEY] Peer public key received.\n"
                 f"      Peer fingerprint (SHA-256):\n      {cu.pretty_fp(fp)}\n"
                 "      Compare it OUT OF BAND with what the peer sees from /fingerprint.\n"
                 "      Same?  -> type /trust      Different? -> type /reject")

    def on_trust_ack(self, m):
        if m.get("fp") == self.my_fp:
            self.peer_verified_me = True
            self.out("[KEY] Peer confirmed they VERIFIED YOUR fingerprint.")
        else:
            self.out("[!] Peer acknowledged a DIFFERENT fingerprint than yours - possible key substitution!")

    # ---- step vi: key agreement (responder side)
    @staticmethod
    def transcript(label, from_fp, to_fp, ts, nonce_hex, blob_b64):
        return f"{label}|{from_fp}|{to_fp}|{ts}|{nonce_hex}|{blob_b64}".encode()

    def on_key_agree(self, m):
        T = 6
        self.out("[KEYAGREE] Received key-agreement request. Verifying:")

        def fail(n, why):
            self.step(n, T, False, why)
            self.out("[KEYAGREE] REJECTED - no session key installed.")
            try:
                self.send({"type": "KEY_REJECT", "reason": why})
            except OSError:
                pass

        if self.peer_pub is None:
            return fail(1, "peer public key not verified yet (do /sendkey + /trust first)")
        self.step(1, T, True, "peer identity key is trusted (fingerprint verified out of band)")

        if m.get("from_fp") != self.peer_fp or m.get("to_fp") != self.my_fp:
            return fail(2, "identity binding mismatch (sender/receiver fingerprints)")
        self.step(2, T, True, "sender/receiver fingerprints match the verified identities")

        try:
            ts, nonce_hex, blob = int(m["ts"]), m["nonce"], m["enc_key"]
            sig = b64d(m["sig"])
        except Exception:
            return fail(3, "malformed message")
        if abs(time.time() - ts) > TS_WINDOW:
            return fail(3, f"timestamp outside +/-{TS_WINDOW}s window (stale/replayed?)")
        self.step(3, T, True, "timestamp is fresh")

        if nonce_hex in self.seen_nonces:
            return fail(4, "nonce already used - REPLAY detected")
        self.step(4, T, True, "nonce is new (no replay)")

        data = self.transcript("KEYAGREE", m["from_fp"], m["to_fp"], ts, nonce_hex, blob)
        if not cu.verify(self.peer_pub, sig, data):
            return fail(5, "RSA-PSS signature INVALID (tampered or not from the verified peer)")
        self.step(5, T, True, "RSA-PSS signature valid -> authenticity + integrity")

        try:
            key = cu.rsa_decrypt(self.priv, b64d(blob))
            if len(key) != 32:
                raise ValueError("bad key length")
        except Exception:
            return fail(6, "RSA-OAEP decryption failed")
        self.step(6, T, True, "RSA-OAEP decrypted -> 256-bit AES key (confidentiality)")

        self.seen_nonces.add(nonce_hex)
        self.session_key, self.send_seq, self.recv_seq = key, 0, 0
        # key confirmation: proves we hold the key AND our private key
        ct = b64e(cu.aes_encrypt(key, b"KEY-CONFIRMED", b"KEYCONFIRM|" + nonce_hex.encode()))
        sig2 = cu.sign(self.priv, self.transcript("KEYCONFIRM", self.my_fp, self.peer_fp, ts, nonce_hex, ct))
        self.send({"type": "KEY_CONFIRM", "ts": ts, "nonce": nonce_hex, "ct": ct, "sig": b64e(sig2)})
        self.out("[KEYAGREE] SUCCESS - session key installed. Encrypted chat is now active.")

    # ---- step vi: initiator side receives confirmation
    def on_key_confirm(self, m):
        T = 3
        if not self.pending_key:
            self.out("[!] Unexpected KEY_CONFIRM ignored")
            return
        key, nonce_hex, ts = self.pending_key
        self.out("[KEYAGREE] Received key confirmation. Verifying:")
        if m.get("nonce") != nonce_hex or int(m.get("ts", -1)) != ts:
            self.step(1, T, False, "nonce/timestamp do not match our request")
            return
        self.step(1, T, True, "response is bound to our request (nonce + timestamp)")
        data = self.transcript("KEYCONFIRM", self.peer_fp, self.my_fp, ts, nonce_hex, m["ct"])
        if not cu.verify(self.peer_pub, b64d(m["sig"]), data):
            self.step(2, T, False, "peer signature INVALID")
            return
        self.step(2, T, True, "peer RSA-PSS signature valid -> peer authenticated")
        try:
            pt = cu.aes_decrypt(key, b64d(m["ct"]), b"KEYCONFIRM|" + nonce_hex.encode())
            assert pt == b"KEY-CONFIRMED"
        except Exception:
            self.step(3, T, False, "AES-GCM confirmation failed - peer does not hold the key")
            return
        self.step(3, T, True, "AES-GCM confirmation OK -> peer holds the same key")
        self.session_key, self.send_seq, self.recv_seq = key, 0, 0
        self.pending_key = None
        self.out("[KEYAGREE] SUCCESS - session key established. Encrypted chat is now active.")

    def on_key_reject(self, m):
        self.pending_key = None
        self.out(f"[KEYAGREE] Peer REJECTED our key agreement: {m.get('reason')}")

    # ---- step vii: encrypted chat
    def on_enc_chat(self, m):
        if not self.session_key:
            self.out("[!] Encrypted message received but no session key is established")
            return
        try:
            seq = int(m["seq"])
            if seq <= self.recv_seq:
                self.out(f"[!] Dropped message: replayed/out-of-order seq {seq}")
                return
            aad = f"CHAT|{self.peer_fp}|{seq}".encode()
            text = cu.aes_decrypt(self.session_key, b64d(m["ct"]), aad).decode()
            self.recv_seq = seq
            self.out(f"[{self.peer_name}] {text}   [decrypted: AES-256-GCM, seq={seq}, tag OK]")
        except Exception:
            self.out("[!] Encrypted message FAILED authentication (tampered or wrong key) - dropped")

    # --------------------------------------------------------- commands
    def need_conn(self):
        if not self.connected:
            self.out("[!] Not connected.")
            return False
        return True

    def cmd_fingerprint(self):
        self.out("[KEY] Your identity-key fingerprint (SHA-256):\n      " + cu.pretty_fp(self.my_fp))

    def cmd_sendkey(self):
        if not self.need_conn():
            return
        self.send({"type": "PUBKEY", "pem": cu.pub_to_pem(self.pub)})
        self.my_key_sent = True
        self.out("[KEY] Your public key was sent. Ask the peer to compare your fingerprint.")

    def cmd_trust(self):
        if not self.pending_pub:
            self.out("[!] No received key is waiting for verification.")
            return
        self.peer_pub, self.pending_pub = self.pending_pub, None
        self.peer_fp = cu.fingerprint(self.peer_pub)
        self.out("[KEY] Peer key TRUSTED. Fingerprint " + cu.pretty_fp(self.peer_fp)[:19] + "...")
        self.send({"type": "TRUST_ACK", "fp": self.peer_fp})
        if not self.my_key_sent:
            self.cmd_sendkey()

    def cmd_reject(self):
        self.pending_pub = None
        self.out("[KEY] Received key discarded.")

    def _build_key_agree(self, key, tamper=False):
        nonce_hex = os.urandom(16).hex()
        ts = int(time.time())
        blob = cu.rsa_encrypt(self.peer_pub, key)
        blob_b64 = b64e(blob)
        sig = cu.sign(self.priv, self.transcript("KEYAGREE", self.my_fp, self.peer_fp, ts, nonce_hex, blob_b64))
        if tamper:  # flip one bit of the encrypted key AFTER signing
            b = bytearray(blob)
            b[0] ^= 0x01
            blob_b64 = b64e(bytes(b))
        msg = {"type": "KEY_AGREE", "from_fp": self.my_fp, "to_fp": self.peer_fp,
               "ts": ts, "nonce": nonce_hex, "enc_key": blob_b64, "sig": b64e(sig)}
        return msg, nonce_hex, ts

    def cmd_keyagree(self):
        if not self.need_conn():
            return
        if self.peer_pub is None or not self.peer_verified_me:
            self.out("[!] Mutual key verification incomplete. Both sides must /sendkey and /trust first.")
            return
        key = cu.new_session_key()
        msg, nonce_hex, ts = self._build_key_agree(key)
        self.pending_key = (key, nonce_hex, ts)
        self.last_key_agree = msg
        self.send(msg)
        self.out("[KEYAGREE] Generated AES-256 key, encrypted with peer's RSA key (OAEP), signed with\n"
                 "      our RSA key (PSS) and sent. Waiting for the peer's verification/confirmation ...")

    def cmd_demo_tamper(self):
        if not self.need_conn() or self.peer_pub is None:
            self.out("[!] Need a connection and a trusted peer key.")
            return
        msg, _, _ = self._build_key_agree(cu.new_session_key(), tamper=True)
        self.send(msg)
        self.out("[DEMO] Sent a key-agreement message with 1 corrupted bit. Peer should REJECT it.")

    def cmd_demo_replay(self):
        if not self.last_key_agree:
            self.out("[!] Run /keyagree first.")
            return
        self.send(self.last_key_agree)
        self.out("[DEMO] Re-sent the old key-agreement message. Peer should detect the REPLAY.")

    def cmd_mode(self, arg):
        if arg == "plain":
            self.mode = "plain"
        elif arg == "secure":
            if not self.session_key:
                self.out("[!] No session key yet - run /keyagree first.")
                return
            self.mode = "secure"
        else:
            self.out("[!] Usage: /mode plain|secure")
            return
        self.out(f"[MODE] Sending mode = {arg}")

    def cmd_status(self):
        yn = lambda b: "yes" if b else "no"
        self.out(f"[STATUS] connected={yn(self.connected)}  peer='{self.peer_name}'\n"
                 f"      my key sent={yn(self.my_key_sent)}  peer key trusted={yn(self.peer_pub)}  "
                 f"peer verified my key={yn(self.peer_verified_me)}\n"
                 f"      AES-256 session key={yn(self.session_key)}  send mode={self.mode}")

    def send_chat(self, text):
        if not self.need_conn():
            return
        use_enc = self.session_key and self.mode in ("auto", "secure")
        if use_enc:
            self.send_seq += 1
            aad = f"CHAT|{self.my_fp}|{self.send_seq}".encode()
            ct = cu.aes_encrypt(self.session_key, text.encode(), aad)
            self.send({"type": "ENC_CHAT", "seq": self.send_seq, "ct": b64e(ct)})
            self.out(f"[me] {text}   [sent ENCRYPTED, seq={self.send_seq}]")
        else:
            self.send({"type": "CHAT", "text": text})
            self.out(f"[me] {text}   [sent in CLEAR TEXT]")

    # ------------------------------------------------------------- main
    def repl(self):
        print(HELP)
        sys.stdout.write("> ")
        sys.stdout.flush()
        for line in sys.stdin:
            line = line.strip()
            if not line:
                with self.print_lock:
                    sys.stdout.write("> ")
                    sys.stdout.flush()
                continue
            if line.startswith("/"):
                cmd, _, arg = line[1:].partition(" ")
                cmd = cmd.lower()
                if cmd == "quit":
                    break
                table = {"help": lambda: self.out(HELP), "fingerprint": self.cmd_fingerprint,
                         "sendkey": self.cmd_sendkey, "trust": self.cmd_trust,
                         "reject": self.cmd_reject, "keyagree": self.cmd_keyagree,
                         "status": self.cmd_status, "demo-tamper": self.cmd_demo_tamper,
                         "demo-replay": self.cmd_demo_replay,
                         "mode": lambda: self.cmd_mode(arg.strip().lower())}
                (table.get(cmd) or (lambda: self.out("[!] Unknown command. /help")))()
            else:
                self.send_chat(line)
        self.shutdown()

    def shutdown(self):
        self.running = False
        try:
            if self.connected:
                self.send({"type": "BYE"})
            self.sock.close()
        except Exception:
            pass
        print("\nBye.")
