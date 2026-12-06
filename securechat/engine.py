"""SecureChat engine for the web UI.

Same protocol as the console app (see docs/PROTOCOL.md) but every action is reported as a
structured *event* that the browser renders (chat bubbles, verification checklists,
"wire view" of raw frames, progress stepper).
"""
import base64
import os
import socket
import threading
import time

from . import crypto_utils as cu
from .network import send_msg, recv_msg

TS_WINDOW = 300
b64e = lambda b: base64.b64encode(b).decode()
b64d = lambda s: base64.b64decode(s.encode())

WIRE_NOTES = {
    "HELLO": "Display name only (unauthenticated)",
    "CHAT": "CLEAR TEXT - anyone sniffing the network can read this",
    "PUBKEY": "Public key only - safe to share, but must be fingerprint-verified",
    "TRUST_ACK": "Peer confirms which fingerprint it verified",
    "KEY_AGREE": "AES key encrypted with RSA-OAEP and signed with RSA-PSS",
    "KEY_CONFIRM": "Signed key-confirmation (proves peer holds the key)",
    "KEY_REJECT": "Key agreement refused",
    "ENC_CHAT": "AES-256-GCM CIPHERTEXT - unreadable on the wire",
    "BYE": "Goodbye",
}


class UserError(Exception):
    """Error that is safe to show to the user."""


def short(o):
    if isinstance(o, dict):
        return {k: short(v) for k, v in o.items()}
    if isinstance(o, str) and len(o) > 72:
        return o[:56].replace("\n", " ") + f"... ({len(o)} chars)"
    return o


class Engine:
    def __init__(self, profile, keys_root="keys"):
        self.profile = profile
        self.keys_dir = os.path.join(keys_root, profile)
        self.priv, self.created = cu.load_or_create_identity(self.keys_dir)
        self.pub = self.priv.public_key()
        self.my_fp = cu.fingerprint(self.pub)

        self.events = []
        self.cond = threading.Condition()
        self.lock = threading.RLock()
        self.send_lock = threading.Lock()

        self.sock = None
        self.srv = None
        self.listening = False
        self.connecting = False
        self.connected = False
        self.peer_addr = ""
        self._reset_peer()
        self.log("Identity key " + ("generated (first launch)" if self.created else "loaded from disk"))
        self.push_state()

    # ------------------------------------------------------------ events
    def emit(self, type_, **data):
        with self.cond:
            ev = {"id": len(self.events), "ts": time.time(), "type": type_, **data}
            self.events.append(ev)
            self.cond.notify_all()

    def log(self, text, level="info"):
        self.emit("log", level=level, text=text)

    def snapshot(self):
        return {
            "profile": self.profile,
            "my_fp": cu.pretty_fp(self.my_fp),
            "created": self.created,
            "keys_dir": self.keys_dir,
            "listening": self.listening,
            "connecting": self.connecting,
            "connected": self.connected,
            "peer_addr": self.peer_addr,
            "peer_name": self.peer_name,
            "my_key_sent": self.my_key_sent,
            "pending_fp": cu.pretty_fp(cu.fingerprint(self.pending_pub)) if self.pending_pub else None,
            "peer_fp": cu.pretty_fp(self.peer_fp) if self.peer_fp else None,
            "peer_verified_me": self.peer_verified_me,
            "session": self.session_key is not None,
            "mode": self.mode,
        }

    def push_state(self):
        self.emit("state", state=self.snapshot())

    def _reset_peer(self):
        self.peer_name = "Peer"
        self.my_key_sent = False
        self.pending_pub = None
        self.peer_pub = None
        self.peer_fp = None
        self.peer_verified_me = False
        self.session_key = None
        self.pending_key = None
        self.seen_nonces = set()
        self.last_key_agree = None
        self.send_seq = 0
        self.recv_seq = 0
        self.mode = "auto"

    # --------------------------------------------------------- transport
    def _wire(self, direction, m):
        t = m.get("type")
        self.emit("wire", dir=direction, kind=t, note=WIRE_NOTES.get(t, ""),
                  frame=short(m), clear=(t == "CHAT"), encrypted=(t == "ENC_CHAT"))

    def send(self, obj):
        if not self.sock:
            raise UserError("Not connected")
        with self.send_lock:
            send_msg(self.sock, obj)
        self._wire("out", obj)

    def start_listen(self, port):
        with self.lock:
            if self.connected or self.listening or self.connecting:
                raise UserError("Already connected / waiting. Disconnect first.")
            srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                srv.bind(("0.0.0.0", port))
                srv.listen(1)
            except OSError as e:
                srv.close()
                raise UserError(f"Cannot listen on port {port}: {e}")
            self.srv, self.listening = srv, True
            self.log(f"Listening on TCP port {port} - waiting for the other client...")
            self.push_state()
        threading.Thread(target=self._accept, args=(srv,), daemon=True).start()

    def _accept(self, srv):
        try:
            sock, addr = srv.accept()
        except OSError:
            return
        finally:
            try:
                srv.close()
            except OSError:
                pass
        with self.lock:
            if not self.listening:
                sock.close()
                return
            self.listening, self.srv = False, None
        self._attach(sock, f"{addr[0]}:{addr[1]}")

    def start_connect(self, ip, port):
        ip = (ip or "").strip()
        if not ip:
            raise UserError("Enter the IP address of the other client")
        with self.lock:
            if self.connected or self.listening or self.connecting:
                raise UserError("Already connected / waiting. Disconnect first.")
            self.connecting = True
            self.log(f"Connecting to {ip}:{port} ...")
            self.push_state()

        def work():
            try:
                sock = socket.create_connection((ip, port), timeout=10)
                sock.settimeout(None)
            except OSError as e:
                with self.lock:
                    self.connecting = False
                    self.log(f"Connection failed: {e}", "error")
                    self.push_state()
                return
            with self.lock:
                self.connecting = False
            self._attach(sock, f"{ip}:{port}")
        threading.Thread(target=work, daemon=True).start()

    def _attach(self, sock, addr):
        with self.lock:
            self._reset_peer()
            self.sock, self.connected, self.peer_addr = sock, True, addr
            self.log(f"TCP connection established with {addr}", "ok")
            self.emit("chat", dir="sys", text=f"Connected to {addr}. Messages are currently sent in CLEAR TEXT.")
            self.push_state()
        threading.Thread(target=self._recv_loop, args=(sock,), daemon=True).start()
        try:
            self.send({"type": "HELLO", "name": self.profile})
        except Exception:
            pass

    def _recv_loop(self, sock):
        try:
            while True:
                m = recv_msg(sock)
                self._wire("in", m)
                with self.lock:
                    self.handle(m)
        except Exception:
            pass
        finally:
            with self.lock:
                if self.sock is sock:
                    self._closed("Connection closed")

    def _closed(self, why):
        try:
            self.sock.close()
        except Exception:
            pass
        self.sock, self.connected, self.peer_addr = None, False, ""
        self._reset_peer()
        self.log(why, "warn")
        self.emit("chat", dir="sys", text=why + ". Keys and trust were reset.")
        self.push_state()

    def disconnect(self):
        with self.lock:
            if self.srv:
                try:
                    self.srv.close()
                except OSError:
                    pass
                self.srv = None
                self.listening = False
                self.log("Stopped waiting for a connection", "warn")
                self.push_state()
                return
            if self.sock:
                try:
                    self.send({"type": "BYE"})
                except Exception:
                    pass
                self._closed("You disconnected")

    # ---------------------------------------------------------- handlers
    def handle(self, m):
        fn = getattr(self, "on_" + str(m.get("type")).lower(), None)
        if fn:
            fn(m)
        else:
            self.log(f"Unknown message type: {m.get('type')}", "warn")

    def on_hello(self, m):
        self.peer_name = str(m.get("name", "Peer"))[:32]
        self.log(f"Peer calls itself '{self.peer_name}' (unauthenticated claim)")
        self.push_state()

    def on_bye(self, m):
        self.log("Peer left the chat", "warn")

    def on_chat(self, m):
        self.emit("chat", dir="in", text=str(m.get("text", "")), encrypted=False,
                  warn=self.session_key is not None)

    # step v
    def on_pubkey(self, m):
        try:
            pub = cu.pem_to_pub(m["pem"])
        except Exception as e:
            self.log(f"Invalid public key received: {e}", "error")
            return
        self.pending_pub = pub
        self.log("Peer public key received - verify its fingerprint out of band", "warn")
        self.push_state()

    def on_trust_ack(self, m):
        if m.get("fp") == self.my_fp:
            self.peer_verified_me = True
            self.log("Peer confirmed it VERIFIED YOUR fingerprint", "ok")
        else:
            self.log("Peer verified a DIFFERENT fingerprint than yours - possible key substitution!", "error")
        self.push_state()

    # step vi
    @staticmethod
    def transcript(label, from_fp, to_fp, ts, nonce_hex, blob_b64):
        return f"{label}|{from_fp}|{to_fp}|{ts}|{nonce_hex}|{blob_b64}".encode()

    def _v(self, flow, n, total, ok, text):
        self.emit("verify", flow=flow, n=n, total=total, ok=ok, text=text)
        return ok

    def on_key_agree(self, m):
        flow, T = "responder", 6
        self.emit("verify_start", flow=flow, title="Incoming key agreement - verifying")

        def fail(n, why):
            self._v(flow, n, T, False, why)
            self.emit("verify_result", flow=flow, ok=False, text="REJECTED - no session key installed")
            self.log("Key agreement rejected: " + why, "error")
            try:
                self.send({"type": "KEY_REJECT", "reason": why})
            except Exception:
                pass

        if self.peer_pub is None:
            return fail(1, "Peer public key not verified yet (exchange + trust keys first)")
        self._v(flow, 1, T, True, "Peer identity key is trusted (fingerprint verified out of band)")

        if m.get("from_fp") != self.peer_fp or m.get("to_fp") != self.my_fp:
            return fail(2, "Identity binding mismatch (sender/receiver fingerprints)")
        self._v(flow, 2, T, True, "Sender/receiver fingerprints match the verified identities")

        try:
            ts, nonce_hex, blob, sig = int(m["ts"]), m["nonce"], m["enc_key"], b64d(m["sig"])
        except Exception:
            return fail(3, "Malformed message")
        if abs(time.time() - ts) > TS_WINDOW:
            return fail(3, f"Timestamp outside +/-{TS_WINDOW}s window (stale / replayed)")
        self._v(flow, 3, T, True, "Timestamp is fresh")

        if nonce_hex in self.seen_nonces:
            return fail(4, "Nonce already used - REPLAY ATTACK detected")
        self._v(flow, 4, T, True, "Nonce is new (no replay)")

        data = self.transcript("KEYAGREE", m["from_fp"], m["to_fp"], ts, nonce_hex, blob)
        if not cu.verify(self.peer_pub, sig, data):
            return fail(5, "RSA-PSS signature INVALID (tampered, or not from the verified peer)")
        self._v(flow, 5, T, True, "RSA-PSS signature valid -> authenticity + integrity")

        try:
            key = cu.rsa_decrypt(self.priv, b64d(blob))
            if len(key) != 32:
                raise ValueError
        except Exception:
            return fail(6, "RSA-OAEP decryption failed")
        self._v(flow, 6, T, True, "RSA-OAEP decrypted -> 256-bit AES key (confidentiality)")

        self.seen_nonces.add(nonce_hex)
        self.session_key, self.send_seq, self.recv_seq = key, 0, 0
        ct = b64e(cu.aes_encrypt(key, b"KEY-CONFIRMED", b"KEYCONFIRM|" + nonce_hex.encode()))
        sig2 = cu.sign(self.priv, self.transcript("KEYCONFIRM", self.my_fp, self.peer_fp, ts, nonce_hex, ct))
        self.send({"type": "KEY_CONFIRM", "ts": ts, "nonce": nonce_hex, "ct": ct, "sig": b64e(sig2)})
        self.emit("verify_result", flow=flow, ok=True, text="SUCCESS - AES-256 session key installed")
        self.emit("chat", dir="sys", text="Session key established. Messages are now ENCRYPTED (AES-256-GCM).")
        self.push_state()

    def on_key_confirm(self, m):
        flow, T = "initiator", 3
        if not self.pending_key:
            self.log("Unexpected KEY_CONFIRM ignored", "warn")
            return
        key, nonce_hex, ts = self.pending_key
        self.emit("verify_start", flow=flow, title="Key confirmation from peer - verifying")

        def fail(n, why):
            self._v(flow, n, T, False, why)
            self.emit("verify_result", flow=flow, ok=False, text="FAILED - session key NOT activated")

        if m.get("nonce") != nonce_hex or int(m.get("ts", -1)) != ts:
            return fail(1, "Response does not match our request (nonce/timestamp)")
        self._v(flow, 1, T, True, "Response is bound to our request (nonce + timestamp)")
        data = self.transcript("KEYCONFIRM", self.peer_fp, self.my_fp, ts, nonce_hex, m["ct"])
        if not cu.verify(self.peer_pub, b64d(m["sig"]), data):
            return fail(2, "Peer signature INVALID")
        self._v(flow, 2, T, True, "Peer RSA-PSS signature valid -> peer authenticated")
        try:
            pt = cu.aes_decrypt(key, b64d(m["ct"]), b"KEYCONFIRM|" + nonce_hex.encode())
            assert pt == b"KEY-CONFIRMED"
        except Exception:
            return fail(3, "AES-GCM confirmation failed - peer does not hold the key")
        self._v(flow, 3, T, True, "AES-GCM confirmation OK -> peer holds the same key")
        self.session_key, self.send_seq, self.recv_seq = key, 0, 0
        self.pending_key = None
        self.emit("verify_result", flow=flow, ok=True, text="SUCCESS - AES-256 session key established")
        self.emit("chat", dir="sys", text="Session key established. Messages are now ENCRYPTED (AES-256-GCM).")
        self.push_state()

    def on_key_reject(self, m):
        self.pending_key = None
        self.log(f"Peer rejected our key agreement: {m.get('reason')}", "error")

    # step vii
    def on_enc_chat(self, m):
        if not self.session_key:
            self.log("Encrypted message received but no session key exists", "error")
            return
        try:
            seq = int(m["seq"])
            if seq <= self.recv_seq:
                self.log(f"Dropped replayed/out-of-order message (seq {seq})", "error")
                return
            aad = f"CHAT|{self.peer_fp}|{seq}".encode()
            text = cu.aes_decrypt(self.session_key, b64d(m["ct"]), aad).decode()
        except Exception:
            self.log("Encrypted message FAILED authentication - dropped", "error")
            return
        self.recv_seq = seq
        self.emit("chat", dir="in", text=text, encrypted=True, seq=seq)

    # ---------------------------------------------------------- commands
    def _need_conn(self):
        if not self.connected:
            raise UserError("Not connected to a peer")

    def send_key(self):
        with self.lock:
            self._need_conn()
            self.send({"type": "PUBKEY", "pem": cu.pub_to_pem(self.pub)})
            self.my_key_sent = True
            self.log("Your public key was sent - ask the peer to compare your fingerprint", "ok")
            self.push_state()

    def trust(self):
        with self.lock:
            if not self.pending_pub:
                raise UserError("No received key is waiting for verification")
            self.peer_pub, self.pending_pub = self.pending_pub, None
            self.peer_fp = cu.fingerprint(self.peer_pub)
            self.log("Peer key TRUSTED after out-of-band fingerprint check", "ok")
            self.send({"type": "TRUST_ACK", "fp": self.peer_fp})
            if not self.my_key_sent:
                self.send_key()
            self.push_state()

    def reject(self):
        with self.lock:
            self.pending_pub = None
            self.log("Received key rejected / discarded", "warn")
            self.push_state()

    def _build_key_agree(self, key, tamper=False):
        nonce_hex, ts = os.urandom(16).hex(), int(time.time())
        blob = cu.rsa_encrypt(self.peer_pub, key)
        blob_b64 = b64e(blob)
        sig = cu.sign(self.priv, self.transcript("KEYAGREE", self.my_fp, self.peer_fp, ts, nonce_hex, blob_b64))
        if tamper:
            b = bytearray(blob)
            b[0] ^= 1
            blob_b64 = b64e(bytes(b))
        msg = {"type": "KEY_AGREE", "from_fp": self.my_fp, "to_fp": self.peer_fp, "ts": ts,
               "nonce": nonce_hex, "enc_key": blob_b64, "sig": b64e(sig)}
        return msg, nonce_hex, ts

    def key_agree(self):
        with self.lock:
            self._need_conn()
            if self.peer_pub is None or not self.peer_verified_me:
                raise UserError("Both sides must exchange and verify public keys first")
            key = cu.new_session_key()
            msg, nonce_hex, ts = self._build_key_agree(key)
            self.pending_key, self.last_key_agree = (key, nonce_hex, ts), msg
            self.send(msg)
            self.log("AES-256 key generated, RSA-OAEP encrypted, RSA-PSS signed and sent", "ok")

    def demo_tamper(self):
        with self.lock:
            self._need_conn()
            if self.peer_pub is None:
                raise UserError("Verify the peer key first")
            msg, _, _ = self._build_key_agree(cu.new_session_key(), tamper=True)
            self.send(msg)
            self.log("DEMO: sent key agreement with 1 corrupted bit", "warn")

    def demo_replay(self):
        with self.lock:
            self._need_conn()
            if not self.last_key_agree:
                raise UserError("Run a key agreement first (as initiator)")
            self.send(self.last_key_agree)
            self.log("DEMO: replayed an old key-agreement message", "warn")

    def set_mode(self, mode):
        with self.lock:
            if mode not in ("auto", "plain"):
                raise UserError("Invalid mode")
            if mode == "plain" and not self.session_key:
                pass
            self.mode = mode
            self.log("Sending mode: " + ("encrypted when a key exists" if mode == "auto" else "FORCED CLEAR TEXT"))
            self.push_state()

    def send_chat(self, text):
        text = (text or "").strip()
        if not text:
            return
        with self.lock:
            self._need_conn()
            if self.session_key and self.mode == "auto":
                self.send_seq += 1
                aad = f"CHAT|{self.my_fp}|{self.send_seq}".encode()
                ct = cu.aes_encrypt(self.session_key, text.encode(), aad)
                self.send({"type": "ENC_CHAT", "seq": self.send_seq, "ct": b64e(ct)})
                self.emit("chat", dir="out", text=text, encrypted=True, seq=self.send_seq)
            else:
                self.send({"type": "CHAT", "text": text})
                self.emit("chat", dir="out", text=text, encrypted=False)
