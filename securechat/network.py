"""TCP framing: 4-byte big-endian length + UTF-8 JSON body.
JSON is deliberately human-readable so Wireshark 'Follow TCP Stream' clearly
shows clear-text chat (Step iv) versus ciphertext (Step vii)."""
import json
import struct

MAX_FRAME = 1 << 20  # 1 MiB


def send_msg(sock, obj: dict) -> None:
    data = json.dumps(obj, separators=(",", ":")).encode("utf-8")
    sock.sendall(struct.pack("!I", len(data)) + data)


def _recv_exact(sock, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("connection closed by peer")
        buf += chunk
    return buf


def recv_msg(sock) -> dict:
    (n,) = struct.unpack("!I", _recv_exact(sock, 4))
    if n > MAX_FRAME:
        raise ValueError("frame too large")
    return json.loads(_recv_exact(sock, n).decode("utf-8"))
