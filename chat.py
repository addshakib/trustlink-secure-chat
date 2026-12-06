#!/usr/bin/env python3
"""SecureChat entry point.

Examples
  python chat.py --name alice                  # asks for peer IP (blank = wait for connection)
  python chat.py --name bob --peer 192.168.1.10
  python chat.py --name alice --listen
"""
import argparse
import os
import sys

from securechat.app import ChatApp
from securechat import crypto_utils as cu


def main():
    ap = argparse.ArgumentParser(description="SecureChat - encrypted TCP chat")
    ap.add_argument("--name", default="user", help="profile name (keys stored in keys/<name>/)")
    ap.add_argument("--port", type=int, default=5000, help="TCP port (default 5000)")
    ap.add_argument("--peer", help="IP address of the other client (skip the prompt)")
    ap.add_argument("--listen", action="store_true", help="just wait for an incoming connection")
    ap.add_argument("--keys-dir", default="keys", help="where identity keys are stored")
    args = ap.parse_args()

    if os.name == "nt":
        os.system("")  # enable ANSI escape sequences on Windows 10+ consoles
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except Exception:
        pass

    app = ChatApp(args.name, args.keys_dir)
    print("=" * 64)
    print(f" SecureChat  |  profile: {args.name}")
    print(" Identity key (RSA-2048): " + ("GENERATED on first launch" if app.created else "loaded from disk"))
    print(f" Stored in: {os.path.join(args.keys_dir, args.name)}")
    print(" Fingerprint (SHA-256):\n   " + cu.pretty_fp(app.my_fp))
    print("=" * 64)

    peer = args.peer
    if not peer and not args.listen:
        peer = input("Enter the IP address of the other client\n"
                     "(leave EMPTY to wait for the other side to connect): ").strip()
    try:
        if peer:
            app.connect(peer, args.port)
        else:
            app.listen(args.port)
    except OSError as e:
        print(f"[!] Network error: {e}")
        sys.exit(1)
    try:
        app.repl()
    except KeyboardInterrupt:
        app.shutdown()


if __name__ == "__main__":
    main()
