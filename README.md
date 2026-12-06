# SecureChat — CSE722 Applied Cryptography Project

**Two front-ends, same protocol:** a **web UI** (recommended for the demo) and a console client.

```
python web.py --name alice      # web UI  -> http://127.0.0.1:8000   (see docs/WEB_GUIDE.md)
python chat.py --name alice     # console version (see docs/DEMO_GUIDE.md)
```
Dependencies: `cryptography`, `flask` (`pip install -r requirements.txt`).

Console chat over **TCP** with: RSA-2048 identity keys, SHA-256 fingerprints, out-of-band
fingerprint verification, a signed + encrypted **AES-256** key agreement, and
**AES-256-GCM** encrypted messaging. Written in Python 3 using the
[`cryptography`](https://cryptography.io) library (the only dependency).

## 1. Requirements
* Python 3.9+  (check: `python --version` or `python3 --version`)
* Two machines on the same network (or two terminals on one machine for a quick test)
* Wireshark (for the packet-capture screenshots)

## 2. Install

### Windows (PowerShell)
```powershell
cd securechat-project
python -m venv .venv
.venv\Scripts\Activate.ps1          # if blocked: Set-ExecutionPolicy -Scope Process Bypass
pip install -r requirements.txt
```
### Linux / macOS
```bash
cd securechat-project
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## 3. Run
Find each machine's IP: `ipconfig` (Windows) / `ip a` or `ifconfig` (Linux/macOS).

**Machine A (listener):**
```
python chat.py --name alice
Enter the IP address ...  : (press Enter, it waits for Bob)
```
**Machine B (connector):**
```
python chat.py --name bob
Enter the IP address ...  : 192.168.x.x     <- Machine A's IP
```
Options: `--port 5000` (default), `--peer IP`, `--listen`, `--name`, `--keys-dir`.
Open **TCP port 5000** on the listener's firewall (Windows: allow Python when prompted, or
`netsh advvfirewall firewall add rule name="SecureChat" dir=in action=allow protocol=TCP localport=5000`).

## 4. Commands
`/fingerprint` `/sendkey` `/trust` `/reject` `/keyagree` `/mode plain|secure` `/status`
`/demo-tamper` `/demo-replay` `/quit` — anything else is a chat message.

## 5. Self-test (one machine)
```
python tests/e2e_localhost.py      # console version
python tests/e2e_web.py            # web backend (12 checks)
```

## 6. Docs
* `docs/DEMO_GUIDE.md`   – step-by-step demo + Wireshark capture instructions
* `docs/PROTOCOL.md`     – protocol, security analysis, alternatives (for the report)
* `docs/REPORT_OUTLINE.md` – report skeleton

## 7. Security notes
* Private keys are stored **unencrypted** in `keys/<name>/` (git-ignored). Never commit them.
* Static RSA key transport gives **no forward secrecy** (see PROTOCOL.md §6 for ECDH/STS).
* Educational project; not audited for production use.

## References
* Python `cryptography` library — https://cryptography.io
* NIST SP 800-38D (AES-GCM), RFC 8017 (RSA-OAEP / RSA-PSS)
