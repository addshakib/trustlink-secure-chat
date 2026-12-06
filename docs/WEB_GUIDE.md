# Web UI Guide — setup, demo and verification

Each machine runs **its own backend** (`web.py`) and opens its own browser page.
The two backends talk to each other over TCP (port 5000); the browser only talks to the local backend.

```
Browser A  <->  web.py (Alice, :8000)  <== TCP :5000 (what Wireshark captures) ==>  web.py (Bob, :8000)  <->  Browser B
```

## 1. Setup (both machines)
1. Install **Python 3.9+** (https://python.org; on Windows tick "Add Python to PATH") and **Wireshark** (+ Npcap).
2. Unzip the project, open a terminal in the folder `securechat-project`.
3. Create the environment and install dependencies:
   - Windows PowerShell: `python -m venv .venv` → `.venv\Scripts\Activate.ps1` → `pip install -r requirements.txt`
   - Linux/macOS: `python3 -m venv .venv` → `source .venv/bin/activate` → `pip install -r requirements.txt`
4. Self-tests (optional, one machine): `python tests/e2e_web.py` → 12 × PASS.
5. Network: both machines on the same Wi-Fi/LAN. Find Alice's IP (`ipconfig` / `ip a`). From Bob run `ping <Alice-IP>`.
   Allow inbound **TCP 5000** on Alice's firewall (Windows: accept the Python prompt, or
   `netsh advvfirewall firewall add rule name="SecureChat" dir=in action=allow protocol=TCP localport=5000`).

## 2. Start
| Machine | Command | Opens |
|---|---|---|
| Alice | `python web.py --name alice` | http://127.0.0.1:8000 |
| Bob   | `python web.py --name bob`   | http://127.0.0.1:8000 |

Test on ONE machine: `python web.py --name alice --web-port 8000 --chat-port 5000` and
`python web.py --name bob --web-port 8001 --chat-port 5000`, then use http://127.0.0.1:8000 and :8001.

## 3. Start Wireshark (before chatting)
Select the Wi-Fi/Ethernet interface (loopback adapter if both clients are on one PC), capture filter
`tcp port 5000`, Start. Save the capture as `.pcapng` at the end.

## 4. Demo script (follow the progress stepper on the left)
| # | Who | UI action | What you should see |
|---|---|---|---|
| 1 | Alice | **Connect to peer** → "I wait for the other client" → Start | Pill: *Waiting for peer...* |
| 2 | Bob | **Connect to peer** → enter Alice's IP → Start | Both pills green *Connected*; Step 1 ✓ |
| 3 | Both | Read **Your identity** (fingerprint) — first launch says "New key generated" | Requirement ii. 📸 both |
| 4 | Alice, Bob | Send a normal message each | Bubbles tagged 🔓 *clear text*; badge "Clear text"; Step 2 ✓. **Wireshark: Follow TCP Stream → message readable** 📸 |
| 5 | Alice | **Send my public key** | Bob gets a **"Verify the peer's fingerprint"** dialog |
| 6 | Bob | Compare the dialog's fingerprint with Alice's *Your identity* (aloud / side by side) → **They match – trust** | Bob's key is auto-sent back; Alice gets the dialog |
| 7 | Alice | Compare with Bob's *Your identity* → **They match – trust** | Security tab: "You verified Bob ✓ / Bob verified you ✓"; Steps 3–4 ✓ 📸 |
| 8 | Alice | **Start key agreement** | Bob's **Security checks** tab: 6 steps ✓ (trust, binding, timestamp, nonce, **signature**, **RSA-OAEP decrypt**); Alice: 3 confirmation steps ✓; badge turns green *Encrypted · AES-256-GCM* 📸 |
| 9 | Alice, Bob | Send messages | Bubbles tagged 🔒 *AES-256-GCM · seq N*; Step 6 ✓. **Wireshark: only `ct` base64, no readable text** 📸 |
| 10 | Either | **Wire view** tab | Raw frames with notes (CLEAR TEXT vs CIPHERTEXT) — nice live proof in addition to Wireshark |

### Attack demos (optional but impressive) — left panel → *Attack demos*
* **Send tampered key message** → peer's Security tab: step 5 ✗ *RSA-PSS signature INVALID*, REJECTED; chat keeps working.
* **Replay old key message** (after a key agreement) → step 4 ✗ *Nonce already used – REPLAY detected*.
* **Force clear text** checkbox → shows the same session sending 🔓 clear messages (compare in Wireshark).
* Click **They do NOT match – reject** in step 6 → "Start key agreement" stays disabled (trust is mandatory).

## 5. Wireshark evidence
1. Filter: `tcp.port == 5000 && tcp.len > 0`.
2. Clear text: pick a packet from step 4 → *Packet Bytes* pane or right-click → **Follow → TCP Stream** →
   `{"type":"CHAT","text":"..."}` is readable.
3. Encrypted: pick a packet from step 9 → `{"type":"ENC_CHAT","seq":1,"ct":"..."}`. Prove it: *Edit → Find Packet →
   String* → search for your secret word → "no packet found" after step 8.
4. Show also the `KEY_AGREE` packet: `enc_key` and `sig` are opaque base64 – the AES key is never visible.

## 6. Troubleshooting
| Symptom | Fix |
|---|---|
| "Connection failed" | Wrong IP; Alice must click *wait* first; firewall; different Wi-Fi / client isolation |
| "Cannot listen on port" | Port in use → use another port in the dialog on both sides, or `--chat-port 5001` |
| Page doesn't open | Open http://127.0.0.1:8000 manually; port busy → `--web-port 8002` |
| Key agreement fails at step 3 | Clocks differ by > 5 minutes → sync time |
| Wireshark empty on one PC | Capture the loopback adapter (Npcap) instead of Wi-Fi |
| Want fresh keys | Stop server, delete `keys/<name>/`, restart |
| Refresh the page | History is replayed from the backend; trust/keys are kept until disconnect |

## 7. Architecture (for the report)
* `web.py` – Flask HTTP API + Server-Sent Events stream (`/api/events`) for live UI updates.
* `securechat/engine.py` – protocol state machine (same protocol as the console app) emitting structured events.
* `securechat/crypto_utils.py` – RSA-2048 / OAEP / PSS / SHA-256 / AES-256-GCM (library: `cryptography`).
* `securechat/network.py` – length-prefixed JSON over TCP.
* `web/index.html, style.css, app.js` – single-page frontend (no framework, no build step).
* The web UI is bound to 127.0.0.1 only; only the TCP chat port is reachable from the network.
