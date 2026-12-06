# Demo & Verification Guide

Machines: **A = Alice (listener)**, **B = Bob (connector)**. Install per README §2 on both.

## 0. Preparation
1. Both machines on the same Wi-Fi/LAN. Note A's IP (`ipconfig` / `ip a`). Test: `ping <A-IP>` from B.
2. Allow TCP 5000 inbound on A's firewall.
3. **Start Wireshark on A or B** (the capture machine), pick the Wi-Fi/Ethernet interface,
   capture filter `tcp port 5000`, click Start. (Same-machine test: capture the *Loopback*
   interface — on Windows this needs Npcap with "Npcap Loopback Adapter"; Linux: `lo`.)

## Step i–iii: Launch and connect
- A: `python chat.py --name alice` → press Enter at the IP prompt (waits).
- B: `python chat.py --name bob` → enter A's IP.
- **Verify:** both show `[+] Connected` / `Connection from ...` and "Peer identifies as ...".
- 📸 Screenshot both consoles.

## Step ii: Identity key + fingerprint
- First launch prints "GENERATED on first launch" and the fingerprint. Run `/fingerprint` on both.
- **Verify:** files exist: `keys/alice/identity_private.pem`, `identity_public.pem`.
  Relaunch → says "loaded from disk" with the *same* fingerprint.
- 📸 Screenshot fingerprints on both machines.

## Step iv: Clear-text chat  (EVIDENCE #1)
- Alice: `hello Bob, this is a clear text message` ; Bob: `hi Alice, clear text reply`
- Console tags: `[sent in CLEAR TEXT]`.
- **Wireshark:** filter `tcp.port == 5000` → find a packet with payload → right-click →
  **Follow → TCP Stream**. You will see `{"type":"CHAT","text":"hello Bob, ..."}` in readable text.
- 📸 Screenshot (a) the two consoles, (b) the packet bytes pane / Follow TCP Stream.

## Step v: Public-key exchange + mutual fingerprint verification
1. Alice: `/sendkey`
2. Bob's screen shows Alice's fingerprint. **Compare it with Alice's `/fingerprint` output
   (read aloud / call / side by side).** If equal → Bob: `/trust` (Bob's key is auto-sent back).
3. Alice's screen shows Bob's fingerprint. Compare with Bob's `/fingerprint` → Alice: `/trust`.
4. **Verify:** both consoles show `Peer confirmed they VERIFIED YOUR fingerprint`; `/status` shows
   `peer key trusted=yes  peer verified my key=yes`.
- 📸 Screenshot both consoles showing fingerprints + trust messages.
- *Optional negative test:* type `/reject` instead of `/trust` and show `/keyagree` refused.

## Step vi: Key agreement with visible authenticity checks
- Alice: `/keyagree`
- Bob's console prints the six checks (trusted key, identity binding, timestamp, nonce, **signature**,
  **RSA-OAEP decrypt**) all `OK`, then `SUCCESS - session key installed`.
- Alice's console prints the 3 confirmation checks (binding, peer signature, AES-GCM confirmation).
- 📸 Screenshot both consoles.
- **Wireshark:** this packet is `{"type":"KEY_AGREE",...,"enc_key":"<base64>","sig":"<base64>"}` — the AES
  key is NOT visible.

## Step vii: Encrypted chat  (EVIDENCE #2)
- Alice: `this message is encrypted` ; Bob: `encrypted reply received`
- Console tags: `[sent ENCRYPTED, seq=N]` / `[decrypted: AES-256-GCM, tag OK]`.
- **Wireshark:** Follow TCP Stream → `{"type":"ENC_CHAT","seq":1,"ct":"<random base64>"}`; the plaintext
  words do **not** appear. Use Edit → Find Packet → String → `encrypted` to prove no packet contains it.
- 📸 Screenshot consoles + the Wireshark packet showing only ciphertext. Put the clear-text and
  encrypted packet screenshots side by side in the report.

## Bonus: prove the security properties
| Demo | Command | Expected |
|---|---|---|
| Integrity/authenticity | Alice: `/demo-tamper` | Bob: step 5 `FAIL RSA-PSS signature INVALID`, `REJECTED` |
| Anti-replay | Alice: `/demo-replay` (after `/keyagree`) | Bob: step 4 `FAIL ... REPLAY detected` |
| Key-first rule | Fresh run, `/keyagree` before trusting | `Mutual key verification incomplete` |
| Clear vs encrypted | `/mode plain` then send, `/mode secure` | tags change; Wireshark shows both packet types |

## Automated check (one machine)
`python tests/e2e_localhost.py` → 8 × PASS.

## Troubleshooting
| Problem | Fix |
|---|---|
| Connection timeout / refused | Wrong IP, listener not started first, firewall blocks 5000, different networks/AP isolation |
| `ModuleNotFoundError: cryptography` | Activate the venv, `pip install -r requirements.txt` |
| Garbled characters `←[K` on Windows | Use Windows Terminal / PowerShell on Win10+, not an old cmd |
| `Address already in use` | Use `--port 5001` on both sides |
| KEYAGREE fails at timestamp | Sync clocks (±5 min) |
| Wireshark sees nothing on same PC | Capture the Loopback adapter instead |
| Reset identity | Delete `keys/<name>/` (new fingerprint) |

## Demo-day checklist
- [ ] Wireshark running before the chat starts, saved as `.pcapng`
- [ ] Fresh keys (delete `keys/`) so "generated on first launch" is shown
- [ ] Both fingerprints compared aloud on camera / side by side
- [ ] Clear packet and encrypted packet screenshots captured
- [ ] GitHub repo public, README renders, `keys/` not committed
