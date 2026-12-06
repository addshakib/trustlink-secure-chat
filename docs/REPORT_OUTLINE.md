# Report outline
1. **Title page** – course CSE722, name, ID, date, **GitHub link**
2. **Introduction & environment** – language, libraries (cite `cryptography`), OS, two machines + IPs
3. **Protocol design** – paste PROTOCOL.md §1–§3 (add a sequence diagram)
4. **Implementation overview** – files: chat.py, securechat/{app,crypto_utils,network}.py
5. **Demonstration with screenshots**
   - Fig 1 Key generation + fingerprint on both clients
   - Fig 2 Clear-text chat (client windows)
   - Fig 3 Wireshark: clear-text packet (Follow TCP stream, readable message)
   - Fig 4 Public key exchange + fingerprint comparison (both sides)
   - Fig 5 Key agreement with the 6-step verification
   - Fig 6 Encrypted chat (client windows)
   - Fig 7 Wireshark: encrypted packet (only base64 ciphertext `ct`)
   - Fig 8 (bonus) tamper + replay rejected
6. **Security analysis** – PROTOCOL.md §4–§5
7. **Alternative key-exchange methods** – PROTOCOL.md §6
8. **Conclusion**, **References** (cryptography.io, NIST SP 800-38D, RFC 8017, Wireshark, any LLM used)
