# SecureChat Protocol

## 1. Goals
| Property | Mechanism |
|---|---|
| Confidentiality of the session key | RSA-OAEP (SHA-256) encryption under the peer's verified public key |
| Integrity + authenticity of the key message | RSA-PSS (SHA-256) signature by the sender's long-term identity key over the full transcript |
| Freshness / anti-replay | Timestamp (±300 s) + 128-bit random nonce, remembered by the receiver |
| Key confirmation | Receiver returns `AES-GCM(K, "KEY-CONFIRMED")` + signature bound to the request nonce |
| Message confidentiality + integrity | AES-256-GCM, random 96-bit IV, AAD = `CHAT|sender_fp|seq` |
| Message replay/reorder protection | Strictly increasing sequence number checked by receiver |
| Trust in public keys | Out-of-band comparison of SHA-256 fingerprints, **on both sides** |

Notation: `A` = initiator, `B` = responder, `fpX` = SHA-256 of DER SubjectPublicKeyInfo of X's key,
`Sig_X` = RSA-PSS by X, `Enc_X` = RSA-OAEP to X, `||` = `|` separated text.

## 2. Phases
**Phase 0 – Transport.** TCP (default port 5000). Frame = 4-byte length + JSON.

**Phase 1 – Clear-text chat.** `{"type":"CHAT","text":"..."}` (visible in Wireshark).

**Phase 2 – Public key exchange & fingerprint verification.**
```
A -> B : PUBKEY {pem_A}
B      : shows fpA; user compares with fpA read aloud by A (out of band) -> /trust
B -> A : TRUST_ACK {fpA}          (A checks it equals its own fp)
B -> A : PUBKEY {pem_B}
A      : shows fpB; compares out of band -> /trust
A -> B : TRUST_ACK {fpB}
```
Both parties are now verified in both directions; `/keyagree` is refused otherwise.

**Phase 3 – Key agreement (A initiates).**
```
A : K  <- random 256 bits;  n <- random 128 bits;  t <- now
    C  = Enc_B(K)
    S  = Sig_A("KEYAGREE" || fpA || fpB || t || n || C)
A -> B : KEY_AGREE {fpA, fpB, t, n, C, S}

B : 1 B trusts A's key (Phase 2 done)
    2 fpA/fpB in message match the verified identities
    3 |now - t| <= 300 s
    4 n not seen before
    5 verify S with A's key          -> authenticity + integrity
    6 K = Dec_B(C), len(K) = 32     -> confidentiality
    D  = AES-GCM_K("KEY-CONFIRMED", aad = "KEYCONFIRM" || n)
    S' = Sig_B("KEYCONFIRM" || fpB || fpA || t || n || D)
B -> A : KEY_CONFIRM {t, n, D, S'}

A : verify (t,n) match, verify S', decrypt D with K  -> B is authentic and holds K
```
On any failure B sends `KEY_REJECT` and installs no key.

**Phase 4 – Encrypted chat.**
`ENC_CHAT {seq, ct = IV || AES-256-GCM_K(msg, aad = "CHAT" || fp_sender || seq)}`

## 3. Why these choices
* The signature covers both identities, the timestamp, the nonce and the ciphertext, so the
  message cannot be redirected to another recipient, altered, or replayed.
* Encrypt-then-sign over the ciphertext means the receiver rejects forged messages before decrypting.
* Sender fingerprint in the GCM AAD prevents reflecting A's messages back to A.

## 4. Threat analysis
| Attack | Result |
|---|---|
| Passive sniffing | Only RSA-OAEP ciphertext / AES-GCM ciphertext visible |
| MITM key substitution during PUBKEY | Detected by fingerprint comparison (out of band) |
| Tampering with KEY_AGREE | Signature check fails (`/demo-tamper`) |
| Replay of KEY_AGREE | Nonce reuse detected (`/demo-replay`) |
| Tampering/replay of ENC_CHAT | GCM tag / sequence check fails |

## 5. Limitations
* No forward secrecy: compromise of a private RSA key later exposes recorded session keys.
* Clocks must be within ±300 s (use NTP).
* Private key is stored unencrypted on disk; no key revocation; one session per run.
* Trust relies entirely on the user really performing the out-of-band comparison.

## 6. Alternative methods for exchanging keys securely (for the report)
1. **Ephemeral Diffie–Hellman (ECDHE, X25519) authenticated by signatures** — STS / SIGMA /
   TLS 1.3 style. Gives **forward secrecy** and both sides contribute entropy. Preferred modern design.
2. **TLS 1.3 / DTLS** — standard, audited, certificate-based; avoid designing your own protocol.
3. **Signal protocol (X3DH + Double Ratchet)** — asynchronous, forward secrecy and post-compromise security.
4. **PKI / X.509 certificates** — replaces manual fingerprint checks with a CA trust chain
   (cost: CA dependency); **Web of Trust (PGP)** is a decentralised variant.
5. **Pre-shared keys / PAKE (SRP, OPAQUE, SPAKE2)** — shared password or code establishes a strong key
   without public-key distribution; resistant to offline guessing.
6. **Key Distribution Centre (Kerberos / Needham–Schroeder)** — trusted third party issues session keys;
   single point of trust/failure.
7. **Post-quantum KEMs (ML-KEM/Kyber), usually hybrid with X25519** — resists quantum adversaries
   (RSA/ECDH are broken by Shor's algorithm).
8. **Out-of-band exchange (QR code, in person, SAS comparison like ZRTP)** — strong authentication,
   poor scalability.
