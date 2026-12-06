"""Cryptographic helpers for SecureChat (uses the `cryptography` library).

Primitives
----------
* Identity key      : RSA-2048 (signing = RSA-PSS/SHA-256, key transport = RSA-OAEP/SHA-256)
* Fingerprint       : SHA-256 over the DER SubjectPublicKeyInfo of the public key
* Session key       : AES-256 (random, 32 bytes)
* Message protection: AES-256-GCM (confidentiality + integrity)
"""
import os
import hashlib
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidSignature, InvalidTag


# ---------------------------------------------------------------- identity
def load_or_create_identity(key_dir):
    """Return (private_key, created_now). Generated on first launch, stored locally."""
    key_dir = Path(key_dir)
    key_dir.mkdir(parents=True, exist_ok=True)
    priv_path = key_dir / "identity_private.pem"
    pub_path = key_dir / "identity_public.pem"
    if priv_path.exists():
        priv = serialization.load_pem_private_key(priv_path.read_bytes(), password=None)
        return priv, False
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    priv_path.write_bytes(priv.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()))
    try:
        os.chmod(priv_path, 0o600)
    except OSError:
        pass
    pub_path.write_bytes(priv.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo))
    return priv, True


def pub_to_pem(pub) -> str:
    return pub.public_bytes(serialization.Encoding.PEM,
                            serialization.PublicFormat.SubjectPublicKeyInfo).decode()


def pem_to_pub(pem: str):
    key = serialization.load_pem_public_key(pem.encode())
    if not isinstance(key, rsa.RSAPublicKey) or key.key_size < 2048:
        raise ValueError("Peer key must be RSA >= 2048 bits")
    return key


def fingerprint(pub) -> str:
    """SHA-256 of DER SubjectPublicKeyInfo, lowercase hex (64 chars)."""
    der = pub.public_bytes(serialization.Encoding.DER,
                           serialization.PublicFormat.SubjectPublicKeyInfo)
    return hashlib.sha256(der).hexdigest()


def pretty_fp(fp_hex: str) -> str:
    """Human-readable grouping: ABCD 1234 ... (16 groups of 4)."""
    h = fp_hex.upper()
    return " ".join(h[i:i + 4] for i in range(0, len(h), 4))


# ------------------------------------------------------- RSA operations
_OAEP = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
_PSS = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH)


def rsa_encrypt(pub, data: bytes) -> bytes:
    return pub.encrypt(data, _OAEP)


def rsa_decrypt(priv, data: bytes) -> bytes:
    return priv.decrypt(data, _OAEP)


def sign(priv, data: bytes) -> bytes:
    return priv.sign(data, _PSS, hashes.SHA256())


def verify(pub, signature: bytes, data: bytes) -> bool:
    try:
        pub.verify(signature, data, _PSS, hashes.SHA256())
        return True
    except InvalidSignature:
        return False


# --------------------------------------------------------- AES-256-GCM
def new_session_key() -> bytes:
    return AESGCM.generate_key(bit_length=256)


def aes_encrypt(key: bytes, plaintext: bytes, aad: bytes) -> bytes:
    iv = os.urandom(12)
    return iv + AESGCM(key).encrypt(iv, plaintext, aad)


def aes_decrypt(key: bytes, blob: bytes, aad: bytes) -> bytes:
    """Raises InvalidTag if tampered / wrong key / wrong AAD."""
    return AESGCM(key).decrypt(blob[:12], blob[12:], aad)
