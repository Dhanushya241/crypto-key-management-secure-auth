from __future__ import annotations
import base64, bcrypt, hashlib, hmac, os
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii")

def _unb64(value: str) -> bytes:
    return base64.urlsafe_b64decode(value.encode("ascii"))

def aes256gcm_encrypt(key: bytes, plaintext: bytes, aad: bytes = b"") -> dict[str, str]:
    if len(key) != 32:
        raise ValueError("AES-256-GCM requires exactly 32 key bytes")
    iv = os.urandom(12)
    ciphertext = AESGCM(key).encrypt(iv, plaintext, aad)
    return {"iv": _b64(iv), "ciphertext": _b64(ciphertext), "aad": _b64(aad)}

def aes256gcm_decrypt(key: bytes, envelope: dict[str, str]) -> bytes:
    if len(key) != 32:
        raise ValueError("AES-256-GCM requires exactly 32 key bytes")
    iv, ciphertext, aad = _unb64(envelope["iv"]), _unb64(envelope["ciphertext"]), _unb64(envelope.get("aad", ""))
    if len(iv) != 12:
        raise ValueError("invalid GCM IV length")
    return AESGCM(key).decrypt(iv, ciphertext, aad)

def generate_rsa_key_pair() -> tuple[bytes, bytes]:
    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    private_pem = private.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    public_pem = private.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    return private_pem, public_pem

def rsa_sign(private_pem: bytes, message: bytes) -> str:
    private = serialization.load_pem_private_key(private_pem, password=None)
    signature = private.sign(message, padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32), hashes.SHA256())
    return _b64(signature)

def rsa_verify(public_pem: bytes, message: bytes, signature_b64: str) -> bool:
    try:
        public = serialization.load_pem_public_key(public_pem)
        public.verify(_unb64(signature_b64), message, padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32), hashes.SHA256())
        return True
    except Exception:
        return False

def hmac_sha256(key: bytes, message: bytes) -> str:
    return hmac.new(key, message, hashlib.sha256).hexdigest()

def verify_hmac(key: bytes, message: bytes, expected_hex: str) -> bool:
    actual = hmac_sha256(key, message)
    return hmac.compare_digest(actual, expected_hex)

def hash_password(password: str, rounds: int = 12) -> str:
    if not 10 <= rounds <= 16:
        raise ValueError("bcrypt rounds must be between 10 and 16")
    return bcrypt.hashpw(password.encode(), bcrypt.gensalt(rounds)).decode("ascii")

def verify_password(password: str, password_hash: str) -> bool:
    try:
        return bcrypt.checkpw(password.encode(), password_hash.encode("ascii"))
    except (ValueError, TypeError):
        return False
