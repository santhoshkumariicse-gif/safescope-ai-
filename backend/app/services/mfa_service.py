"""
RFC 6238 TOTP MFA & AES-256-GCM authenticated secret-at-rest encryption.

Primary encryption scheme (`v2:`):
  - Key derivation: HKDF-SHA256 from dedicated MFA_ENCRYPTION_KEY -> 32-byte AES-256 key.
  - Cipher: AES-256-GCM via `cryptography.hazmat.primitives.ciphers.aead.AESGCM`.
  - Nonce: Unique 12-byte CSPRNG nonce per encryption operation.
  - Associated Data (AAD): Binds ciphertext to version + purpose + optional user context.

Key rotation & legacy migration:
  - `MFA_PREVIOUS_ENCRYPTION_KEYS` allows seamless zero-downtime key rotation.
  - Legacy `v1:` (HKDF-HMAC-SHA256 CTR + EtM) ciphertexts remain readable so no
    existing MFA enrollment is ever silently discarded, and `decrypt_mfa_secret_with_meta()`
    signals callers to transparently re-encrypt to `v2:` AES-256-GCM under the current key.

Never logs encryption keys or plaintext TOTP secrets.
"""
import base64
import hashlib
import hmac
import secrets
import struct
import time
from typing import List, Optional, Tuple
from urllib.parse import quote
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from app.core.config import get_settings

_V2_PREFIX = "v2:"
_V1_PREFIX = "v1:"
_V2_NONCE_LEN = 12
_TOTP_PERIOD = 30
_TOTP_DIGITS = 6


def _derive_aes256_key(master_key: str) -> bytes:
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=b"safescope-mfa-hkdf-salt-v2",
        info=b"safescope-mfa-aes256gcm-v2",
    )
    return hkdf.derive(master_key.encode("utf-8"))


def _build_aad(associated_data: Optional[str]) -> bytes:
    suffix = f":{associated_data}" if associated_data else ""
    return f"safescope-mfa-v2{suffix}".encode("utf-8")


def _derive_v1_subkeys(master_key: str) -> Tuple[bytes, bytes]:
    raw = master_key.encode("utf-8")
    enc_key = hmac.new(raw, b"safescope-mfa-enc-v1", hashlib.sha256).digest()
    mac_key = hmac.new(raw, b"safescope-mfa-mac-v1", hashlib.sha256).digest()
    return enc_key, mac_key


def _v1_keystream(enc_key: bytes, nonce: bytes, length: int) -> bytes:
    blocks = []
    counter = 0
    while sum(len(b) for b in blocks) < length:
        blocks.append(hmac.new(enc_key, nonce + struct.pack(">Q", counter), hashlib.sha256).digest())
        counter += 1
    return b"".join(blocks)[:length]


def _decrypt_v1_with_key(encrypted_blob: str, master_key: str) -> str:
    raw = base64.urlsafe_b64decode(encrypted_blob[len(_V1_PREFIX):].encode("ascii"))
    if len(raw) < 48:
        raise ValueError("Truncated legacy encrypted MFA secret.")
    nonce, tag, ct = raw[:16], raw[16:48], raw[48:]
    enc_key, mac_key = _derive_v1_subkeys(master_key)
    expected_tag = hmac.new(mac_key, b"v1" + nonce + ct, hashlib.sha256).digest()
    if not hmac.compare_digest(tag, expected_tag):
        raise ValueError("Legacy MFA secret authentication tag mismatch.")
    stream = _v1_keystream(enc_key, nonce, len(ct))
    return bytes(a ^ b for a, b in zip(ct, stream)).decode("utf-8")


def _decrypt_v2_with_key(encrypted_blob: str, master_key: str, associated_data: Optional[str]) -> str:
    raw = base64.urlsafe_b64decode(encrypted_blob[len(_V2_PREFIX):].encode("ascii"))
    if len(raw) < _V2_NONCE_LEN + 16:
        raise ValueError("Truncated AES-256-GCM MFA secret.")
    nonce, ct_and_tag = raw[:_V2_NONCE_LEN], raw[_V2_NONCE_LEN:]
    aesgcm = AESGCM(_derive_aes256_key(master_key))
    pt = aesgcm.decrypt(nonce, ct_and_tag, _build_aad(associated_data))
    return pt.decode("utf-8")


def encrypt_mfa_secret(plaintext_secret: str, associated_data: Optional[str] = None) -> str:
    """Encrypt a TOTP secret using AES-256-GCM with a unique 12-byte nonce and AAD."""
    settings = get_settings()
    aesgcm = AESGCM(_derive_aes256_key(settings.MFA_ENCRYPTION_KEY))
    nonce = secrets.token_bytes(_V2_NONCE_LEN)
    ct_and_tag = aesgcm.encrypt(nonce, plaintext_secret.encode("utf-8"), _build_aad(associated_data))
    blob = base64.urlsafe_b64encode(nonce + ct_and_tag).decode("ascii")
    return f"{_V2_PREFIX}{blob}"


def decrypt_mfa_secret_with_meta(
    encrypted_blob: str,
    associated_data: Optional[str] = None,
) -> Tuple[str, bool]:
    """
    Decrypt a stored MFA secret (supports current `v2:` AES-256-GCM, retired keys via
    MFA_PREVIOUS_ENCRYPTION_KEYS, and legacy `v1:` secrets).
    Returns (plaintext_secret, needs_reencryption).
    """
    if not encrypted_blob:
        raise ValueError("Empty encrypted MFA secret.")
    settings = get_settings()
    candidates = [settings.MFA_ENCRYPTION_KEY, *settings.mfa_previous_keys_list]

    if encrypted_blob.startswith(_V2_PREFIX):
        for idx, key in enumerate(candidates):
            try:
                pt = _decrypt_v2_with_key(encrypted_blob, key, associated_data)
                return pt, (idx > 0)
            except (InvalidTag, ValueError):
                continue
        raise ValueError("Unable to decrypt or authenticate AES-256-GCM MFA secret.")

    if encrypted_blob.startswith(_V1_PREFIX):
        for key in candidates:
            try:
                pt = _decrypt_v1_with_key(encrypted_blob, key)
                return pt, True
            except ValueError:
                continue
        raise ValueError("Unable to decrypt legacy MFA secret.")

    raise ValueError("Unsupported encrypted MFA secret format.")


def decrypt_mfa_secret(encrypted_blob: str, associated_data: Optional[str] = None) -> str:
    pt, _ = decrypt_mfa_secret_with_meta(encrypted_blob, associated_data=associated_data)
    return pt


def generate_totp_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")


def build_otpauth_uri(secret: str, email: str) -> str:
    issuer = get_settings().TOTP_ISSUER
    label = quote(f"{issuer}:{email}", safe=":@")
    return f"otpauth://totp/{label}?secret={secret}&issuer={quote(issuer)}&algorithm=SHA1&digits={_TOTP_DIGITS}&period={_TOTP_PERIOD}"


def _totp_at_step(secret: str, step: int) -> str:
    padded = secret.strip().upper().replace(" ", "")
    padding = "=" * ((8 - len(padded) % 8) % 8)
    key = base64.b32decode(padded + padding, casefold=True)
    msg = struct.pack(">Q", step)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code_int = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return str(code_int % (10 ** _TOTP_DIGITS)).zfill(_TOTP_DIGITS)


def verify_totp_code(
    secret: str,
    code: str,
    last_used_step: Optional[int] = None,
    window: int = 1,
    now_ts: Optional[float] = None,
) -> Optional[int]:
    """
    Verify a 6-digit RFC 6238 TOTP code with replay protection.
    Returns the accepted integer time step if valid (and strictly newer than last_used_step),
    otherwise None.
    """
    clean = (code or "").strip().replace(" ", "")
    if len(clean) != _TOTP_DIGITS or not clean.isdigit():
        return None
    current_step = int((now_ts if now_ts is not None else time.time()) // _TOTP_PERIOD)
    for delta in range(-window, window + 1):
        step = current_step + delta
        if step < 0:
            continue
        if last_used_step is not None and step <= last_used_step:
            continue
        if hmac.compare_digest(_totp_at_step(secret, step), clean):
            return step
    return None


def generate_recovery_codes(count: int = 8) -> Tuple[List[str], List[str]]:
    plaintext: List[str] = []
    hashed: List[str] = []
    alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
    for _ in range(count):
        part1 = "".join(secrets.choice(alphabet) for _ in range(4))
        part2 = "".join(secrets.choice(alphabet) for _ in range(4))
        code = f"{part1}-{part2}"
        plaintext.append(code)
        hashed.append(hash_recovery_code(code))
    return plaintext, hashed


def hash_recovery_code(code: str) -> str:
    norm = (code or "").strip().upper().replace(" ", "").replace("-", "")
    return hashlib.sha256(f"safescope-recovery-v1:{norm}".encode("utf-8")).hexdigest()


def consume_recovery_code(code: str, stored_hashes: List[str]) -> Optional[List[str]]:
    candidate = hash_recovery_code(code)
    for idx, stored in enumerate(stored_hashes or []):
        if hmac.compare_digest(candidate, stored):
            return [h for i, h in enumerate(stored_hashes) if i != idx]
    return None
