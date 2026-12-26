"""AES-256-GCM encryption at rest for per-repository GitHub webhook secrets."""
import base64
import secrets
from typing import Optional
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from app.core.config import get_settings

_PREFIX = "whv1:"
_NONCE_LEN = 12


def _derive_key(master_key: str) -> bytes:
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=b"safescope-webhook-hkdf-salt-v1",
        info=b"safescope-webhook-aes256gcm-v1",
    ).derive(master_key.encode("utf-8"))


def _build_aad(associated_data: Optional[str]) -> bytes:
    suffix = f":{associated_data}" if associated_data else ""
    return f"safescope-webhook-v1{suffix}".encode("utf-8")


def generate_webhook_secret() -> str:
    return f"sswh_{secrets.token_urlsafe(32)}"


def generate_webhook_route_id() -> str:
    return secrets.token_hex(20)


def encrypt_webhook_secret(plaintext: str, associated_data: Optional[str] = None) -> str:
    aesgcm = AESGCM(_derive_key(get_settings().WEBHOOK_ENCRYPTION_KEY))
    nonce = secrets.token_bytes(_NONCE_LEN)
    ct_and_tag = aesgcm.encrypt(nonce, plaintext.encode("utf-8"), _build_aad(associated_data))
    return _PREFIX + base64.urlsafe_b64encode(nonce + ct_and_tag).decode("ascii")


def decrypt_webhook_secret(encrypted_blob: str, associated_data: Optional[str] = None) -> str:
    if not encrypted_blob or not encrypted_blob.startswith(_PREFIX):
        raise ValueError("Unsupported encrypted webhook secret format.")
    raw = base64.urlsafe_b64decode(encrypted_blob[len(_PREFIX):].encode("ascii"))
    if len(raw) < _NONCE_LEN + 16:
        raise ValueError("Truncated encrypted webhook secret.")
    nonce, ct_and_tag = raw[:_NONCE_LEN], raw[_NONCE_LEN:]
    settings = get_settings()
    candidates = [settings.WEBHOOK_ENCRYPTION_KEY]
    if settings.WEBHOOK_PREVIOUS_ENCRYPTION_KEYS:
        candidates.extend(k.strip() for k in settings.WEBHOOK_PREVIOUS_ENCRYPTION_KEYS.split(",") if k.strip())
    for key in candidates:
        try:
            aesgcm = AESGCM(_derive_key(key))
            return aesgcm.decrypt(nonce, ct_and_tag, _build_aad(associated_data)).decode("utf-8")
        except (InvalidTag, ValueError):
            continue
    raise ValueError("Unable to decrypt or authenticate webhook secret.")
