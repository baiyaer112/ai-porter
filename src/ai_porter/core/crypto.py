"""密钥保险箱：PBKDF2-SHA256 派生 + AES-256-GCM 加密。"""
from __future__ import annotations

import base64
import hashlib
import json
import os
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

KDF = "pbkdf2-sha256"
KDF_ITERATIONS = 600_000
CIPHER = "aes-256-gcm"
AAD = b"ai-porter-vault-v1"


class VaultError(Exception):
    pass


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


def _unb64(text: str) -> bytes:
    return base64.b64decode(text)


def derive_key(password: str, salt: bytes, iterations: int = KDF_ITERATIONS) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations, dklen=32)


def encrypt_secrets(secrets: dict[str, str], password: str) -> dict[str, Any]:
    salt, nonce = os.urandom(16), os.urandom(12)
    key = derive_key(password, salt)
    plaintext = json.dumps(secrets, ensure_ascii=False, sort_keys=True).encode("utf-8")
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, AAD)
    return {
        "version": 1,
        "kdf": KDF,
        "iterations": KDF_ITERATIONS,
        "cipher": CIPHER,
        "salt": _b64(salt),
        "nonce": _b64(nonce),
        "ciphertext": _b64(ciphertext),
    }


def decrypt_secrets(blob: dict[str, Any], password: str) -> dict[str, str]:
    if blob.get("cipher") != CIPHER or blob.get("kdf") != KDF:
        raise VaultError(f"不支持的保险箱格式: {blob.get('cipher')} / {blob.get('kdf')}")
    key = derive_key(password, _unb64(blob["salt"]), int(blob.get("iterations", KDF_ITERATIONS)))
    try:
        plaintext = AESGCM(key).decrypt(_unb64(blob["nonce"]), _unb64(blob["ciphertext"]), AAD)
    except InvalidTag as exc:
        raise VaultError("口令错误或保险箱已损坏") from exc
    return json.loads(plaintext.decode("utf-8"))
