"""Módulo de Hash Criptográfico (SHA-256) para verificação de integridade.

Responsável por gerar a impressão digital (digest) da mensagem original e
compará-la em tempo constante no destinatário para detectar qualquer alteração.
"""

from __future__ import annotations

import hashlib
import hmac


def compute_sha256(data: bytes) -> str:
    """Calcula o hash SHA-256 em formato hexadecimal (64 caracteres)."""
    return hashlib.sha256(data).hexdigest()


def verify_sha256(data: bytes, expected_hex: str) -> tuple[bool, str]:
    """Recalcula o SHA-256 de ``data`` e compara em tempo constante com ``expected_hex``.

    Usa ``hmac.compare_digest`` para evitar vazamento por tempo de comparação
    (timing attacks). Retorna ``(valido, hash_recalculado)``.
    """
    computed_hex = compute_sha256(data)
    is_valid = hmac.compare_digest(computed_hex.lower(), expected_hex.strip().lower())
    return is_valid, computed_hex


def short_fingerprint(pem_text: str) -> str:
    """Gera uma impressão digital curta (SHA-256 formatada) de uma chave pública PEM."""
    digest = compute_sha256(pem_text.encode("utf-8"))[:24].upper()
    return ":".join(digest[i : i + 2] for i in range(0, len(digest), 2))
