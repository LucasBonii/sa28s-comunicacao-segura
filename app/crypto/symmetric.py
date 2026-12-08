"""Módulo de Criptografia Simétrica (AES-256-GCM) para confidencialidade da mensagem.

Utiliza uma chave aleatória efêmera de 256 bits por mensagem e um nonce único de
96 bits (12 bytes). O modo GCM (Galois/Counter Mode) provê criptografia autenticada
(AEAD), protegendo confidencialidade e detectando corrupção do texto cifrado via tag.
"""

from __future__ import annotations

import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

AES_KEY_BITS = 256
AES_NONCE_BYTES = 12


def generate_aes_key() -> bytes:
    """Gera uma chave simétrica AES-256 aleatória (32 bytes)."""
    return AESGCM.generate_key(bit_length=AES_KEY_BITS)


def encrypt_aes_gcm(plaintext: bytes, key: bytes) -> tuple[bytes, bytes]:
    """Cifra ``plaintext`` usando AES-256-GCM com um nonce aleatório de 12 bytes.

    Retorna a tupla ``(ciphertext_com_tag, nonce)``.
    """
    nonce = os.urandom(AES_NONCE_BYTES)
    aesgcm = AESGCM(key)
    ciphertext = aesgcm.encrypt(nonce, plaintext, associated_data=None)
    return ciphertext, nonce


def decrypt_aes_gcm(ciphertext: bytes, nonce: bytes, key: bytes) -> bytes:
    """Decifra ``ciphertext`` usando AES-256-GCM.

    Lança ``cryptography.exceptions.InvalidTag`` caso o texto cifrado, o nonce
    ou a chave simétrica tenham sido adulterados.
    """
    aesgcm = AESGCM(key)
    return aesgcm.decrypt(nonce, ciphertext, associated_data=None)
