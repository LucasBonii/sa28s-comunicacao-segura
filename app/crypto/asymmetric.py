"""Módulo de Criptografia Assimétrica (RSA-2048) e Assinatura Digital.

Responsável por duas operações fundamentais:
1. Troca segura da chave simétrica AES-256 via RSA-OAEP (SHA-256).
2. Assinatura digital e verificação de autenticidade via RSA-PSS (SHA-256).
"""

from __future__ import annotations

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

RSA_KEY_SIZE = 2048
RSA_PUBLIC_EXPONENT = 65537


def generate_rsa_keypair(
    key_size: int = RSA_KEY_SIZE,
) -> tuple[rsa.RSAPrivateKey, rsa.RSAPublicKey]:
    """Gera um par de chaves RSA (privada e pública) de 2048 bits."""
    private_key = rsa.generate_private_key(
        public_exponent=RSA_PUBLIC_EXPONENT,
        key_size=key_size,
    )
    return private_key, private_key.public_key()


def serialize_public_key_pem(public_key: rsa.RSAPublicKey) -> str:
    """Serializa uma chave pública RSA para o formato PEM (UTF-8)."""
    pem_bytes = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return pem_bytes.decode("utf-8")


def load_public_key_pem(pem_text: str) -> rsa.RSAPublicKey:
    """Carrega uma chave pública RSA a partir de uma string PEM."""
    key = serialization.load_pem_public_key(pem_text.encode("utf-8"))
    if not isinstance(key, rsa.RSAPublicKey):
        raise ValueError("A chave PEM informada não é uma chave pública RSA válida.")
    return key


def rsa_encrypt_key(aes_key: bytes, recipient_public_key: rsa.RSAPublicKey) -> bytes:
    """Cifra a chave simétrica AES usando RSA-OAEP com MGF1(SHA-256) e SHA-256."""
    return recipient_public_key.encrypt(
        aes_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )


def rsa_decrypt_key(
    encrypted_key: bytes, recipient_private_key: rsa.RSAPrivateKey
) -> bytes:
    """Decifra a chave simétrica AES usando a chave privada RSA do destinatário."""
    return recipient_private_key.decrypt(
        encrypted_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )


def rsa_sign(data: bytes, sender_private_key: rsa.RSAPrivateKey) -> bytes:
    """Gera uma assinatura digital sobre ``data`` usando RSA-PSS com SHA-256."""
    return sender_private_key.sign(
        data,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH,
        ),
        hashes.SHA256(),
    )


def rsa_verify(
    data: bytes, signature: bytes, sender_public_key: rsa.RSAPublicKey
) -> bool:
    """Verifica uma assinatura digital RSA-PSS (SHA-256) usando a chave pública."""
    try:
        sender_public_key.verify(
            signature,
            data,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH,
            ),
            hashes.SHA256(),
        )
        return True
    except InvalidSignature:
        return False
