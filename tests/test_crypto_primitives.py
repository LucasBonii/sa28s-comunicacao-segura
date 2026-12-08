"""Testes unitários das primitivas criptográficas: SHA-256, AES-256-GCM, RSA e Certificados."""

from __future__ import annotations

import pytest
from cryptography.exceptions import InvalidTag

from app.crypto.asymmetric import (
    generate_rsa_keypair,
    load_public_key_pem,
    rsa_decrypt_key,
    rsa_encrypt_key,
    rsa_sign,
    rsa_verify,
    serialize_public_key_pem,
)
from app.crypto.certificates import CertificateAuthority, verify_certificate
from app.crypto.hashing import compute_sha256, verify_sha256
from app.crypto.symmetric import decrypt_aes_gcm, encrypt_aes_gcm, generate_aes_key


def test_sha256_integrity_and_tamper_detection() -> None:
    data = b"Mensagem de teste SA28S"
    digest = compute_sha256(data)
    assert len(digest) == 64

    ok, computed = verify_sha256(data, digest)
    assert ok is True
    assert computed == digest

    ok_altered, _ = verify_sha256(b"Mensagem de teste SA28S!", digest)
    assert ok_altered is False


def test_aes_256_gcm_roundtrip_and_invalid_tag() -> None:
    key = generate_aes_key()
    assert len(key) == 32
    plaintext = "Conteúdo confidencial protegido por AES-256-GCM".encode("utf-8")

    ciphertext, nonce = encrypt_aes_gcm(plaintext, key)
    assert len(nonce) == 12
    assert decrypt_aes_gcm(ciphertext, nonce, key) == plaintext

    # Adulterar um único byte do ciphertext deve disparar InvalidTag
    tampered = bytearray(ciphertext)
    tampered[0] ^= 0x01
    with pytest.raises(InvalidTag):
        decrypt_aes_gcm(bytes(tampered), nonce, key)


def test_rsa_oaep_key_exchange_and_pss_signature() -> None:
    alice_priv, alice_pub = generate_rsa_keypair()
    bob_priv, bob_pub = generate_rsa_keypair()

    # PEM roundtrip
    pem = serialize_public_key_pem(bob_pub)
    loaded_bob_pub = load_public_key_pem(pem)

    # Troca da chave simétrica AES via RSA-OAEP
    aes_key = generate_aes_key()
    encrypted_key = rsa_encrypt_key(aes_key, loaded_bob_pub)
    assert rsa_decrypt_key(encrypted_key, bob_priv) == aes_key

    # Outra chave privada não consegue decifrar
    with pytest.raises(ValueError):
        rsa_decrypt_key(encrypted_key, alice_priv)

    # Assinatura digital RSA-PSS
    payload = b"Autenticidade garantida por Alice"
    signature = rsa_sign(payload, alice_priv)
    assert rsa_verify(payload, signature, alice_pub) is True
    assert rsa_verify(b"Mensagem adulterada", signature, alice_pub) is False
    assert rsa_verify(payload, signature, bob_pub) is False


def test_certificate_authority_issue_and_validation() -> None:
    ca = CertificateAuthority(name="AC-UTFPR-SA28S")
    _, alice_pub = generate_rsa_keypair()

    cert = ca.issue_certificate(subject="Alice", subject_public_key=alice_pub)
    valid_res = verify_certificate(cert, ca.public_key, expected_subject="Alice")
    assert valid_res.valid is True
    assert valid_res.public_key is not None

    # Titular errado
    wrong_subject = verify_certificate(cert, ca.public_key, expected_subject="Bob")
    assert wrong_subject.valid is False
    assert wrong_subject.checks["subject_matches"] is False

    # Certificado adulterado (troca do subject)
    tampered_cert = cert.model_copy(deep=True)
    tampered_cert.subject = "Eve"
    tampered_res = verify_certificate(tampered_cert, ca.public_key, expected_subject="Eve")
    assert tampered_res.valid is False
    assert tampered_res.checks["ca_signature_valid"] is False

    # Certificado expirado
    expired_cert = ca.issue_certificate(
        subject="Alice",
        subject_public_key=alice_pub,
        validity_days=10,
        issued_offset_days=-30,
    )
    expired_res = verify_certificate(expired_cert, ca.public_key, expected_subject="Alice")
    assert expired_res.valid is False
    assert expired_res.checks["ca_signature_valid"] is True
    assert expired_res.checks["within_validity_period"] is False
