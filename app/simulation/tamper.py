"""Simulador de Interceptação no Canal Inseguro (Ataques MitM — Mallory / Eve).

Fornece 9 cenários determinísticos de adulteração e falsificação para demonstrar,
na prática e no vídeo de apresentação, como cada camada criptográfica detecta
violações específicas de confidencialidade, integridade, identidade e autenticidade.
"""

from __future__ import annotations

import base64
from typing import Optional

from app.crypto.asymmetric import (
    generate_rsa_keypair,
    rsa_encrypt_key,
    rsa_sign,
    serialize_public_key_pem,
)
from app.crypto.certificates import CertificateAuthority
from app.crypto.hashing import compute_sha256
from app.crypto.symmetric import encrypt_aes_gcm, generate_aes_key
from app.models import SecurePacket, TamperAttackType, TamperResponse
from app.simulation.state import SimulationState


def _flip_first_byte_b64(b64_value: str) -> str:
    """Decodifica Base64, inverte os bits do primeiro byte e recodifica em Base64."""
    raw = bytearray(base64.b64decode(b64_value))
    if not raw:
        raw.append(0xFF)
    else:
        raw[0] ^= 0xFF
    return base64.b64encode(bytes(raw)).decode("ascii")


def apply_tamper_attack(
    packet: SecurePacket,
    attack_type: TamperAttackType,
    state: SimulationState,
    forged_message: Optional[str] = None,
) -> TamperResponse:
    """Aplica o cenário de adulteração solicitado sobre uma cópia profunda do pacote."""
    tampered = packet.model_copy(deep=True)

    if attack_type == "tamper_ciphertext":
        tampered.ciphertext_b64 = _flip_first_byte_b64(tampered.ciphertext_b64)
        return TamperResponse(
            tampered_packet=tampered,
            attack_type=attack_type,
            attack_title="Adulteração do Texto Cifrado (AES-256-GCM)",
            attack_description=(
                "Mallory interceptou o pacote na rede e inverteu bits do campo ciphertext_b64. "
                "A tag de autenticação GCM detectará a corrupção na Etapa 3."
            ),
            modified_field="ciphertext_b64",
            expected_failure_step=3,
            expected_failure_pillar="Confidencialidade / Integridade",
        )

    if attack_type == "tamper_hash":
        first_char = tampered.message_hash_sha256[0].lower()
        replacement = "f" if first_char != "f" else "0"
        tampered.message_hash_sha256 = replacement + tampered.message_hash_sha256[1:]
        return TamperResponse(
            tampered_packet=tampered,
            attack_type=attack_type,
            attack_title="Adulteração do Hash SHA-256",
            attack_description=(
                "Mallory modificou o primeiro dígito hexadecimal de message_hash_sha256. "
                "A mensagem ainda decifra, mas a Etapa 4 detecta que o hash recalculado diverge."
            ),
            modified_field="message_hash_sha256",
            expected_failure_step=4,
            expected_failure_pillar="Integridade",
        )

    if attack_type == "tamper_encrypted_key":
        tampered.encrypted_aes_key_b64 = _flip_first_byte_b64(
            tampered.encrypted_aes_key_b64
        )
        return TamperResponse(
            tampered_packet=tampered,
            attack_type=attack_type,
            attack_title="Adulteração da Chave AES Cifrada (RSA-OAEP)",
            attack_description=(
                "Mallory corrompeu bytes de encrypted_aes_key_b64 em trânsito. "
                "O destinatário não conseguirá recuperar a chave simétrica AES na Etapa 2."
            ),
            modified_field="encrypted_aes_key_b64",
            expected_failure_step=2,
            expected_failure_pillar="Confidencialidade",
        )

    if attack_type == "tamper_signature":
        tampered.digital_signature_b64 = _flip_first_byte_b64(
            tampered.digital_signature_b64
        )
        return TamperResponse(
            tampered_packet=tampered,
            attack_type=attack_type,
            attack_title="Adulteração da Assinatura Digital (RSA-PSS)",
            attack_description=(
                "Mallory alterou bytes de digital_signature_b64. A mensagem decifra e o hash bate, "
                "mas a verificação de autenticidade RSA-PSS falhará na Etapa 5."
            ),
            modified_field="digital_signature_b64",
            expected_failure_step=5,
            expected_failure_pillar="Autenticidade",
        )

    if attack_type == "tamper_certificate_data":
        _, rogue_pub = generate_rsa_keypair()
        tampered.sender_certificate.public_key_pem = serialize_public_key_pem(rogue_pub)
        return TamperResponse(
            tampered_packet=tampered,
            attack_type=attack_type,
            attack_title="Substituição da Chave Pública no Certificado JSON",
            attack_description=(
                "Mallory trocou public_key_pem dentro do certificado do remetente por sua própria "
                "chave pública. Como não possui a chave privada da AC Raiz, a Etapa 1 rejeitará o certificado."
            ),
            modified_field="sender_certificate.public_key_pem",
            expected_failure_step=1,
            expected_failure_pillar="Identidade / Certificado",
        )

    if attack_type == "tamper_certificate_signature":
        tampered.sender_certificate.ca_signature = _flip_first_byte_b64(
            tampered.sender_certificate.ca_signature
        )
        return TamperResponse(
            tampered_packet=tampered,
            attack_type=attack_type,
            attack_title="Adulteração da Assinatura da AC no Certificado",
            attack_description=(
                "Mallory corrompeu ca_signature no certificado digital JSON. "
                "A validação contra a chave pública da AC Raiz falhará imediatamente na Etapa 1."
            ),
            modified_field="sender_certificate.ca_signature",
            expected_failure_step=1,
            expected_failure_pillar="Identidade / Certificado",
        )

    if attack_type == "expired_certificate":
        sender_user = state.get_user(tampered.sender)
        expired_cert = state.ca.issue_certificate(
            subject=sender_user.name,
            subject_public_key=sender_user.public_key,
            validity_days=30,
            issued_offset_days=-60,
        )
        tampered.sender_certificate = expired_cert
        return TamperResponse(
            tampered_packet=tampered,
            attack_type=attack_type,
            attack_title="Certificado Digital Expirado (Validade Vencida)",
            attack_description=(
                "Substitui o certificado por um certificado legitimamente assinado pela AC Raiz, "
                "porém com data de expiração há 30 dias. Prova que a Etapa 1 valida também o prazo de validade."
            ),
            modified_field="sender_certificate.expires_at",
            expected_failure_step=1,
            expected_failure_pillar="Identidade / Certificado",
        )

    if attack_type == "impostor_eve_valid_cert":
        recipient_user = state.get_user(tampered.recipient)
        eve_priv, _ = generate_rsa_keypair()
        fake_text = (
            forged_message
            or f"[MENSAGEM FORJADA POR EVE] Olá {tampered.recipient}, transfira os dados confidenciais para mim agora!"
        )
        fake_bytes = fake_text.encode("utf-8")
        aes_key = generate_aes_key()
        ct, nonce = encrypt_aes_gcm(fake_bytes, aes_key)
        enc_key = rsa_encrypt_key(aes_key, recipient_user.public_key)
        eve_sig = rsa_sign(fake_bytes, eve_priv)

        tampered.ciphertext_b64 = base64.b64encode(ct).decode("ascii")
        tampered.nonce_b64 = base64.b64encode(nonce).decode("ascii")
        tampered.encrypted_aes_key_b64 = base64.b64encode(enc_key).decode("ascii")
        tampered.message_hash_sha256 = compute_sha256(fake_bytes)
        tampered.digital_signature_b64 = base64.b64encode(eve_sig).decode("ascii")

        return TamperResponse(
            tampered_packet=tampered,
            attack_type=attack_type,
            attack_title=f"Impostor (Eve) fingindo ser {tampered.sender} (com Certificado Real)",
            attack_description=(
                f"Eve substituiu toda a mensagem por um texto falso cifrado para {tampered.recipient}, "
                f"recalculou o SHA-256 e assinou com a chave privada de Eve — mas anexou o certificado real de {tampered.sender}. "
                "As Etapas 1 a 4 passam, porém a Etapa 5 (Assinatura Digital) desmascara a impostora!"
            ),
            modified_field="ciphertext_b64 + message_hash_sha256 + digital_signature_b64",
            expected_failure_step=5,
            expected_failure_pillar="Autenticidade",
        )

    if attack_type == "impostor_eve_fake_ca":
        recipient_user = state.get_user(tampered.recipient)
        eve_priv, eve_pub = generate_rsa_keypair()
        fake_ca = CertificateAuthority(name="AC-FALSA-EVE")
        forged_cert = fake_ca.issue_certificate(
            subject=tampered.sender,
            subject_public_key=eve_pub,
        )
        fake_text = (
            forged_message
            or f"[FORJADO COM AC FALSA] Sou {tampered.sender} (na verdade Eve) usando um certificado autoemitido!"
        )
        fake_bytes = fake_text.encode("utf-8")
        aes_key = generate_aes_key()
        ct, nonce = encrypt_aes_gcm(fake_bytes, aes_key)
        enc_key = rsa_encrypt_key(aes_key, recipient_user.public_key)
        eve_sig = rsa_sign(fake_bytes, eve_priv)

        tampered.ciphertext_b64 = base64.b64encode(ct).decode("ascii")
        tampered.nonce_b64 = base64.b64encode(nonce).decode("ascii")
        tampered.encrypted_aes_key_b64 = base64.b64encode(enc_key).decode("ascii")
        tampered.message_hash_sha256 = compute_sha256(fake_bytes)
        tampered.digital_signature_b64 = base64.b64encode(eve_sig).decode("ascii")
        tampered.sender_certificate = forged_cert

        return TamperResponse(
            tampered_packet=tampered,
            attack_type=attack_type,
            attack_title=f"Impostor (Eve) com Certificado Forjado por AC Falsa",
            attack_description=(
                f"Eve criou sua própria Autoridade Certificadora ('AC-FALSA-EVE'), emitiu um certificado "
                f"em nome de {tampered.sender} com a chave pública de Eve e assinou uma mensagem falsa. "
                "A Etapa 1 bloqueia imediatamente o pacote porque a AC não é a AC Raiz confiável!"
            ),
            modified_field="sender_certificate (AC-FALSA-EVE)",
            expected_failure_step=1,
            expected_failure_pillar="Identidade / Certificado",
        )

    raise ValueError(f"Tipo de ataque desconhecido: {attack_type}")
