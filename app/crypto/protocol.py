"""Orquestração do Protocolo de Comunicação Segura (Envelope Digital + 5 Etapas).

Integra todas as primitivas criptográficas do Trabalho Prático 2:
- Envio: validação do certificado do destinatário -> Hash SHA-256 -> Assinatura
  Digital (RSA-PSS) -> Cifragem da mensagem (AES-256-GCM) -> Proteção da chave
  simétrica (RSA-OAEP).
- Recepção: pipeline estruturado de 5 etapas que verifica identidade (certificado),
  confidencialidade (RSA-OAEP + AES-256-GCM), integridade (SHA-256) e autenticidade
  (RSA-PSS).
"""

from __future__ import annotations

import base64
import uuid
from datetime import datetime, timezone

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric import rsa

from app.crypto.asymmetric import rsa_decrypt_key, rsa_encrypt_key, rsa_sign, rsa_verify
from app.crypto.certificates import DEFAULT_CA_NAME, verify_certificate
from app.crypto.hashing import compute_sha256, verify_sha256
from app.crypto.symmetric import decrypt_aes_gcm, encrypt_aes_gcm, generate_aes_key
from app.models import (
    DigitalCertificate,
    PrepareMessageResponse,
    SecurePacket,
    SecurityPillarsStatus,
    SenderArtifactSummary,
    VerificationResult,
    VerificationStep,
)


def build_secure_packet(
    sender_name: str,
    sender_private_key: rsa.RSAPrivateKey,
    sender_certificate: DigitalCertificate,
    recipient_name: str,
    recipient_certificate: DigitalCertificate,
    plaintext: str,
    trusted_ca_public_key: rsa.RSAPublicKey,
    expected_issuer: str = DEFAULT_CA_NAME,
) -> PrepareMessageResponse:
    """Constrói um pacote seguro completo (envelope digital) pronto para transmissão."""
    sender_steps: list[VerificationStep] = []

    # Passo 1: Validar certificado do destinatário antes de usar sua chave pública
    recipient_cert_check = verify_certificate(
        certificate=recipient_certificate,
        trusted_ca_public_key=trusted_ca_public_key,
        expected_subject=recipient_name,
        expected_issuer=expected_issuer,
    )
    if not recipient_cert_check.valid or recipient_cert_check.public_key is None:
        raise ValueError(
            f"Certificado do destinatário '{recipient_name}' inválido: {recipient_cert_check.reason}"
        )

    sender_steps.append(
        VerificationStep(
            step_number=1,
            name=f"Certificado de {recipient_name} validado pela AC",
            pillar="Identidade",
            source_file="app/crypto/certificates.py",
            status="passed",
            message=recipient_cert_check.reason,
            details={"serial_number": recipient_certificate.serial_number},
        )
    )

    plaintext_bytes = plaintext.encode("utf-8")

    # Passo 2: Hash SHA-256 da mensagem original (integridade)
    # Nota técnica: em produção, o hash em texto claro não é exposto fora do canal
    # cifrado para evitar ataques de dicionário sobre mensagens curtas. Aqui ele é
    # incluído no pacote para permitir inspeção visual e teste isolado da etapa SHA-256.
    message_hash = compute_sha256(plaintext_bytes)
    sender_steps.append(
        VerificationStep(
            step_number=2,
            name="Hash SHA-256 calculado",
            pillar="Integridade",
            source_file="app/crypto/hashing.py",
            status="passed",
            message="Impressão digital SHA-256 (256 bits) gerada sobre a mensagem original.",
            details={"sha256": message_hash},
        )
    )

    # Passo 3: Assinatura Digital com a chave privada RSA do remetente (autenticidade)
    signature_bytes = rsa_sign(plaintext_bytes, sender_private_key)
    signature_b64 = base64.b64encode(signature_bytes).decode("ascii")
    sender_steps.append(
        VerificationStep(
            step_number=3,
            name=f"Assinatura Digital gerada ({sender_name})",
            pillar="Autenticidade",
            source_file="app/crypto/asymmetric.py",
            status="passed",
            message=(
                f"Mensagem assinada com a chave privada RSA-2048 de {sender_name} "
                "usando RSA-PSS (SHA-256)."
            ),
            details={"signature_bytes": len(signature_bytes)},
        )
    )

    # Passo 4: Criptografia Simétrica AES-256-GCM com chave efêmera de sessão
    aes_key = generate_aes_key()
    ciphertext_bytes, nonce_bytes = encrypt_aes_gcm(plaintext_bytes, aes_key)
    ciphertext_b64 = base64.b64encode(ciphertext_bytes).decode("ascii")
    nonce_b64 = base64.b64encode(nonce_bytes).decode("ascii")
    sender_steps.append(
        VerificationStep(
            step_number=4,
            name="Mensagem cifrada com AES-256-GCM",
            pillar="Confidencialidade",
            source_file="app/crypto/symmetric.py",
            status="passed",
            message=(
                f"Chave simétrica efêmera de 256 bits + nonce de 96 bits gerados. "
                f"{len(plaintext_bytes)} bytes cifrados em {len(ciphertext_bytes)} bytes (inclui tag GCM de 16 bytes)."
            ),
            details={
                "aes_key_hex": aes_key.hex(),
                "nonce_hex": nonce_bytes.hex(),
            },
        )
    )

    # Passo 5: Proteção da chave simétrica via RSA-OAEP com a chave pública do destinatário
    encrypted_aes_key = rsa_encrypt_key(aes_key, recipient_cert_check.public_key)
    encrypted_aes_key_b64 = base64.b64encode(encrypted_aes_key).decode("ascii")
    sender_steps.append(
        VerificationStep(
            step_number=5,
            name=f"Chave AES protegida com RSA-OAEP ({recipient_name})",
            pillar="Confidencialidade",
            source_file="app/crypto/asymmetric.py",
            status="passed",
            message=(
                f"Chave AES-256 cifrada com a chave pública RSA de {recipient_name}. "
                f"Apenas a chave privada de {recipient_name} consegue recuperá-la."
            ),
            details={"encrypted_key_bytes": len(encrypted_aes_key)},
        )
    )

    packet = SecurePacket(
        packet_id=f"PKT-{uuid.uuid4().hex[:8].upper()}",
        sender=sender_name,
        recipient=recipient_name,
        timestamp=datetime.now(timezone.utc).isoformat(),
        ciphertext_b64=ciphertext_b64,
        nonce_b64=nonce_b64,
        encrypted_aes_key_b64=encrypted_aes_key_b64,
        message_hash_sha256=message_hash,
        digital_signature_b64=signature_b64,
        sender_certificate=sender_certificate.model_copy(deep=True),
    )

    summary = SenderArtifactSummary(
        aes_key_hex=aes_key.hex(),
        aes_key_bits=len(aes_key) * 8,
        nonce_hex=nonce_bytes.hex(),
        plaintext_bytes=len(plaintext_bytes),
        ciphertext_bytes=len(ciphertext_bytes),
        recipient_cert_serial=recipient_certificate.serial_number,
        recipient_cert_validated=True,
        message_hash_sha256=message_hash,
    )

    return PrepareMessageResponse(
        packet=packet,
        sender_summary=summary,
        sender_steps=sender_steps,
    )


def _skipped_step(step_number: int, name: str, pillar: str, source_file: str, reason: str) -> VerificationStep:
    return VerificationStep(
        step_number=step_number,
        name=name,
        pillar=pillar,
        source_file=source_file,
        status="skipped",
        message=reason,
    )


def verify_and_decrypt_packet(
    packet: SecurePacket,
    recipient_name: str,
    recipient_private_key: rsa.RSAPrivateKey,
    trusted_ca_public_key: rsa.RSAPublicKey,
    expected_issuer: str = DEFAULT_CA_NAME,
) -> VerificationResult:
    """Executa o pipeline completo de 5 etapas de validação e descriptografia no destinatário."""
    now_iso = datetime.now(timezone.utc).isoformat()
    steps: list[VerificationStep] = []

    # ------------------------------------------------------------------
    # ETAPA 1: Validação do Certificado Digital do Remetente (AC Raiz)
    # ------------------------------------------------------------------
    cert_result = verify_certificate(
        certificate=packet.sender_certificate,
        trusted_ca_public_key=trusted_ca_public_key,
        expected_subject=packet.sender,
        expected_issuer=expected_issuer,
    )

    if not cert_result.valid or cert_result.public_key is None:
        steps.append(
            VerificationStep(
                step_number=1,
                name="Validação do Certificado Digital (AC Raiz)",
                pillar="Identidade",
                source_file="app/crypto/certificates.py",
                status="failed",
                message=cert_result.reason,
                details={
                    "issuer": packet.sender_certificate.issuer,
                    "subject": packet.sender_certificate.subject,
                    "serial_number": packet.sender_certificate.serial_number,
                    "checks": cert_result.checks,
                },
            )
        )
        abort_reason = "Etapa abortada: o certificado digital do remetente não foi validado pela AC Raiz."
        steps.extend(
            [
                _skipped_step(2, "Descriptografia da Chave Simétrica (RSA-OAEP)", "Confidencialidade", "app/crypto/asymmetric.py", abort_reason),
                _skipped_step(3, "Descriptografia da Mensagem (AES-256-GCM)", "Confidencialidade", "app/crypto/symmetric.py", abort_reason),
                _skipped_step(4, "Verificação de Integridade (Hash SHA-256)", "Integridade", "app/crypto/hashing.py", abort_reason),
                _skipped_step(5, "Verificação da Assinatura Digital (RSA-PSS)", "Autenticidade", "app/crypto/asymmetric.py", abort_reason),
            ]
        )
        return VerificationResult(
            accepted=False,
            packet_id=packet.packet_id,
            sender=packet.sender,
            recipient=recipient_name,
            error_summary=f"Falha na Etapa 1 (Certificado Digital): {cert_result.reason}",
            failed_step=1,
            pillars=SecurityPillarsStatus(
                confidentiality="not_verified",
                integrity="not_verified",
                authenticity="compromised",
            ),
            steps=steps,
            verified_at=now_iso,
        )

    sender_public_key = cert_result.public_key
    steps.append(
        VerificationStep(
            step_number=1,
            name="Validação do Certificado Digital (AC Raiz)",
            pillar="Identidade",
            source_file="app/crypto/certificates.py",
            status="passed",
            message=cert_result.reason,
            details={
                "issuer": packet.sender_certificate.issuer,
                "subject": packet.sender_certificate.subject,
                "serial_number": packet.sender_certificate.serial_number,
                "checks": cert_result.checks,
            },
        )
    )

    # ------------------------------------------------------------------
    # ETAPA 2: Descriptografia da Chave Simétrica AES-256 (RSA-OAEP)
    # ------------------------------------------------------------------
    try:
        encrypted_key_bytes = base64.b64decode(packet.encrypted_aes_key_b64, validate=True)
        aes_key = rsa_decrypt_key(encrypted_key_bytes, recipient_private_key)
        if len(aes_key) != 32:
            raise ValueError(f"Tamanho inválido da chave AES recuperada: {len(aes_key)} bytes.")
    except Exception:
        reason = (
            f"Falha ao decifrar a chave simétrica AES com a chave privada RSA de {recipient_name}. "
            "A chave cifrada foi adulterada ou cifrada para outro destinatário."
        )
        steps.append(
            VerificationStep(
                step_number=2,
                name="Descriptografia da Chave Simétrica (RSA-OAEP)",
                pillar="Confidencialidade",
                source_file="app/crypto/asymmetric.py",
                status="failed",
                message=reason,
            )
        )
        abort_reason = "Etapa abortada: não foi possível recuperar a chave simétrica AES-256."
        steps.extend(
            [
                _skipped_step(3, "Descriptografia da Mensagem (AES-256-GCM)", "Confidencialidade", "app/crypto/symmetric.py", abort_reason),
                _skipped_step(4, "Verificação de Integridade (Hash SHA-256)", "Integridade", "app/crypto/hashing.py", abort_reason),
                _skipped_step(5, "Verificação da Assinatura Digital (RSA-PSS)", "Autenticidade", "app/crypto/asymmetric.py", abort_reason),
            ]
        )
        return VerificationResult(
            accepted=False,
            packet_id=packet.packet_id,
            sender=packet.sender,
            recipient=recipient_name,
            error_summary=f"Falha na Etapa 2 (RSA-OAEP): {reason}",
            failed_step=2,
            pillars=SecurityPillarsStatus(
                confidentiality="compromised",
                integrity="not_verified",
                authenticity="not_verified",
            ),
            steps=steps,
            verified_at=now_iso,
        )

    steps.append(
        VerificationStep(
            step_number=2,
            name="Descriptografia da Chave Simétrica (RSA-OAEP)",
            pillar="Confidencialidade",
            source_file="app/crypto/asymmetric.py",
            status="passed",
            message=(
                f"Chave simétrica AES-256 (32 bytes) recuperada com sucesso usando "
                f"a chave privada RSA de {recipient_name}."
            ),
            details={"recovered_aes_key_hex": aes_key.hex()},
        )
    )

    # ------------------------------------------------------------------
    # ETAPA 3: Descriptografia da Mensagem (AES-256-GCM)
    # ------------------------------------------------------------------
    try:
        ciphertext_bytes = base64.b64decode(packet.ciphertext_b64, validate=True)
        nonce_bytes = base64.b64decode(packet.nonce_b64, validate=True)
        plaintext_bytes = decrypt_aes_gcm(ciphertext_bytes, nonce_bytes, aes_key)
        plaintext = plaintext_bytes.decode("utf-8")
    except InvalidTag:
        reason = (
            "Falha na decifragem AES-256-GCM (InvalidTag)! O texto cifrado ou o nonce "
            "foi adulterado em trânsito — a tag de autenticação GCM detectou corrupção."
        )
        steps.append(
            VerificationStep(
                step_number=3,
                name="Descriptografia da Mensagem (AES-256-GCM)",
                pillar="Confidencialidade",
                source_file="app/crypto/symmetric.py",
                status="failed",
                message=reason,
            )
        )
        abort_reason = "Etapa abortada: a mensagem cifrada foi corrompida e não pôde ser decifrada."
        steps.extend(
            [
                _skipped_step(4, "Verificação de Integridade (Hash SHA-256)", "Integridade", "app/crypto/hashing.py", abort_reason),
                _skipped_step(5, "Verificação da Assinatura Digital (RSA-PSS)", "Autenticidade", "app/crypto/asymmetric.py", abort_reason),
            ]
        )
        return VerificationResult(
            accepted=False,
            packet_id=packet.packet_id,
            sender=packet.sender,
            recipient=recipient_name,
            error_summary=f"Falha na Etapa 3 (AES-256-GCM): {reason}",
            failed_step=3,
            pillars=SecurityPillarsStatus(
                confidentiality="compromised",
                integrity="compromised",
                authenticity="not_verified",
            ),
            steps=steps,
            verified_at=now_iso,
        )
    except Exception as exc:
        reason = f"Erro ao decodificar/decifrar payload AES-256-GCM: {exc}"
        steps.append(
            VerificationStep(
                step_number=3,
                name="Descriptografia da Mensagem (AES-256-GCM)",
                pillar="Confidencialidade",
                source_file="app/crypto/symmetric.py",
                status="failed",
                message=reason,
            )
        )
        abort_reason = "Etapa abortada: erro na etapa de descriptografia simétrica."
        steps.extend(
            [
                _skipped_step(4, "Verificação de Integridade (Hash SHA-256)", "Integridade", "app/crypto/hashing.py", abort_reason),
                _skipped_step(5, "Verificação da Assinatura Digital (RSA-PSS)", "Autenticidade", "app/crypto/asymmetric.py", abort_reason),
            ]
        )
        return VerificationResult(
            accepted=False,
            packet_id=packet.packet_id,
            sender=packet.sender,
            recipient=recipient_name,
            error_summary=f"Falha na Etapa 3 (AES-256-GCM): {reason}",
            failed_step=3,
            pillars=SecurityPillarsStatus(
                confidentiality="compromised",
                integrity="compromised",
                authenticity="not_verified",
            ),
            steps=steps,
            verified_at=now_iso,
        )

    steps.append(
        VerificationStep(
            step_number=3,
            name="Descriptografia da Mensagem (AES-256-GCM)",
            pillar="Confidencialidade",
            source_file="app/crypto/symmetric.py",
            status="passed",
            message=(
                f"Mensagem decifrada com sucesso ({len(plaintext_bytes)} bytes) "
                "e tag de autenticação GCM validada."
            ),
            details={"plaintext_bytes": len(plaintext_bytes)},
        )
    )

    # ------------------------------------------------------------------
    # ETAPA 4: Verificação Explícita de Integridade (Hash SHA-256)
    # ------------------------------------------------------------------
    hash_ok, computed_hash = verify_sha256(plaintext_bytes, packet.message_hash_sha256)
    if hash_ok:
        steps.append(
            VerificationStep(
                step_number=4,
                name="Verificação de Integridade (Hash SHA-256)",
                pillar="Integridade",
                source_file="app/crypto/hashing.py",
                status="passed",
                message="Hash SHA-256 recalculado confere exatamente com o hash recebido no pacote.",
                details={
                    "expected_hash": packet.message_hash_sha256,
                    "computed_hash": computed_hash,
                },
            )
        )
    else:
        steps.append(
            VerificationStep(
                step_number=4,
                name="Verificação de Integridade (Hash SHA-256)",
                pillar="Integridade",
                source_file="app/crypto/hashing.py",
                status="failed",
                message=(
                    "Divergência de integridade! O hash SHA-256 recalculado sobre a mensagem "
                    "não corresponde ao hash informado no pacote."
                ),
                details={
                    "expected_hash": packet.message_hash_sha256,
                    "computed_hash": computed_hash,
                },
            )
        )

    # ------------------------------------------------------------------
    # ETAPA 5: Verificação da Assinatura Digital (Autenticidade RSA-PSS)
    # ------------------------------------------------------------------
    try:
        signature_bytes = base64.b64decode(packet.digital_signature_b64, validate=True)
        signature_ok = rsa_verify(plaintext_bytes, signature_bytes, sender_public_key)
    except Exception:
        signature_ok = False

    if signature_ok:
        steps.append(
            VerificationStep(
                step_number=5,
                name="Verificação da Assinatura Digital (RSA-PSS)",
                pillar="Autenticidade",
                source_file="app/crypto/asymmetric.py",
                status="passed",
                message=(
                    f"Assinatura digital validada com a chave pública de '{packet.sender}' "
                    "extraída do certificado confiável. Autenticidade e não-repúdio confirmados."
                ),
                details={"signer_verified": packet.sender},
            )
        )
    else:
        steps.append(
            VerificationStep(
                step_number=5,
                name="Verificação da Assinatura Digital (RSA-PSS)",
                pillar="Autenticidade",
                source_file="app/crypto/asymmetric.py",
                status="failed",
                message=(
                    f"Assinatura digital inválida! A assinatura não corresponde à mensagem nem à "
                    f"chave pública certificada de '{packet.sender}' (possível adulteração ou impostor)."
                ),
                details={"claimed_sender": packet.sender},
            )
        )

    # ------------------------------------------------------------------
    # Consolidação final (aceita SOMENTE se todas as 5 etapas passaram)
    # ------------------------------------------------------------------
    if hash_ok and signature_ok:
        return VerificationResult(
            accepted=True,
            packet_id=packet.packet_id,
            sender=packet.sender,
            recipient=recipient_name,
            decrypted_message=plaintext,
            error_summary=None,
            failed_step=None,
            pillars=SecurityPillarsStatus(
                confidentiality="confirmed",
                integrity="confirmed",
                authenticity="confirmed",
            ),
            steps=steps,
            verified_at=now_iso,
        )

    failed_step = 4 if not hash_ok else 5
    reasons: list[str] = []
    if not hash_ok:
        reasons.append("Etapa 4 (Hash SHA-256 divergente)")
    if not signature_ok:
        reasons.append("Etapa 5 (Assinatura Digital inválida)")

    return VerificationResult(
        accepted=False,
        packet_id=packet.packet_id,
        sender=packet.sender,
        recipient=recipient_name,
        decrypted_message=None,
        error_summary=f"Pacote rejeitado por violação em: {', '.join(reasons)}.",
        failed_step=failed_step,
        pillars=SecurityPillarsStatus(
            confidentiality="confirmed",
            integrity="compromised" if not hash_ok else "confirmed",
            authenticity="compromised" if not signature_ok else "confirmed",
        ),
        steps=steps,
        verified_at=now_iso,
    )
