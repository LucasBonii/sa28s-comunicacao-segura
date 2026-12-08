"""Mini-PKI: Autoridade Certificadora (AC Raiz) e Certificados Digitais em JSON.

Simula uma Infraestrutura de Chaves Públicas (PKI) onde uma Autoridade
Certificadora confiável emite e assina certificados em JSON vinculando a
identidade de cada usuário (Alice, Bob) à sua chave pública RSA.
"""

from __future__ import annotations

import base64
import json
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Optional

from cryptography.hazmat.primitives.asymmetric import rsa

from app.crypto.asymmetric import (
    generate_rsa_keypair,
    load_public_key_pem,
    rsa_sign,
    rsa_verify,
    serialize_public_key_pem,
)
from app.models import DigitalCertificate

DEFAULT_CA_NAME = "AC-UTFPR-SA28S"


def canonical_certificate_bytes(certificate: DigitalCertificate) -> bytes:
    """Serializa os campos assináveis do certificado de forma canônica (determinística).

    Exclui ``ca_signature`` e ordena as chaves JSON sem espaços extras para que
    qualquer alteração em qualquer campo (titular, chave pública, validade, emissor)
    invalide imediatamente a assinatura da AC.
    """
    payload = {
        "version": certificate.version,
        "serial_number": certificate.serial_number,
        "issuer": certificate.issuer,
        "subject": certificate.subject,
        "algorithm": certificate.algorithm,
        "public_key_pem": certificate.public_key_pem,
        "issued_at": certificate.issued_at,
        "expires_at": certificate.expires_at,
    }
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


@dataclass
class CertificateValidationResult:
    """Resultado detalhado da validação de um certificado digital pela AC Raiz."""

    valid: bool
    reason: str
    checks: dict[str, bool]
    public_key: Optional[rsa.RSAPublicKey] = None


class CertificateAuthority:
    """Autoridade Certificadora Raiz simulada responsável por emitir certificados JSON."""

    def __init__(self, name: str = DEFAULT_CA_NAME) -> None:
        self.name = name
        self.private_key, self.public_key = generate_rsa_keypair()
        self.public_key_pem = serialize_public_key_pem(self.public_key)
        self._serial_counter = 0

    @property
    def issued_count(self) -> int:
        return self._serial_counter

    def issue_certificate(
        self,
        subject: str,
        subject_public_key: rsa.RSAPublicKey,
        validity_days: int = 365,
        issued_offset_days: int = 0,
    ) -> DigitalCertificate:
        """Emite e assina um certificado digital JSON para ``subject``."""
        self._serial_counter += 1
        now = datetime.now(timezone.utc)
        issued_at = now + timedelta(days=issued_offset_days)
        expires_at = issued_at + timedelta(days=validity_days)

        serial_number = f"CERT-{subject.upper()}-{self._serial_counter:04d}"
        unsigned_cert = DigitalCertificate(
            version="1.0",
            serial_number=serial_number,
            issuer=self.name,
            subject=subject,
            algorithm="RSA-2048 / PSS-SHA256",
            public_key_pem=serialize_public_key_pem(subject_public_key),
            issued_at=issued_at.isoformat(),
            expires_at=expires_at.isoformat(),
            ca_signature="",
        )

        canonical_bytes = canonical_certificate_bytes(unsigned_cert)
        signature = rsa_sign(canonical_bytes, self.private_key)
        unsigned_cert.ca_signature = base64.b64encode(signature).decode("ascii")
        return unsigned_cert


def verify_certificate(
    certificate: DigitalCertificate,
    trusted_ca_public_key: rsa.RSAPublicKey,
    expected_subject: Optional[str] = None,
    expected_issuer: str = DEFAULT_CA_NAME,
    reference_time: Optional[datetime] = None,
) -> CertificateValidationResult:
    """Valida um certificado digital JSON contra a chave pública da AC Raiz confiável.

    Verifica quatro critérios obrigatórios:
    1. Emissor corresponde à AC confiável.
    2. Assinatura da AC (``ca_signature``) é matematicamente válida.
    3. Certificado está dentro do período de validade (``issued_at <= agora <= expires_at``).
    4. Titular (``subject``) corresponde ao esperado (quando informado) e a chave PEM é válida.
    """
    now = reference_time or datetime.now(timezone.utc)
    checks = {
        "issuer_matches": False,
        "ca_signature_valid": False,
        "within_validity_period": False,
        "subject_matches": False,
        "public_key_valid": False,
    }

    # 1. Emissor confiável
    checks["issuer_matches"] = certificate.issuer == expected_issuer
    if not checks["issuer_matches"]:
        return CertificateValidationResult(
            valid=False,
            reason=(
                f"Emissor não confiável: certificado emitido por '{certificate.issuer}', "
                f"mas apenas '{expected_issuer}' é aceita como AC Raiz."
            ),
            checks=checks,
        )

    # 2. Assinatura criptográfica da AC
    try:
        ca_sig_bytes = base64.b64decode(certificate.ca_signature, validate=True)
    except Exception:
        return CertificateValidationResult(
            valid=False,
            reason="Assinatura da AC (ca_signature) está corrompida ou não está em Base64 válido.",
            checks=checks,
        )

    canonical_bytes = canonical_certificate_bytes(certificate)
    checks["ca_signature_valid"] = rsa_verify(
        canonical_bytes, ca_sig_bytes, trusted_ca_public_key
    )
    if not checks["ca_signature_valid"]:
        return CertificateValidationResult(
            valid=False,
            reason=(
                "Assinatura da AC Raiz inválida! O certificado foi adulterado ou "
                "forjado por uma Autoridade Certificadora não confiável."
            ),
            checks=checks,
        )

    # 3. Janela de validade temporal
    try:
        issued_dt = datetime.fromisoformat(certificate.issued_at)
        expires_dt = datetime.fromisoformat(certificate.expires_at)
        if issued_dt.tzinfo is None:
            issued_dt = issued_dt.replace(tzinfo=timezone.utc)
        if expires_dt.tzinfo is None:
            expires_dt = expires_dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return CertificateValidationResult(
            valid=False,
            reason="Datas de emissão ou expiração do certificado estão em formato inválido.",
            checks=checks,
        )

    checks["within_validity_period"] = issued_dt <= now <= expires_dt
    if not checks["within_validity_period"]:
        if now > expires_dt:
            reason = (
                f"Certificado expirado em {expires_dt.strftime('%d/%m/%Y %H:%M:%S UTC')}. "
                "Mesmo assinado pela AC, um certificado vencido deve ser rejeitado."
            )
        else:
            reason = "Certificado ainda não entrou em vigor (data de emissão futura)."
        return CertificateValidationResult(valid=False, reason=reason, checks=checks)

    # 4. Correspondência de titular
    checks["subject_matches"] = (
        True if expected_subject is None else certificate.subject == expected_subject
    )
    if not checks["subject_matches"]:
        return CertificateValidationResult(
            valid=False,
            reason=(
                f"Identidade incompatível: o pacote diz ser de '{expected_subject}', "
                f"mas o certificado pertence a '{certificate.subject}'."
            ),
            checks=checks,
        )

    # 5. Chave pública RSA válida dentro do certificado
    try:
        public_key = load_public_key_pem(certificate.public_key_pem)
        checks["public_key_valid"] = True
    except Exception as exc:
        return CertificateValidationResult(
            valid=False,
            reason=f"Chave pública PEM embutida no certificado é inválida: {exc}",
            checks=checks,
        )

    return CertificateValidationResult(
        valid=True,
        reason=(
            f"Certificado {certificate.serial_number} de '{certificate.subject}' "
            f"validado com sucesso pela AC '{certificate.issuer}'."
        ),
        checks=checks,
        public_key=public_key,
    )
