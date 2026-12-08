"""Modelos Pydantic utilizados na API, no protocolo criptográfico e na auditoria."""

from __future__ import annotations

from typing import Any, Literal, Optional
from pydantic import BaseModel, Field


UserName = Literal["Alice", "Bob"]

TamperAttackType = Literal[
    "tamper_ciphertext",
    "tamper_hash",
    "tamper_encrypted_key",
    "tamper_signature",
    "tamper_certificate_data",
    "tamper_certificate_signature",
    "expired_certificate",
    "impostor_eve_valid_cert",
    "impostor_eve_fake_ca",
]


class DigitalCertificate(BaseModel):
    """Certificado digital simulado em formato JSON, assinado pela AC Raiz."""

    version: str = "1.0"
    serial_number: str
    issuer: str
    subject: str
    algorithm: str = "RSA-2048 / PSS-SHA256"
    public_key_pem: str
    issued_at: str
    expires_at: str
    ca_signature: str


class SecurePacket(BaseModel):
    """Envelope digital trafegando pelo canal inseguro entre remetente e destinatário."""

    packet_id: str
    sender: str
    recipient: str
    timestamp: str
    ciphertext_b64: str
    nonce_b64: str
    encrypted_aes_key_b64: str
    message_hash_sha256: str
    digital_signature_b64: str
    sender_certificate: DigitalCertificate
    algorithm_suite: dict[str, str] = Field(
        default_factory=lambda: {
            "hash": "SHA-256",
            "symmetric": "AES-256-GCM",
            "key_exchange": "RSA-2048-OAEP (SHA-256)",
            "signature": "RSA-2048-PSS (SHA-256)",
            "certificate": "JSON-PKI (AC-UTFPR-SA28S)",
        }
    )


class VerificationStep(BaseModel):
    """Resultado individual de uma etapa criptográfica (envio ou recepção)."""

    step_number: int
    name: str
    pillar: str
    source_file: str
    status: Literal["passed", "failed", "skipped"]
    message: str
    details: dict[str, Any] = Field(default_factory=dict)


class SenderArtifactSummary(BaseModel):
    """Resumo didático dos artefatos criptográficos gerados pelo remetente."""

    aes_key_hex: str
    aes_key_bits: int = 256
    nonce_hex: str
    plaintext_bytes: int
    ciphertext_bytes: int
    recipient_cert_serial: str
    recipient_cert_validated: bool
    message_hash_sha256: str


class PrepareMessageRequest(BaseModel):
    """Requisição para cifrar, assinar e empacotar uma mensagem."""

    sender: UserName
    recipient: UserName
    message: str = Field(min_length=1, max_length=4000)


class PrepareMessageResponse(BaseModel):
    """Resposta contendo o pacote seguro gerado e os passos realizados pelo remetente."""

    packet: SecurePacket
    sender_summary: SenderArtifactSummary
    sender_steps: list[VerificationStep]


class TamperRequest(BaseModel):
    """Requisição para aplicar um ataque MitM simulado sobre um pacote em trânsito."""

    packet: SecurePacket
    attack_type: TamperAttackType
    forged_message: Optional[str] = None


class TamperResponse(BaseModel):
    """Resposta após aplicação de uma adulteração simulada no canal inseguro."""

    tampered_packet: SecurePacket
    attack_type: TamperAttackType
    attack_title: str
    attack_description: str
    modified_field: str
    expected_failure_step: int
    expected_failure_pillar: str


class DeliverRequest(BaseModel):
    """Requisição para entregar um pacote (íntegro ou adulterado) ao destinatário."""

    packet: SecurePacket
    attack_label: Optional[str] = None


class SecurityPillarsStatus(BaseModel):
    """Status consolidado dos três pilares de segurança exigidos no trabalho."""

    confidentiality: Literal["confirmed", "compromised", "not_verified"]
    integrity: Literal["confirmed", "compromised", "not_verified"]
    authenticity: Literal["confirmed", "compromised", "not_verified"]


class VerificationResult(BaseModel):
    """Resultado completo do pipeline de verificação e descriptografia no destinatário."""

    accepted: bool
    packet_id: str
    sender: str
    recipient: str
    decrypted_message: Optional[str] = None
    error_summary: Optional[str] = None
    failed_step: Optional[int] = None
    pillars: SecurityPillarsStatus
    steps: list[VerificationStep]
    verified_at: str


class AuditEntry(BaseModel):
    """Registro cronológico de auditoria para cada entrega avaliada pelo sistema."""

    id: str
    timestamp: str
    packet_id: str
    sender: str
    recipient: str
    accepted: bool
    attack_label: str
    failed_step: Optional[int] = None
    summary: str
    decrypted_preview: Optional[str] = None


class InboxMessage(BaseModel):
    """Mensagem verificada e aceita na caixa de entrada de Alice ou Bob."""

    packet_id: str
    sender: str
    recipient: str
    plaintext: str
    verified_at: str
    message_hash_sha256: str


class UserPublicInfo(BaseModel):
    """Informações públicas de um usuário (Alice ou Bob) para inspeção na UI."""

    name: str
    public_key_pem: str
    key_fingerprint: str
    certificate: DigitalCertificate
    inbox: list[InboxMessage]


class AuthorityInfo(BaseModel):
    """Informações públicas da Autoridade Certificadora (AC Raiz)."""

    name: str
    public_key_pem: str
    key_fingerprint: str
    issued_count: int


class SystemStateResponse(BaseModel):
    """Estado público completo da Mini-PKI e histórico de auditoria."""

    ca: AuthorityInfo
    users: dict[str, UserPublicInfo]
    audit_log: list[AuditEntry]
