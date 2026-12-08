"""Gerenciamento em memória da Mini-PKI (AC Raiz, Alice, Bob) e log de auditoria."""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field

from cryptography.hazmat.primitives.asymmetric import rsa

from app.crypto.asymmetric import generate_rsa_keypair, serialize_public_key_pem
from app.crypto.certificates import CertificateAuthority, DEFAULT_CA_NAME
from app.crypto.hashing import short_fingerprint
from app.models import (
    AuditEntry,
    AuthorityInfo,
    DigitalCertificate,
    InboxMessage,
    SystemStateResponse,
    UserPublicInfo,
    VerificationResult,
)


@dataclass
class UserIdentity:
    """Representa um usuário da comunicação segura (Alice ou Bob)."""

    name: str
    private_key: rsa.RSAPrivateKey
    public_key: rsa.RSAPublicKey
    public_key_pem: str
    certificate: DigitalCertificate
    inbox: list[InboxMessage] = field(default_factory=list)

    def to_public_info(self) -> UserPublicInfo:
        return UserPublicInfo(
            name=self.name,
            public_key_pem=self.public_key_pem,
            key_fingerprint=short_fingerprint(self.public_key_pem),
            certificate=self.certificate.model_copy(deep=True),
            inbox=list(self.inbox),
        )


class SimulationState:
    """Mantém a Autoridade Certificadora, identidades de Alice/Bob e histórico de auditoria."""

    def __init__(self) -> None:
        self.ca: CertificateAuthority
        self.users: dict[str, UserIdentity] = {}
        self.audit_log: list[AuditEntry] = []
        self.reset()

    def reset(self) -> None:
        """Inicializa (ou regenera) toda a Mini-PKI com novas chaves RSA-2048 e certificados."""
        self.ca = CertificateAuthority(name=DEFAULT_CA_NAME)
        self.users = {}
        self.audit_log = []

        for username in ("Alice", "Bob"):
            priv_key, pub_key = generate_rsa_keypair()
            pub_pem = serialize_public_key_pem(pub_key)
            cert = self.ca.issue_certificate(subject=username, subject_public_key=pub_key)
            self.users[username] = UserIdentity(
                name=username,
                private_key=priv_key,
                public_key=pub_key,
                public_key_pem=pub_pem,
                certificate=cert,
            )

    def get_user(self, name: str) -> UserIdentity:
        if name not in self.users:
            raise KeyError(f"Usuário '{name}' não cadastrado na simulação.")
        return self.users[name]

    def record_delivery(
        self,
        result: VerificationResult,
        message_hash_sha256: str,
        attack_label: str | None = None,
    ) -> AuditEntry:
        """Armazena a mensagem na caixa de entrada (se aceita) e grava no log de auditoria."""
        if result.accepted and result.decrypted_message is not None:
            recipient = self.users.get(result.recipient)
            if recipient is not None:
                recipient.inbox.insert(
                    0,
                    InboxMessage(
                        packet_id=result.packet_id,
                        sender=result.sender,
                        recipient=result.recipient,
                        plaintext=result.decrypted_message,
                        verified_at=result.verified_at,
                        message_hash_sha256=message_hash_sha256,
                    ),
                )

        preview = None
        if result.decrypted_message:
            preview = (
                result.decrypted_message[:72] + "..."
                if len(result.decrypted_message) > 72
                else result.decrypted_message
            )

        entry = AuditEntry(
            id=f"AUD-{uuid.uuid4().hex[:6].upper()}",
            timestamp=result.verified_at,
            packet_id=result.packet_id,
            sender=result.sender,
            recipient=result.recipient,
            accepted=result.accepted,
            attack_label=attack_label or "Nenhum (Pacote Íntegro)",
            failed_step=result.failed_step,
            summary=(
                "Mensagem aceita: Confidencialidade, Integridade e Autenticidade confirmadas."
                if result.accepted
                else (result.error_summary or "Pacote rejeitado na verificação.")
            ),
            decrypted_preview=preview,
        )
        self.audit_log.insert(0, entry)
        return entry

    def to_public_state(self) -> SystemStateResponse:
        return SystemStateResponse(
            ca=AuthorityInfo(
                name=self.ca.name,
                public_key_pem=self.ca.public_key_pem,
                key_fingerprint=short_fingerprint(self.ca.public_key_pem),
                issued_count=self.ca.issued_count,
            ),
            users={name: user.to_public_info() for name, user in self.users.items()},
            audit_log=list(self.audit_log),
        )
