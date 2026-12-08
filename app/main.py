"""Aplicação FastAPI — Sistema de Comunicação Segura entre Usuários (SA28S - UTFPR)."""

from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from app.crypto.protocol import build_secure_packet, verify_and_decrypt_packet
from app.models import (
    DeliverRequest,
    PrepareMessageRequest,
    PrepareMessageResponse,
    SystemStateResponse,
    TamperRequest,
    TamperResponse,
    VerificationResult,
)
from app.simulation.state import SimulationState
from app.simulation.tamper import apply_tamper_attack

BASE_DIR = Path(__file__).resolve().parent.parent
STATIC_DIR = BASE_DIR / "static"

app = FastAPI(
    title="SA28S — Sistema de Comunicação Segura entre Usuários",
    description=(
        "Trabalho Prático 2 (UTFPR — Campus Dois Vizinhos): comunicação segura entre Alice e Bob "
        "com SHA-256, AES-256-GCM, RSA-2048 (OAEP/PSS) e Mini-PKI com certificados JSON."
    ),
    version="1.0.0",
)

simulation = SimulationState()


@app.get("/", include_in_schema=False)
def serve_index() -> FileResponse:
    """Serve a interface web interativa."""
    index_path = STATIC_DIR / "index.html"
    if not index_path.exists():
        raise HTTPException(status_code=404, detail="Interface web não encontrada.")
    return FileResponse(index_path)


@app.get("/api/state", response_model=SystemStateResponse)
def get_state() -> SystemStateResponse:
    """Retorna dados públicos da AC Raiz, certificados de Alice/Bob, caixas de entrada e auditoria."""
    return simulation.to_public_state()


@app.post("/api/pki/reset", response_model=SystemStateResponse)
def reset_pki() -> SystemStateResponse:
    """Regenera todas as chaves RSA da AC, Alice e Bob, emitindo novos certificados JSON."""
    simulation.reset()
    return simulation.to_public_state()


@app.post("/api/messages/prepare", response_model=PrepareMessageResponse)
def prepare_message(payload: PrepareMessageRequest) -> PrepareMessageResponse:
    """Executa o lado do remetente: valida certificado, calcula SHA-256, assina e cifra."""
    if payload.sender == payload.recipient:
        raise HTTPException(
            status_code=400,
            detail="O remetente e o destinatário devem ser usuários diferentes (Alice e Bob).",
        )

    sender = simulation.get_user(payload.sender)
    recipient = simulation.get_user(payload.recipient)

    try:
        return build_secure_packet(
            sender_name=sender.name,
            sender_private_key=sender.private_key,
            sender_certificate=sender.certificate,
            recipient_name=recipient.name,
            recipient_certificate=recipient.certificate,
            plaintext=payload.message,
            trusted_ca_public_key=simulation.ca.public_key,
            expected_issuer=simulation.ca.name,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/messages/tamper", response_model=TamperResponse)
def tamper_message(payload: TamperRequest) -> TamperResponse:
    """Aplica um ataque MitM simulado sobre o pacote em trânsito no canal inseguro."""
    try:
        return apply_tamper_attack(
            packet=payload.packet,
            attack_type=payload.attack_type,
            state=simulation,
            forged_message=payload.forged_message,
        )
    except (KeyError, ValueError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/messages/deliver", response_model=VerificationResult)
def deliver_message(payload: DeliverRequest) -> VerificationResult:
    """Submete o pacote ao pipeline de 5 etapas do destinatário e grava no log de auditoria."""
    try:
        recipient = simulation.get_user(payload.packet.recipient)
    except KeyError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    result = verify_and_decrypt_packet(
        packet=payload.packet,
        recipient_name=recipient.name,
        recipient_private_key=recipient.private_key,
        trusted_ca_public_key=simulation.ca.public_key,
        expected_issuer=simulation.ca.name,
    )

    simulation.record_delivery(
        result=result,
        message_hash_sha256=payload.packet.message_hash_sha256,
        attack_label=payload.attack_label,
    )
    return result


if STATIC_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")
