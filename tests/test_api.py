"""Testes de integração dos endpoints REST do FastAPI."""

from __future__ import annotations

from fastapi.testclient import TestClient

from app.main import app

client = TestClient(app)


def test_index_and_state_endpoints() -> None:
    index_res = client.get("/")
    assert index_res.status_code == 200
    assert "Sistema de Comunicação Segura" in index_res.text

    state_res = client.get("/api/state")
    assert state_res.status_code == 200
    body = state_res.json()
    assert body["ca"]["name"] == "AC-UTFPR-SA28S"
    assert "Alice" in body["users"]
    assert "Bob" in body["users"]


def test_prepare_tamper_deliver_and_audit_flow() -> None:
    reset_res = client.post("/api/pki/reset")
    assert reset_res.status_code == 200

    # 1. Prepara mensagem válida Alice -> Bob
    prep = client.post(
        "/api/messages/prepare",
        json={
            "sender": "Alice",
            "recipient": "Bob",
            "message": "Teste de integração FastAPI",
        },
    )
    assert prep.status_code == 200
    packet = prep.json()["packet"]

    # 2. Aplica ataque ao hash
    tamper = client.post(
        "/api/messages/tamper",
        json={"packet": packet, "attack_type": "tamper_hash"},
    )
    assert tamper.status_code == 200
    tampered_packet = tamper.json()["tampered_packet"]

    # 3. Entrega pacote adulterado -> deve rejeitar na Etapa 4
    deliver_fail = client.post(
        "/api/messages/deliver",
        json={"packet": tampered_packet, "attack_label": "Adulteração Hash"},
    )
    assert deliver_fail.status_code == 200
    fail_body = deliver_fail.json()
    assert fail_body["accepted"] is False
    assert fail_body["failed_step"] == 4

    # 4. Entrega pacote original -> deve aceitar nas 5 etapas
    deliver_ok = client.post(
        "/api/messages/deliver",
        json={"packet": packet},
    )
    assert deliver_ok.status_code == 200
    ok_body = deliver_ok.json()
    assert ok_body["accepted"] is True
    assert ok_body["decrypted_message"] == "Teste de integração FastAPI"

    # 5. Verifica histórico de auditoria e caixa de entrada de Bob
    state = client.get("/api/state").json()
    assert len(state["audit_log"]) == 2
    assert len(state["users"]["Bob"]["inbox"]) == 1
    assert state["users"]["Bob"]["inbox"][0]["plaintext"] == "Teste de integração FastAPI"


def test_reject_same_sender_and_recipient() -> None:
    res = client.post(
        "/api/messages/prepare",
        json={"sender": "Alice", "recipient": "Alice", "message": "Teste inválido"},
    )
    assert res.status_code == 400
