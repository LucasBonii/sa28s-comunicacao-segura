"""Testes de ponta a ponta do protocolo completo e de todos os 9 ataques MitM."""

from __future__ import annotations

import pytest

from app.crypto.protocol import build_secure_packet, verify_and_decrypt_packet
from app.models import TamperAttackType
from app.simulation.state import SimulationState
from app.simulation.tamper import apply_tamper_attack


@pytest.fixture()
def sim_state() -> SimulationState:
    return SimulationState()


@pytest.mark.parametrize("sender_name,recipient_name", [("Alice", "Bob"), ("Bob", "Alice")])
def test_valid_bidirectional_flow(
    sim_state: SimulationState, sender_name: str, recipient_name: str
) -> None:
    sender = sim_state.get_user(sender_name)
    recipient = sim_state.get_user(recipient_name)
    plaintext = f"Mensagem confidencial de {sender_name} para {recipient_name} — SA28S!"

    prepared = build_secure_packet(
        sender_name=sender.name,
        sender_private_key=sender.private_key,
        sender_certificate=sender.certificate,
        recipient_name=recipient.name,
        recipient_certificate=recipient.certificate,
        plaintext=plaintext,
        trusted_ca_public_key=sim_state.ca.public_key,
        expected_issuer=sim_state.ca.name,
    )

    result = verify_and_decrypt_packet(
        packet=prepared.packet,
        recipient_name=recipient.name,
        recipient_private_key=recipient.private_key,
        trusted_ca_public_key=sim_state.ca.public_key,
        expected_issuer=sim_state.ca.name,
    )

    assert result.accepted is True
    assert result.decrypted_message == plaintext
    assert result.failed_step is None
    assert all(step.status == "passed" for step in result.steps)
    assert result.pillars.confidentiality == "confirmed"
    assert result.pillars.integrity == "confirmed"
    assert result.pillars.authenticity == "confirmed"


@pytest.mark.parametrize(
    "attack_type,expected_failed_step",
    [
        ("tamper_ciphertext", 3),
        ("tamper_hash", 4),
        ("tamper_encrypted_key", 2),
        ("tamper_signature", 5),
        ("tamper_certificate_data", 1),
        ("tamper_certificate_signature", 1),
        ("expired_certificate", 1),
        ("impostor_eve_valid_cert", 5),
        ("impostor_eve_fake_ca", 1),
    ],
)
def test_all_mitm_attacks_fail_at_exact_expected_step(
    sim_state: SimulationState,
    attack_type: TamperAttackType,
    expected_failed_step: int,
) -> None:
    alice = sim_state.get_user("Alice")
    bob = sim_state.get_user("Bob")

    prepared = build_secure_packet(
        sender_name=alice.name,
        sender_private_key=alice.private_key,
        sender_certificate=alice.certificate,
        recipient_name=bob.name,
        recipient_certificate=bob.certificate,
        plaintext="Dados sigilosos de teste",
        trusted_ca_public_key=sim_state.ca.public_key,
        expected_issuer=sim_state.ca.name,
    )

    tamper_res = apply_tamper_attack(
        packet=prepared.packet,
        attack_type=attack_type,
        state=sim_state,
    )
    assert tamper_res.expected_failure_step == expected_failed_step

    result = verify_and_decrypt_packet(
        packet=tamper_res.tampered_packet,
        recipient_name=bob.name,
        recipient_private_key=bob.private_key,
        trusted_ca_public_key=sim_state.ca.public_key,
        expected_issuer=sim_state.ca.name,
    )

    assert result.accepted is False
    assert result.decrypted_message is None
    assert result.failed_step == expected_failed_step
    assert result.steps[expected_failed_step - 1].status == "failed"
