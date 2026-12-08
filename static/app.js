/**
 * SA28S — Console de Comunicação Segura (Alice ↔ Bob)
 * Orquestração das views: Transmissão, Certificados e AC, e Auditoria.
 */

const state = {
  system: null,
  activeView: "console",
  sender: "Alice",
  recipient: "Bob",
  originalPacket: null,
  currentPacket: null,
  activeAttack: null,
  activeAttackLabel: null,
  activePkiTab: "Alice",
  channelTab: "fields",
};

const $ = (id) => document.getElementById(id);

function showToast(message) {
  const el = $("toast");
  el.textContent = message;
  el.classList.remove("hidden");
  clearTimeout(showToast._timer);
  showToast._timer = setTimeout(() => el.classList.add("hidden"), 2800);
}

async function apiRequest(url, options = {}) {
  const response = await fetch(url, {
    headers: { "Content-Type": "application/json" },
    ...options,
  });
  if (!response.ok) {
    let detail = `Erro HTTP ${response.status}`;
    try {
      const errData = await response.json();
      detail = errData.detail || detail;
    } catch (_) {
      // ignora erro de parse
    }
    throw new Error(detail);
  }
  return response.json();
}

function truncateMiddle(value, head = 44, tail = 18) {
  if (!value || value.length <= head + tail + 3) return value || "—";
  return `${value.slice(0, head)}...${value.slice(-tail)}`;
}

function formatTime(isoString) {
  try {
    return new Date(isoString).toLocaleTimeString("pt-BR");
  } catch (_) {
    return isoString;
  }
}

function escapeHtml(text) {
  const div = document.createElement("div");
  div.textContent = text ?? "";
  return div.innerHTML;
}

/* ============================================================
 * Navegação Principal entre Workspaces
 * ============================================================ */
function switchView(viewName) {
  state.activeView = viewName;
  document.querySelectorAll(".nav-tab").forEach((tab) => {
    const isActive = tab.dataset.view === viewName;
    tab.classList.toggle("active", isActive);
    if (isActive) tab.setAttribute("aria-current", "page");
    else tab.removeAttribute("aria-current");
  });

  $("viewConsole").classList.toggle("hidden", viewName !== "console");
  $("viewPki").classList.toggle("hidden", viewName !== "pki");
  $("viewAudit").classList.toggle("hidden", viewName !== "audit");

  if (viewName === "pki") {
    renderPkiInspector();
  }
}

/* ============================================================
 * Estado da Mini-PKI, Auditoria e Caixas de Entrada
 * ============================================================ */
async function refreshSystemState() {
  state.system = await apiRequest("/api/state");
  renderSystemState();
}

function renderSystemState() {
  if (!state.system) return;
  $("caNameLabel").textContent = state.system.ca.name;
  $("pkiCaName").textContent = state.system.ca.name;
  $("pkiAliceSerial").textContent = state.system.users.Alice.certificate.serial_number;
  $("pkiBobSerial").textContent = state.system.users.Bob.certificate.serial_number;

  updateDirectionUI();
  renderAuditTable();
  renderInboxes();
  renderPkiInspector();
}

function updateDirectionUI() {
  const currentKey = `${state.sender}:${state.recipient}`;
  document.querySelectorAll(".seg-btn").forEach((btn) => {
    btn.classList.toggle("active", btn.dataset.dir === currentKey);
  });

  $("recipientNameTitle").textContent = state.recipient;
  $("deliverRecipientName").textContent = state.recipient;

  if (state.system) {
    const sUser = state.system.users[state.sender];
    const rUser = state.system.users[state.recipient];
    $("senderCertSerial").textContent = sUser ? sUser.certificate.serial_number : "—";
    $("recipientCertSerial").textContent = rUser ? rUser.certificate.serial_number : "—";
  }
}

function renderAuditTable() {
  const log = state.system?.audit_log || [];
  $("auditCount").textContent = String(log.length);
  $("navAuditCount").textContent = `(${log.length})`;
  const tbody = $("auditTableBody");

  if (log.length === 0) {
    tbody.innerHTML = `<tr><td colspan="6" class="table-empty">Nenhuma entrega registrada até o momento.</td></tr>`;
    return;
  }

  tbody.innerHTML = log
    .map(
      (entry) => `
      <tr>
        <td class="mono">${escapeHtml(formatTime(entry.timestamp))}</td>
        <td class="mono">${escapeHtml(entry.packet_id)}</td>
        <td><strong>${escapeHtml(entry.sender)} → ${escapeHtml(entry.recipient)}</strong></td>
        <td>${escapeHtml(entry.attack_label)}</td>
        <td>
          <span class="status-text ${entry.accepted ? "status-ok" : "status-danger"}">
            ${entry.accepted ? "Aceita · 5/5" : `Bloqueada · Etapa ${entry.failed_step}`}
          </span>
        </td>
        <td>${escapeHtml(entry.summary)}</td>
      </tr>
    `
    )
    .join("");
}

function renderInboxes() {
  const aliceMsgs = state.system?.users?.Alice?.inbox || [];
  const bobMsgs = state.system?.users?.Bob?.inbox || [];

  $("aliceInboxCount").textContent = `${aliceMsgs.length} ${aliceMsgs.length === 1 ? "mensagem" : "mensagens"}`;
  $("bobInboxCount").textContent = `${bobMsgs.length} ${bobMsgs.length === 1 ? "mensagem" : "mensagens"}`;

  const renderRows = (msgs, owner) => {
    if (msgs.length === 0) {
      return `<p class="empty-inline">Nenhuma mensagem verificada recebida por ${owner}.</p>`;
    }
    return msgs
      .map(
        (m) => `
        <div class="inbox-row">
          <div class="inbox-row-head">
            <span>De <strong>${escapeHtml(m.sender)}</strong> · <span class="mono">${escapeHtml(m.packet_id)}</span></span>
            <span class="mono">${escapeHtml(formatTime(m.verified_at))}</span>
          </div>
          <p class="inbox-row-text">${escapeHtml(m.plaintext)}</p>
        </div>
      `
      )
      .join("");
  };

  $("aliceInboxList").innerHTML = renderRows(aliceMsgs, "Alice");
  $("bobInboxList").innerHTML = renderRows(bobMsgs, "Bob");
}

/* ============================================================
 * Remetente: Cifrar, Assinar e Empacotar
 * ============================================================ */
async function prepareMessage({ autoDeliver = false } = {}) {
  const message = $("messageInput").value.trim();
  if (!message) {
    showToast("Digite uma mensagem antes de enviar.");
    return null;
  }

  $("btnSend").disabled = true;
  try {
    const data = await apiRequest("/api/messages/prepare", {
      method: "POST",
      body: JSON.stringify({
        sender: state.sender,
        recipient: state.recipient,
        message,
      }),
    });

    state.originalPacket = structuredClone(data.packet);
    state.currentPacket = structuredClone(data.packet);
    state.activeAttack = null;
    state.activeAttackLabel = null;

    renderSenderSummary(data.sender_summary, data.sender_steps);
    renderChannelPacket();
    resetRecipientPanel();

    if (autoDeliver || !$("interceptToggle").checked) {
      await deliverCurrentPacket();
    } else {
      showToast(`Pacote ${data.packet.packet_id} pausado no canal inseguro.`);
    }
    return data;
  } catch (err) {
    showToast(`Erro ao preparar mensagem: ${err.message}`);
    return null;
  } finally {
    $("btnSend").disabled = false;
  }
}

function renderSenderSummary(summary, steps) {
  $("senderSummarySection").classList.remove("hidden");
  $("summaryAesKey").textContent = summary.aes_key_hex;
  $("summaryNonce").textContent = summary.nonce_hex;
  $("summaryHash").textContent = summary.message_hash_sha256;

  $("senderStepsList").innerHTML = steps
    .map(
      (st) => `
      <li>
        <strong>${escapeHtml(st.name)}</strong>
        <span class="mono-sub">(${escapeHtml(st.source_file)})</span><br />
        <span>${escapeHtml(st.message)}</span>
      </li>
    `
    )
    .join("");
}

/* ============================================================
 * Canal Inseguro e Simulador MitM
 * ============================================================ */
function renderChannelPacket() {
  const pkt = state.currentPacket;
  if (!pkt) {
    $("channelEmpty").classList.remove("hidden");
    $("channelActive").classList.add("hidden");
    $("channelSubtabs").classList.add("hidden");
    $("packetIdBadge").textContent = "";
    $("packetStatusText").textContent = "Aguardando envio";
    $("packetStatusText").className = "status-text status-neutral";
    return;
  }

  $("channelEmpty").classList.add("hidden");
  $("channelActive").classList.remove("hidden");
  $("channelSubtabs").classList.remove("hidden");
  $("packetIdBadge").textContent = pkt.packet_id;
  $("deliverRecipientName").textContent = pkt.recipient;

  $("pktCiphertext").textContent = truncateMiddle(pkt.ciphertext_b64, 46, 20);
  $("pktEncryptedKey").textContent = truncateMiddle(pkt.encrypted_aes_key_b64, 46, 20);
  $("pktHash").textContent = pkt.message_hash_sha256;
  $("pktSignature").textContent = truncateMiddle(pkt.digital_signature_b64, 46, 20);
  $("pktCertTag").textContent = `${pkt.sender_certificate.issuer}`;
  $("pktCertSummary").textContent =
    `${pkt.sender_certificate.serial_number} · titular: ${pkt.sender_certificate.subject} · validade: ${pkt.sender_certificate.expires_at.slice(0, 10)}`;

  $("packetJsonEditor").value = JSON.stringify(pkt, null, 2);
  $("jsonEditorError").classList.add("hidden");

  document.querySelectorAll(".envelope-table tbody tr").forEach((row) => {
    const field = row.dataset.field;
    const origVal = JSON.stringify(state.originalPacket?.[field]);
    const currVal = JSON.stringify(pkt[field]);
    row.classList.toggle("tampered", origVal !== currVal);
  });

  document.querySelectorAll(".attack-cell").forEach((btn) => {
    const isActive = btn.dataset.attack === state.activeAttack?.attack_type;
    btn.classList.toggle("active", isActive);
    const cue = btn.querySelector(".attack-cue");
    if (cue) cue.textContent = isActive ? "Ativo" : "Aplicar →";
  });

  if (state.activeAttack) {
    $("packetStatusText").textContent = "Adulterado em trânsito";
    $("packetStatusText").className = "status-text status-warn";
    $("tamperBanner").classList.remove("hidden");
    $("tamperBannerTitle").textContent = state.activeAttack.attack_title;
    $("tamperBannerDesc").textContent = state.activeAttack.attack_description;
  } else if (state.activeAttackLabel) {
    $("packetStatusText").textContent = "JSON editado manualmente";
    $("packetStatusText").className = "status-text status-warn";
    $("tamperBanner").classList.remove("hidden");
    $("tamperBannerTitle").textContent = "Pacote modificado manualmente";
    $("tamperBannerDesc").textContent = "Alteração direta no editor JSON bruto.";
  } else {
    $("packetStatusText").textContent = "Íntegro em trânsito";
    $("packetStatusText").className = "status-text status-info";
    $("tamperBanner").classList.add("hidden");
  }
}

async function applyAttack(attackType) {
  if (!state.originalPacket) {
    showToast("Envie uma mensagem primeiro para simular um ataque.");
    return null;
  }

  try {
    const res = await apiRequest("/api/messages/tamper", {
      method: "POST",
      body: JSON.stringify({
        packet: state.originalPacket,
        attack_type: attackType,
      }),
    });

    state.currentPacket = res.tampered_packet;
    state.activeAttack = res;
    state.activeAttackLabel = res.attack_title;
    renderChannelPacket();
    showToast(`Ataque aplicado: ${res.attack_title}`);
    return res;
  } catch (err) {
    showToast(`Erro ao simular ataque: ${err.message}`);
    return null;
  }
}

function restoreOriginalPacket() {
  if (!state.originalPacket) return;
  state.currentPacket = structuredClone(state.originalPacket);
  state.activeAttack = null;
  state.activeAttackLabel = null;
  renderChannelPacket();
  showToast("Pacote original restaurado.");
}

/* ============================================================
 * Destinatário: Pipeline de Verificação em 5 Etapas
 * ============================================================ */
function resetRecipientPanel() {
  $("recipientEmpty").classList.remove("hidden");
  $("recipientResult").classList.add("hidden");
  $("verdictStatusText").textContent = "Aguardando entrega";
  $("verdictStatusText").className = "status-text status-neutral";
}

async function deliverCurrentPacket() {
  if (!state.currentPacket) {
    showToast("Nenhum pacote disponível para entrega.");
    return null;
  }

  if (state.channelTab === "json") {
    try {
      const parsed = JSON.parse($("packetJsonEditor").value);
      const origStr = JSON.stringify(state.originalPacket);
      const currStr = JSON.stringify(parsed);
      state.currentPacket = parsed;
      if (origStr !== currStr && !state.activeAttack) {
        state.activeAttackLabel = "Edição manual no JSON";
      }
      $("jsonEditorError").classList.add("hidden");
    } catch (err) {
      $("jsonEditorError").textContent = `JSON inválido: ${err.message}`;
      $("jsonEditorError").classList.remove("hidden");
      showToast("Corrija a sintaxe JSON antes de entregar.");
      return null;
    }
  }

  $("btnDeliver").disabled = true;
  try {
    const result = await apiRequest("/api/messages/deliver", {
      method: "POST",
      body: JSON.stringify({
        packet: state.currentPacket,
        attack_label: state.activeAttackLabel,
      }),
    });

    renderVerificationResult(result);
    await refreshSystemState();
    return result;
  } catch (err) {
    showToast(`Erro ao entregar pacote: ${err.message}`);
    return null;
  } finally {
    $("btnDeliver").disabled = false;
  }
}

function renderVerificationResult(result) {
  $("recipientEmpty").classList.add("hidden");
  $("recipientResult").classList.remove("hidden");
  $("recipientNameTitle").textContent = result.recipient;

  const strip = $("verdictStrip");
  strip.classList.remove("ok", "fail");
  strip.classList.add(result.accepted ? "ok" : "fail");

  $("verdictPacketId").textContent = result.packet_id;

  if (result.accepted) {
    $("verdictStatusText").textContent = "Aceita · 5/5 etapas";
    $("verdictStatusText").className = "status-text status-ok";
    $("verdictTitle").textContent = "Mensagem autêntica, íntegra e segura";
    $("verdictSubtitle").textContent =
      `Todas as 5 etapas criptográficas foram validadas por ${result.recipient}.`;
    $("decryptedBox").classList.remove("hidden");
    $("decryptedMessageText").textContent = result.decrypted_message;
  } else {
    $("verdictStatusText").textContent = `Rejeitada · Etapa ${result.failed_step}`;
    $("verdictStatusText").className = "status-text status-danger";
    $("verdictTitle").textContent = "Pacote rejeitado — violação de segurança detectada";
    $("verdictSubtitle").textContent = result.error_summary || "Falha na verificação.";
    $("decryptedBox").classList.add("hidden");
  }

  const labelMap = {
    confirmed: "Confirmada",
    compromised: "Comprometida",
    not_verified: "Não verificada",
  };
  const setPillar = (id, status) => {
    const el = $(id);
    el.className = `pillar-col ${status}`;
    el.querySelector("dd").textContent = labelMap[status] || status;
  };
  setPillar("pillarConfidentiality", result.pillars.confidentiality);
  setPillar("pillarIntegrity", result.pillars.integrity);
  setPillar("pillarAuthenticity", result.pillars.authenticity);

  const codeLabel = {
    passed: "OK",
    failed: "FALHA",
    skipped: "ABORT",
  };

  $("pipelineList").innerHTML = result.steps
    .map((st) => {
      const num = String(st.step_number).padStart(2, "0");
      const detailsHtml = renderStepDetails(st);
      return `
        <li class="check-row ${st.status}">
          <span class="check-code ${st.status}">${num} · ${codeLabel[st.status] || "SKIP"}</span>
          <div class="check-body">
            <strong>${escapeHtml(st.name)}</strong>
            <p>${escapeHtml(st.message)}</p>
            ${detailsHtml}
          </div>
          <span class="check-file">${escapeHtml(st.source_file)}</span>
        </li>
      `;
    })
    .join("");
}

function renderStepDetails(step) {
  const d = step.details || {};
  if (d.expected_hash && d.computed_hash) {
    return `
      <div class="check-details">
        <div>Recebido:  ${escapeHtml(d.expected_hash)}</div>
        <div>Calculado: ${escapeHtml(d.computed_hash)}</div>
      </div>
    `;
  }
  if (d.recovered_aes_key_hex) {
    return `
      <div class="check-details">
        Chave AES-256 recuperada: ${escapeHtml(truncateMiddle(d.recovered_aes_key_hex, 28, 16))}
      </div>
    `;
  }
  if (d.checks) {
    const checkLabels = [
      ["issuer_matches", "Emissor AC"],
      ["ca_signature_valid", "Assinatura AC"],
      ["within_validity_period", "Validade"],
      ["subject_matches", "Titular"],
      ["public_key_valid", "Chave PEM"],
    ];
    const items = checkLabels
      .map(([k, lbl]) => `${d.checks[k] ? "[OK]" : "[ERRO]"} ${lbl}`)
      .join("   ");
    return `<div class="check-details">${escapeHtml(items)}</div>`;
  }
  return "";
}

/* ============================================================
 * View 2: Inspetor da Mini-PKI e Certificados JSON
 * ============================================================ */
function renderPkiInspector() {
  if (!state.system) return;
  const tab = state.activePkiTab;

  document.querySelectorAll(".entity-item").forEach((btn) => {
    btn.classList.toggle("active", btn.dataset.pkiTab === tab);
  });

  const metaGrid = $("pkiMetaGrid");
  if (tab === "CA") {
    const ca = state.system.ca;
    $("pkiInspectorTitle").textContent = `Autoridade Certificadora — ${ca.name}`;
    $("pkiInspectorSub").textContent =
      "Chave pública raiz utilizada por Alice e Bob para validar certificados emitidos.";
    $("pkiFileLabel").textContent = "ac_raiz_sa28s.json";

    metaGrid.innerHTML = `
      <div class="pki-meta-cell"><dt>Autoridade</dt><dd>${escapeHtml(ca.name)}</dd></div>
      <div class="pki-meta-cell"><dt>Certificados emitidos</dt><dd>${ca.issued_count}</dd></div>
      <div class="pki-meta-cell"><dt>Fingerprint SHA-256</dt><dd>${escapeHtml(ca.key_fingerprint)}</dd></div>
    `;
    $("pkiJsonViewer").textContent = JSON.stringify(
      {
        authority_name: ca.name,
        key_fingerprint_sha256: ca.key_fingerprint,
        public_key_pem: ca.public_key_pem,
      },
      null,
      2
    );
    return;
  }

  const user = state.system.users[tab];
  if (!user) return;
  const cert = user.certificate;

  $("pkiInspectorTitle").textContent = `Certificado digital — ${user.name}`;
  $("pkiInspectorSub").textContent =
    "Documento JSON canônico assinado pela AC Raiz vinculando a identidade à chave pública RSA-2048.";
  $("pkiFileLabel").textContent = `certificado_${user.name.toLowerCase()}.json`;

  metaGrid.innerHTML = `
    <div class="pki-meta-cell"><dt>Titular</dt><dd>${escapeHtml(cert.subject)}</dd></div>
    <div class="pki-meta-cell"><dt>Número de série</dt><dd>${escapeHtml(cert.serial_number)}</dd></div>
    <div class="pki-meta-cell"><dt>Emissor</dt><dd>${escapeHtml(cert.issuer)}</dd></div>
    <div class="pki-meta-cell"><dt>Algoritmo</dt><dd>${escapeHtml(cert.algorithm)}</dd></div>
    <div class="pki-meta-cell"><dt>Validade até</dt><dd>${escapeHtml(cert.expires_at.slice(0, 10))}</dd></div>
    <div class="pki-meta-cell"><dt>Fingerprint SHA-256</dt><dd>${escapeHtml(user.key_fingerprint)}</dd></div>
  `;
  $("pkiJsonViewer").textContent = JSON.stringify(cert, null, 2);
}

/* ============================================================
 * Eventos e Inicialização
 * ============================================================ */
function bindEvents() {
  document.querySelectorAll(".nav-tab").forEach((tab) => {
    tab.addEventListener("click", () => switchView(tab.dataset.view));
  });

  document.querySelectorAll(".seg-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      const [sender, recipient] = btn.dataset.dir.split(":");
      state.sender = sender;
      state.recipient = recipient;
      updateDirectionUI();
    });
  });

  document.querySelectorAll("[data-preset]").forEach((btn) => {
    btn.addEventListener("click", () => {
      $("messageInput").value = btn.dataset.preset;
    });
  });

  $("btnSend").addEventListener("click", () => prepareMessage());
  $("btnDeliver").addEventListener("click", () => deliverCurrentPacket());
  $("btnRestorePacket").addEventListener("click", restoreOriginalPacket);
  $("btnRestoreSmall").addEventListener("click", restoreOriginalPacket);

  document.querySelectorAll(".attack-cell").forEach((btn) => {
    btn.addEventListener("click", () => applyAttack(btn.dataset.attack));
  });

  document.querySelectorAll("[data-channel-tab]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const tab = btn.dataset.channelTab;
      state.channelTab = tab;
      document.querySelectorAll("[data-channel-tab]").forEach((b) => {
        b.classList.toggle("active", b.dataset.channelTab === tab);
      });
      $("channelFieldsView").classList.toggle("hidden", tab !== "fields");
      $("channelJsonView").classList.toggle("hidden", tab !== "json");
      if (tab === "json" && state.currentPacket) {
        $("packetJsonEditor").value = JSON.stringify(state.currentPacket, null, 2);
      }
    });
  });

  document.querySelectorAll(".entity-item").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.activePkiTab = btn.dataset.pkiTab;
      renderPkiInspector();
    });
  });

  $("btnCopyPkiJson").addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText($("pkiJsonViewer").textContent);
      showToast("JSON copiado para a área de transferência.");
    } catch (_) {
      showToast("Não foi possível copiar automaticamente.");
    }
  });

  $("btnDownloadPkiJson").addEventListener("click", () => {
    const content = $("pkiJsonViewer").textContent;
    const filename = $("pkiFileLabel").textContent || "certificado.json";
    const blob = new Blob([content], { type: "application/json;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = filename;
    link.click();
    URL.revokeObjectURL(url);
    showToast(`Arquivo ${filename} baixado.`);
  });

  $("btnResetPki").addEventListener("click", async () => {
    $("btnResetPki").disabled = true;
    try {
      state.system = await apiRequest("/api/pki/reset", { method: "POST" });
      state.originalPacket = null;
      state.currentPacket = null;
      state.activeAttack = null;
      state.activeAttackLabel = null;
      $("senderSummarySection").classList.add("hidden");
      renderSystemState();
      renderChannelPacket();
      resetRecipientPanel();
      showToast("Novas chaves RSA-2048 e certificados JSON emitidos.");
    } catch (err) {
      showToast(`Erro ao regenerar chaves: ${err.message}`);
    } finally {
      $("btnResetPki").disabled = false;
    }
  });
}

async function bootstrap() {
  bindEvents();
  try {
    await refreshSystemState();
  } catch (err) {
    showToast(`Falha ao conectar ao backend: ${err.message}`);
  }
}

bootstrap();
