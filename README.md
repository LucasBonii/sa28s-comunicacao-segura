# Trabalho Prático 2 — Sistema de Comunicação Segura entre Usuários

**Disciplina:** SA28S — Segurança e Auditoria em Sistemas  
**Instituição:** Universidade Tecnológica Federal do Paraná (UTFPR — Campus Dois Vizinhos)  
**Professor:** Erinaldo Pereira  

Aplicação web interativa em **Python (FastAPI + `cryptography`)** que simula a troca segura de mensagens bidirecional entre **Alice** e **Bob**, com **Mini-PKI (AC Raiz + Certificados JSON)** e **Simulador de Ataques MitM (Mallory/Eve)**.

---

## Requisitos Criptográficos Implementados

| Conceito do Enunciado | Implementação Técnica | Arquivo no Projeto |
| :--- | :--- | :--- |
| **Hash (Integridade)** | `SHA-256` com comparação em tempo constante (`hmac.compare_digest`) | [`app/crypto/hashing.py`](app/crypto/hashing.py) |
| **Criptografia Simétrica** | `AES-256-GCM` com chave efêmera de 256 bits e nonce de 96 bits por mensagem | [`app/crypto/symmetric.py`](app/crypto/symmetric.py) |
| **Criptografia Assimétrica** | `RSA-2048` com padding `OAEP (MGF1-SHA256)` para troca segura da chave AES | [`app/crypto/asymmetric.py`](app/crypto/asymmetric.py) |
| **Assinatura Digital** | `RSA-2048` com padding `PSS (MGF1-SHA256)` garantindo autenticidade e não-repúdio | [`app/crypto/asymmetric.py`](app/crypto/asymmetric.py) |
| **Certificado Digital (JSON)** | Mini-PKI com AC Raiz (`AC-UTFPR-SA28S`) emitindo e validando certificados JSON canônicos | [`app/crypto/certificates.py`](app/crypto/certificates.py) |
| **Orquestração do Protocolo** | Envelope digital no envio + pipeline estruturado de 5 etapas na recepção | [`app/crypto/protocol.py`](app/crypto/protocol.py) |
| **Simulador de Ataques MitM** | 9 cenários de adulteração/impostor + edição manual do JSON em trânsito | [`app/simulation/tamper.py`](app/simulation/tamper.py) |

---

## Como Executar

### Opção 1 — Início Rápido (Windows)
Dê um duplo clique em **`iniciar.bat`** (ou execute `.\iniciar.bat` no terminal). Ele ativa o ambiente virtual, instala as dependências se necessário, abre o navegador e sobe o servidor automaticamente em `http://127.0.0.1:8000`.

### Opção 2 — Manual (PowerShell / Terminal)
```powershell
python -m venv .venv
.\.venv\Scripts\activate
pip install -r requirements.txt
uvicorn app.main:app --reload
```
Acesse no navegador: **http://127.0.0.1:8000**  
Documentação automática da API (Swagger): **http://127.0.0.1:8000/docs**

### Executar Testes Automatizados
```powershell
.\.venv\Scripts\python.exe -m pytest -v
```

---

## Roteiro para Gravação do Vídeo

O roteiro completo de apresentação (com falas sugeridas, ordem exata de cliques na interface e mapeamento dos arquivos Python para mostrar no editor) está pronto para impressão/leitura no arquivo **`Roteiro_Apresentacao_TP2_SA28S.pdf`** na raiz do projeto.
