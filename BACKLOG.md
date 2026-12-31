# BACKLOG — rubrica-service

## Épico 1 — MVP

### Story 1.1: MVP de assinatura por evidências [ENTREGUE na branch claude/rubrica-mvp]
- **Descrição:** envelopes, fluxo público com código por e-mail, evidências, PDF final, callback, LGPD, cifra em repouso.
- **Complexidade:** Alta | **Peso:** 13
- **Tarefas:**
  - [x] Migrations com runner e checksum; Postgres próprio
  - [x] Rotas `/v1` com JWT de serviço e isolamento por cliente
  - [x] Fluxo de assinatura com bloqueio e rate limit (no MVP público em `/s/{token}`; hoje interno, ver Story 1.2)
  - [x] Página de evidências e hash do PDF final; callback HMAC
  - [x] Exclusão por `externalRef`; testes; Dockerfile; docs

### Story 1.2: Assinatura só interna, operada pelo integrador [ENTREGUE na branch claude/rubrica-mvp] (issue #1)
- **Descrição:** remove `/s/{token}` e a página; rotas `/v1/assinaturas/{token}` com evidência de rede repassada pelo integrador.
- **Não-Objetivos:** o serviço não valida que o IP informado é o real (confia no integrador autenticado, que é gravado como `atestadoPor`).
- **Tarefas:**
  - [x] `GET /v1/assinaturas/{token}` (+ `/pdf`), `POST .../codigo`, `POST .../aceite` com `evidencia`
  - [x] Token só do cliente que criou o envelope; `POST /v1/envelopes` devolve o `token`
  - [x] Fora `PUBLIC_BASE_URL`, `TRUST_PROXY`, CSRF/CSP, página HTML

### Story 1.3: Histórico imutável de eventos, encadeado por hash [ENTREGUE na branch claude/rubrica-mvp] (issue #2)
- **Descrição:** `envelope_eventos` append-only (trigger), hash encadeado, eventos na transação da ação, crypto-shredding LGPD, rota `/historico`, resumo na página de evidências.
- **Não-Objetivos:** âncora externa da cadeia (carimbo de tempo, blockchain): quem controla o banco pode refazer a cadeia.
- **Tarefas:**
  - [x] Migration 0003, trigger, chave por envelope, `GET /v1/envelopes/{id}/historico`
  - [x] Testes: cadeia íntegra, UPDATE/DELETE recusados, adulteração detectada, LGPD sem reescrever linha

### Story 1.4: Licença MIT e conformidade legal [ENTREGUE na branch claude/rubrica-mvp] (issue #3)
- **Descrição:** `LICENSE` MIT; `docs/conformidade.md` (base legal, LGPD, retenção, exclusão, normas MS e Anastácio pesquisadas com fonte).
- **Não-Objetivos:** parecer jurídico; revisar o conteúdo do contrato (do integrador).
- **Tarefas:**
  - [x] LICENSE e README sem "licença a definir"
  - [x] docs/conformidade.md
  - [ ] Advogada revisa texto de aceite, página de evidências e conformidade.md (ver Story 2.2)

### Story 1.5: Cópia assinada por e-mail aos signatários [ENTREGUE na branch claude/project-thread-kw1gpp]
- **Descrição:** concluído o envelope, cada signatário recebe a confirmação com o PDF final anexo.
- **Tarefas:**
  - [x] `send_signed` no provedor de e-mail, com anexo e `idempotency_key`
  - [x] Envio em segundo plano com três tentativas; a assinatura não depende do e-mail

## Épico 2 — Para ir ao ar

### Story 2.1: Implantação alpha
- **Questões em Aberto:** nenhuma (licença decidida: MIT).
- **Tarefas:**
  - [ ] Linha e contrato no documento central do ecossistema
  - [ ] App e Postgres no Coolify; variáveis do `.env.example`; desligar log de acesso do proxy em `/v1/assinaturas/*`
  - [ ] Par de chaves do `fitness-api` e segredo de callback
  - [ ] Validar o build da imagem (`make ci`; o daemon Docker não estava disponível na sessão do MVP)

### Story 2.2: Revisão jurídica
- **Tarefas:**
  - [ ] Advogada revisa `ACCEPT_TEXT` e a página de evidências (subir `ACCEPT_TEXT_VERSION` se mudar)

## Épico 3 — Depois do MVP

- [ ] Fila durável para reenvio da cópia assinada (hoje três tentativas em memória; um reinício as perde)
- [ ] Reenvio do callback com fila/backoff (hoje uma tentativa; o cliente consulta o envelope)
- [ ] Rotação da `PDF_ENCRYPTION_KEY` (chave versionada + recifra)
- [ ] Rate limit compartilhado se houver mais de um processo
- [ ] Lembrete ao signatário pendente; envio do link pelo próprio serviço (hoje o cliente entrega o link)
- [ ] Âncora externa do hash do histórico (carimbo de tempo de terceiro) e política de retenção dos backups com a chave do envelope
- [ ] Retenção automática (hoje a exclusão é por chamada do cliente)
- [ ] Teto de tamanho/páginas de PDF configurável por variável; varredura do PDF recebido
- [ ] Atualizar a lista de dependências fixadas (as versões vieram do `ocr-service`)
