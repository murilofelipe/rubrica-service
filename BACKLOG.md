# BACKLOG — rubrica-service

## Épico 1 — MVP

### Story 1.1: MVP de assinatura por evidências [ENTREGUE na branch claude/rubrica-mvp]
- **Descrição:** envelopes, fluxo público com código por e-mail, evidências, PDF final, callback, LGPD, cifra em repouso.
- **Complexidade:** Alta | **Peso:** 13
- **Tarefas:**
  - [x] Migrations com runner e checksum; Postgres próprio
  - [x] Rotas `/v1` com JWT de serviço e isolamento por cliente
  - [x] Rotas públicas `/s/{token}` com bloqueio, rate limit, CSRF e CSP
  - [x] Página de evidências e hash do PDF final; callback HMAC
  - [x] Exclusão por `externalRef`; testes; Dockerfile; docs

## Épico 2 — Para ir ao ar

### Story 2.1: Implantação alpha
- **Questões em Aberto:** domínio público da página (dono); licença (dono).
- **Tarefas:**
  - [ ] Linha e contrato no documento central do ecossistema
  - [ ] App e Postgres no Coolify; variáveis do `.env.example`; `TRUST_PROXY=true`; desligar log de acesso do proxy em `/s/*`
  - [ ] Par de chaves do `fitness-api` e segredo de callback
  - [ ] Validar o build da imagem (`make ci`; o daemon Docker não estava disponível na sessão do MVP)

### Story 2.2: Revisão jurídica
- **Tarefas:**
  - [ ] Advogada revisa `ACCEPT_TEXT` e a página de evidências (subir `ACCEPT_TEXT_VERSION` se mudar)

## Épico 3 — Depois do MVP

- [ ] Reenvio do callback com fila/backoff (hoje uma tentativa; o cliente consulta o envelope)
- [ ] Rotação da `PDF_ENCRYPTION_KEY` (chave versionada + recifra)
- [ ] Rate limit compartilhado se houver mais de um processo
- [ ] Lembrete ao signatário pendente; envio do link pelo próprio serviço (hoje o cliente entrega o link)
- [ ] Retenção automática (hoje a exclusão é por chamada do cliente)
- [ ] Teto de tamanho/páginas de PDF configurável por variável; varredura do PDF recebido
- [ ] Atualizar a lista de dependências fixadas (as versões vieram do `ocr-service`)
