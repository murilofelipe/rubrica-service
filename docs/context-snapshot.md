# Context snapshot — rubrica-service

> Leia isto primeiro. Atualize no mesmo PR de quem mudar arquitetura.

## O que é
Serviço **público** de assinatura eletrônica avançada por evidências (MP 2.200-2/2001, art. 10, § 2º; **não é ICP-Brasil**).
Python 3.11 / FastAPI / Postgres próprio / reportlab + pypdf. Desenho original: `assinatura-service-desenho.md` (19/12/2026),
já com o nome final `rubrica-service` (`aud=rubrica-service`, `scope=rubrica`). Consumidor inicial: Orkaup (fitness-web #948).

## Estado atual (2026-12-19)
- **MVP implementado** na branch `claude/rubrica-mvp` (sem PR/merge ainda): rotas `/v1/envelopes` (criar, ler, PDF final,
  cancelar, excluir por `externalRef`), fluxo público `/s/{token}` (página, PDF, código por e-mail, aceite), evidências por
  signatário, página de evidências (reportlab) anexada (pypdf), callback com HMAC, cifra AES-GCM em repouso, migrations com checksum.
- Testes: pytest contra Postgres descartável (o conftest cria e apaga o próprio banco).
- **Não implantado.** Falta: linha no documento central do ecossistema, app e Postgres no Coolify, domínio público, variáveis,
  revisão jurídica do texto de aceite e da página de evidências, licença.

## Decisões
- Token de 32 bytes (`secrets.token_urlsafe`); só SHA-256 no banco. Código de 6 dígitos; só HMAC (chave = hash do token).
- 5 erros (código, nome ou CPF) bloqueiam o token; código vencido/ausente não conta como erro.
- Todas as assinaturas de um envelope se serializam por trava de linha no envelope (evita perder o "todos assinaram").
- IP: `X-Forwarded-For` só com `TRUST_PROXY=true`, entrada mais à direita.
- CSRF: POST público só JSON same-origin (Content-Type + Origin/Sec-Fetch-Site), CSP com nonce.
- Log de acesso do uvicorn desligado: o token está na URL.
- Validade do envelope em dias (`validadeDias`); `EXPIRADO` é derivado, nunca gravado.

## Regras inegociáveis
Ver `AGENTS.md` (repositório público sem segredo/dado pessoal; sem PDF/dado pessoal em log; cifra em repouso; JWT em `/v1`;
miolo sem framework; migration imutável; um processo; sem arquivo `LICENSE`).

## Como verificar
`make check` → `make test` → para rota nova, `make run-dev` e `curl`.
