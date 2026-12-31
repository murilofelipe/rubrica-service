# Context snapshot — rubrica-service

> Leia isto primeiro. Atualize no mesmo PR de quem mudar arquitetura.

## O que é
Serviço **público** de assinatura eletrônica avançada por evidências (MP 2.200-2/2001, art. 10, § 2º; **não é ICP-Brasil**).
Python 3.11 / FastAPI / Postgres próprio / reportlab + pypdf. Desenho original: `assinatura-service-desenho.md` (19/12/2026),
já com o nome final `rubrica-service` (`aud=rubrica-service`, `scope=rubrica`). Consumidor inicial: Orkaup (fitness-web #948).

## Estado atual (2026-12-19)
- **MVP implementado** na branch `claude/rubrica-mvp` (sem PR/merge ainda): rotas `/v1/envelopes` (criar, ler, PDF final,
  cancelar, excluir por `externalRef`), rotas internas `/v1/assinaturas/{token}` (dados, PDF, código por e-mail, aceite; o integrador as opera em nome do signatário), evidências por
  signatário, página de evidências (reportlab) anexada (pypdf), callback com HMAC, cifra AES-GCM em repouso, migrations com checksum.
- Testes: pytest contra Postgres descartável (o conftest cria e apaga o próprio banco).
- **Cópia assinada por e-mail** (31/12/2026): concluído o envelope, cada signatário recebe o PDF final anexo
  (`Signing.send_signed_copies`, tarefa em segundo plano depois do aceite; 3 tentativas em memória). Exige o
  `email-provider-services` com `attachments`.
- **Não implantado.** Falta: linha no documento central do ecossistema, app e Postgres no Coolify (sem domínio público), variáveis,
  revisão jurídica do texto de aceite, da página de evidências e de `docs/conformidade.md`.

## Decisões
- Token de 32 bytes (`secrets.token_urlsafe`); só SHA-256 no banco. Código de 6 dígitos; só HMAC (chave = hash do token).
- 5 erros (código, nome ou CPF) bloqueiam o token; código vencido/ausente não conta como erro.
- Todas as assinaturas de um envelope se serializam por trava de linha no envelope (evita perder o "todos assinaram").
- **Só interno** (decisão do dono, 19/12/2026): sem rota pública, sem página, sem CSRF/CSP, sem `PUBLIC_BASE_URL`/`TRUST_PROXY`. A tela é do integrador.
- IP e user-agent do signatário vêm do integrador (`evidencia`); o `iss` que atestou é gravado (`signers.attested_by`). Data e hora são do servidor.
- O cliente só opera token de envelope que criou (404 caso contrário); `POST /v1/envelopes` devolve o `token` (só ali).
- Log de acesso do uvicorn desligado: o token está na URL.
- **Histórico** `envelope_eventos` (migration 0003): append-only por trigger, hash encadeado (`sha256(hash_anterior || json canônico)`), gravado na transação da ação. Campos pessoais cifrados com chave por envelope (`envelope_chaves`); o hash cobre o texto cifrado. LGPD = apagar a chave (crypto-shredding) + evento `EXCLUIDO_LGPD`; o histórico não tem FK para o envelope. Rota `GET /v1/envelopes/{id}/historico` com `verificacao`.
- A página de evidências resume o histórico até a última assinatura e imprime o hash do último evento (o `CONCLUIDO` guarda o hash do PDF final e vem depois).
- Validade do envelope em dias (`validadeDias`); `EXPIRADO` é derivado, nunca gravado.

## Regras inegociáveis
Ver `AGENTS.md` (repositório público sem segredo/dado pessoal; sem PDF/dado pessoal em log; cifra em repouso; JWT em `/v1`;
miolo sem framework; migration imutável; um processo; `LICENSE` MIT; `docs/conformidade.md`).

## Como verificar
`make check` → `make test` → para rota nova, `make run-dev` e `curl`.
