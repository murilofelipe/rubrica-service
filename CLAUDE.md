# CLAUDE.md — rubrica-service

## Ecossistema (importado)

@ECOSSISTEMA.md

## As regras do projeto vivem no AGENTS.md

@AGENTS.md

> Se o import acima não tiver sido expandido no seu contexto, PARE e leia `AGENTS.md` (raiz) integralmente antes de
> qualquer outra coisa. Este arquivo só traz o que é específico do Claude Code.

---

## Específico do Claude Code

Sem subagentes nem skills próprios por enquanto (padrão do `ocr-service`).

**Verificação:** rodar teste não é verificar sozinho para mudança de runtime. Para qualquer mudança de rota, suba o serviço
(`make run-dev`, com `DATABASE_URL` e `PDF_ENCRYPTION_KEY`) e chame a rota com `curl`, não só rode `make test`. O Postgres
de teste local fica em `localhost:55440` (veja o `README.md`).
