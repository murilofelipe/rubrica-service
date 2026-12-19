# AGENTS.md — Regras do rubrica-service para qualquer agente de IA

> **Este é o arquivo canônico.** Serviço **público** (repositório aberto) de assinatura eletrônica por evidências.
> Estrutura e convenções espelham o `ocr-service` do ecossistema (leia `ECOSSISTEMA.md`).

## Se você só vai ler uma coisa

1. **O repositório é PÚBLICO.** Nunca commite segredo, chave, `.env`, e-mail real, CPF, telefone nem PDF de verdade.
   Testes geram chaves em memória e usam dados fictícios (`@exemplo.invalid`, CPF de teste válido sintético).
2. **Dado pessoal e PDF nunca vão para log, mensagem de erro ou eco de validação.** Log só com contagens e códigos fixos.
   O token está no caminho `/v1/assinaturas/{token}`: o log de acesso do uvicorn fica desligado (`--no-access-log`); um teste confere.
3. **Cifra em repouso:** PDF original/final e CPF passam por `AesGcmCipher` (no adaptador do banco). Não grave em claro.
4. **Toda rota interna vive sob `/v1/` e exige JWT de serviço** (`aud=rubrica-service`, `scope=rubrica`, lista fixa de
   algoritmos, validade ≤ 5 min), autenticado no middleware ANTES de ler o corpo. **O serviço é só interno: não há rota pública**
   (a tela de assinatura é do integrador). Só `/health` não usa JWT; um teste reprova rota nova fora de `/v1/` e `/health`.
   Cada cliente (`iss`) só vê e só opera o que criou (token de outro cliente = 404).
5. **Regra de dependência (Clean Architecture):** `domain.py`, `ports.py` e `use_cases.py` não importam `fastapi`,
   `pydantic`, `psycopg`, `httpx`, `jwt`, `pypdf`, `reportlab`, `cryptography` nem `adapters/` (um teste confere).
   Adaptador só é alcançado pela porta; `main.py` monta tudo.
6. **Migrations:** só SQL numerado novo em `adapters/migrations/`. Migration aplicada é imutável (checksum; o boot recusa).
7. **Um processo do uvicorn** (rate limit em memória). Não acrescente `--workers`.
8. **Variável obrigatória ausente = boot recusado**, com mensagem que cita só o **nome** da variável.
9. **Não é ICP-Brasil.** Não escreva em texto, UI ou doc que a assinatura tem presunção legal de ICP-Brasil.
10. **Licença MIT** (`LICENSE`, "Copyright (c) 2026 Murilo S. F."). Conformidade e LGPD: `docs/conformidade.md`; mudou o tratamento de dado pessoal? Atualize-o.

## Rotas de leitura

| Vou mexer em… | Leia antes |
|---|---|
| Qualquer coisa | `docs/context-snapshot.md` |
| Fluxo de assinatura, bloqueios, evidências | `src/rubrica_service/use_cases.py` e `domain.py` |
| Rotas e contrato | `README.md`, `adapters/http/` |
| Conformidade legal / LGPD | `docs/conformidade.md` |
| Banco | `adapters/postgres_repository.py` e `adapters/migrations/` |
| Backlog | `BACKLOG.md` |

## Convenções

- Python 3.11, FastAPI, Pydantic (`extra="forbid"` em todo contrato), Ruff (linha de 100), Mypy, pytest.
- Módulos, classes e funções em **inglês**; comentários e mensagens em português; campos do contrato em português (camelCase).
- Testes: provedor de e-mail e callback sempre falsos; banco **descartável** (o conftest cria e apaga o próprio banco no
  Postgres de teste; nunca aponte para banco persistente); rota nova com teste de integração.
- Mudou o texto de aceite? Mude `ACCEPT_TEXT_VERSION` (ela vai nas evidências).

## Processo

- **Conventional Commits em pt-BR**; **código e documentação em commits separados**.
- Nunca commitar direto em `develop`, `beta` ou `main`; PR com `--base develop`. `make check` roda no `pre-push` (`make hooks`).
- Use só os alvos do `Makefile` (`make help`). Ao fim de uma sessão que mudou arquitetura, atualize `docs/context-snapshot.md` e `BACKLOG.md`.
