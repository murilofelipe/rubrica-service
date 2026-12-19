# rubrica-service

Microsserviço simples de **assinatura eletrônica avançada por evidências**. Recebe um PDF pronto e os dados dos
signatários, conduz a assinatura (link + código de 6 dígitos por e-mail) e devolve o PDF final com uma página de
evidências anexada. Não conhece aluno, plano nem academia: qualquer sistema integra por HTTP.

Licença: **a definir** (decisão do dono do repositório; até lá, nenhum arquivo `LICENSE`).

## O que ele é, e o que NÃO é

- **É** assinatura eletrônica avançada **por evidências**: para cada signatário o serviço guarda o hash SHA-256 do PDF
  original, data e hora UTC do servidor, IP, user-agent, e-mail, celular, método (`EMAIL_OTP`) e a versão do texto de
  aceite, e gera uma página de evidências anexada ao PDF final (com o hash do PDF final gravado à parte).
- **Base legal:** MP 2.200-2/2001, **art. 10, § 2º**: entre particulares vale a forma de comprovação de autoria e
  integridade que as partes aceitarem. O documento do cliente precisa trazer a cláusula de aceite eletrônico; o texto de
  aceite do serviço (`ACCEPT_TEXT`, em `src/rubrica_service/domain.py`) e a página de evidências devem ser revisados por
  advogado antes do uso em produção.
- **NÃO é** assinatura digital **ICP-Brasil** (sem certificado digital, sem presunção legal de validade do art. 10, § 1º).
  A força probatória depende das evidências e da aceitação entre as partes; em disputa, o juiz as avalia.
- **Não é** autenticação forte da identidade civil: o fator é a posse do e-mail (e do link). O CPF, quando informado, é
  conferido contra o digitado, não contra uma base oficial.

## Como funciona

```
cliente (sistema) ──JWT de serviço──> POST /v1/envelopes ──> link /s/{token} por signatário
signatário ── abre o link ── pede código (e-mail) ── digita código + nome (+ CPF) ──> assinatura registrada
último signatário assina ──> página de evidências anexada, SHA-256 final, status ASSINADO, callback assinado (HMAC)
cliente ── GET /v1/envelopes/{id} (confirma) ── GET /v1/envelopes/{id}/pdf
```

Um cliente só enxerga os envelopes que criou (o `iss` do JWT).

## Contrato das rotas internas (`/v1`, JWT de serviço)

`Authorization: Bearer <JWT>`. JWT: cabeçalho `alg: EdDSA`; claims `iss` (nome do cliente), `aud = "rubrica-service"`,
`scope = "rubrica"`, `iat`, `exp` (recomendado 60 s; acima de 5 min é recusado; tolerância de relógio de 5 s). O
algoritmo vem de uma lista fixa, nunca do JWT. Corpo com `Content-Length` obrigatório (sem `Transfer-Encoding`).

### `POST /v1/envelopes` → 201

```json
{
  "titulo": "Contrato de matrícula",
  "pdfBase64": "JVBERi0xLjQK...",
  "signatarios": [
    {"nome": "Maria da Silva", "email": "maria@exemplo.com", "celular": "+5511999990000", "cpf": "529.982.247-25"}
  ],
  "validadeDias": 30,
  "externalRef": "contrato-123",
  "callbackUrl": "https://sistema.exemplo.com/webhooks/rubrica"
}
```

`celular`, `cpf`, `validadeDias` (1 a 365; padrão 30), `externalRef` e `callbackUrl` são opcionais. Limites: PDF até
10 MiB e 200 páginas, sem senha; até 10 signatários, sem e-mail repetido; `externalRef` único entre os envelopes ativos
do cliente (409 se repetir). `callbackUrl` só é aceito para cliente com segredo em `CALLBACK_SECRETS`. Se o signatário
tiver CPF, ele é exigido na assinatura.

Resposta (o `assinaturaUrl` só aparece **aqui**: o banco guarda só o SHA-256 do token):

```json
{
  "id": "d47406cf-d66d-4a0f-9d93-0b11daefe849", "titulo": "Contrato de matrícula", "status": "PENDENTE",
  "externalRef": "contrato-123", "criadoEm": "...", "expiraEm": "...", "assinadoEm": null,
  "sha256Original": "252ac4...", "sha256Final": null,
  "signatarios": [{"nome": "Maria da Silva", "email": "maria@exemplo.com", "celular": "+5511999990000",
    "status": "PENDENTE", "assinaturaUrl": "https://assinar.exemplo.com/s/8Ip4KEMK...", "evidencia": null}]
}
```

### `GET /v1/envelopes/{id}`
Mesmo formato, sem `assinaturaUrl`; `evidencia` (`assinadoEm`, `ip`, `userAgent`, `metodo`, `versaoTextoAceite`,
`sha256Documento`) aparece por signatário assinado. `status`: `PENDENTE`, `ASSINADO`, `CANCELADO` ou `EXPIRADO`
(derivado da validade vencida).

### `GET /v1/envelopes/{id}/pdf`
O PDF final (`application/pdf`). **409** enquanto não estiver `ASSINADO`.

### `POST /v1/envelopes/{id}/cancelar`
Cancela um envelope não assinado (idempotente; **409** se já assinado). Devolve o envelope.

### `DELETE /v1/envelopes?externalRef=...` (LGPD)
Apaga envelopes, PDFs e evidências do cliente com aquele `externalRef`. Resposta `{"removidos": N}` (0 se não houver).

### Callback
Quando todos assinam, `POST callbackUrl` com corpo `{"envelopeId":"...","status":"ASSINADO"}` e o cabeçalho
`X-Rubrica-Signature: sha256=<HMAC-SHA256 do corpo, hex>` (segredo do cliente em `CALLBACK_SECRETS`). Uma tentativa, 5 s,
sem seguir redirecionamento. **Confira a assinatura e releia `GET /v1/envelopes/{id}` antes de confiar.** Se o callback
falhar, o cliente ainda consulta o envelope.

### Erros
Sempre JSON `{"error": "...", "motivo": "..."}` sem stack trace nem eco do conteúdo recebido: 401 (JWT), 403 (escopo ou
token bloqueado), 404, 409, 410 (expirado/cancelado), 411/413 (enquadramento), 415, 422, 429 (com `Retry-After`), 503
(e-mail indisponível).

## Rotas públicas (`/s/{token}`, só o token autoriza)

| Rota | O que faz |
|---|---|
| `GET /s/{token}` | Página HTML mobile (sem framework JS) com o PDF em `<iframe>` e o formulário de assinatura. |
| `GET /s/{token}/pdf` | PDF original, para o `<iframe>`. |
| `POST /s/{token}/codigo` | Corpo `{}`. Envia código de 6 dígitos ao e-mail do signatário (vale 10 min; 60 s entre envios, máx. 5). |
| `POST /s/{token}/aceite` | Corpo `{"codigo":"123456","nome":"Maria da Silva","cpf":"..."}`. Nome conferido sem acento e sem diferença de caixa. |

Defesas: token de 32 bytes (`secrets.token_urlsafe`), só o SHA-256 no banco; código gerado com `secrets`, só o HMAC
guardado; comparações em tempo constante; **5 erros (código, nome ou CPF) bloqueiam o token**; limite por IP
(120/min) e por token em memória; POST público só aceita JSON (`Content-Type: application/json`), com `Origin` igual ao
`Host` e sem `Sec-Fetch-Site: cross-site` (CSRF); CSP restrita com nonce, `frame-ancestors 'self'`, `no-store`,
`nosniff`, `no-referrer`.

## Variáveis de ambiente

Ver `.env.example`. Obrigatórias sempre: `DATABASE_URL`, `PDF_ENCRYPTION_KEY` (base64 de 32 bytes). Fora de
`local`/`teste` também: `SERVICE_JWT_PUBLIC_KEYS`, `PUBLIC_BASE_URL` (https), `EMAIL_PROVIDER_SERVICE_URL`,
`EMAIL_PROVIDER_SERVICE_TOKEN`, `EMAIL_FROM`. Opcionais: `EMAIL_FROM_NAME`, `CALLBACK_SECRETS`, `TRUST_PROXY`,
`MAX_BODY_BYTES`. Variável obrigatória ausente recusa o boot, e a mensagem cita só o **nome** dela.

`TRUST_PROXY=true` só atrás do proxy do Coolify: o IP gravado como evidência é a entrada **mais à direita** de
`X-Forwarded-For` (a que o proxy acrescentou; as da esquerda o cliente forja). Sem a variável, `X-Forwarded-For` é ignorado.

## Como integrar

1. `make chave-cliente CLIENTE=meu-sistema` gera o par Ed25519 (só imprime). A pública entra no JSON
   `SERVICE_JWT_PUBLIC_KEYS` (`{"meu-sistema": "<PEM>"}`; aceita lista de PEM para rotação); a privada fica só no sistema cliente.
2. Se quiser callback, defina `CALLBACK_SECRETS` (`{"meu-sistema": "<32+ caracteres>"}`) e guarde o mesmo segredo no cliente.
3. O cliente emite um JWT curto a cada chamada, cria o envelope e entrega o `assinaturaUrl` ao signatário (e-mail, WhatsApp...).
4. Ao receber o callback (ou por consulta), confere `status == ASSINADO` em `GET /v1/envelopes/{id}` e baixa o PDF final.
5. Retenção e exclusão (LGPD): o cliente decide o prazo e chama `DELETE /v1/envelopes?externalRef=...` ao fim dele.

O código de verificação sai pelo `email-provider-services` do ecossistema (`POST /internal/emails/send`, `client: "rubrica-service"`).

## Segurança e privacidade

PDF original e final **cifrados em repouso** (AES-256-GCM, nonce aleatório, contexto amarrado ao registro) e o CPF também.
O log registra só contagens e códigos fixos: nunca PDF, token, código, e-mail ou nome. O log de acesso do uvicorn fica
**desligado** (`--no-access-log`) porque o token está no caminho `/s/{token}`; se houver proxy na frente, desligue
também o log de acesso dele para `/s/*`. Sem segredo no repositório: os testes geram chaves em memória.

## Desenvolvimento

```bash
make install-dev
# Postgres local descartável (porta 55440) para os testes; cada execução cria e apaga o próprio banco:
make test                 # TEST_DATABASE_ADMIN_URL=postgresql://postgres@localhost:55440/postgres
make check                # ruff + mypy (pre-push, depois de `make hooks`)
make up                   # docker compose: app + Postgres de desenvolvimento
```

Migrations: arquivos `NNNN_nome.sql` em `src/rubrica_service/adapters/migrations/`, aplicados no boot com tabela de
controle e checksum. **Nunca edite uma migration aplicada** (o boot recusa); crie uma nova.

## Limites conhecidos

Um único processo do uvicorn (o rate limit é em memória); callback sem fila de reenvio; sem domínio próprio do serviço
no repositório (definir em `PUBLIC_BASE_URL`). Ver `BACKLOG.md`.
