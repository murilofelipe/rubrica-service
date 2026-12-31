# rubrica-service

Microsserviço simples de **assinatura eletrônica avançada por evidências**. Recebe um PDF pronto e os dados dos
signatários, conduz a assinatura (código de 6 dígitos por e-mail) e devolve o PDF final com uma página de evidências
anexada. É **só interno**: a tela de assinatura fica no domínio do sistema integrador, que opera o serviço por HTTP
(JWT de serviço) em nome do signatário, de forma transparente ao usuário. Não conhece aluno, plano nem academia.

Licença: [MIT](LICENSE). Conformidade legal (MP 2.200-2, LGPD, normas estaduais e municipais): [`docs/conformidade.md`](docs/conformidade.md).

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
integrador ──JWT──> POST /v1/envelopes ──> token de cada signatário (só nessa resposta)
integrador monta o link na PRÓPRIA tela: https://sistema.exemplo.com/assinar/{token}
signatário abre a tela do integrador; o backend do integrador chama, em nome dele:
  GET  /v1/assinaturas/{token}          dados da tela (título, nome, status, exige CPF)  + /pdf
  POST /v1/assinaturas/{token}/codigo   envia o código de 6 dígitos ao e-mail do signatário
  POST /v1/assinaturas/{token}/aceite   código + nome (+ CPF) ──> assinatura registrada
último signatário assina ──> página de evidências anexada, SHA-256 final, status ASSINADO, callback assinado (HMAC)
                         └─> cada signatário recebe por e-mail a confirmação com o PDF final anexo
integrador ── GET /v1/envelopes/{id} (confirma) ── GET /v1/envelopes/{id}/pdf
```

Um cliente só enxerga os envelopes que criou (o `iss` do JWT) e só opera token de envelope que ele criou (senão 404).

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

Resposta (o `token` de cada signatário só aparece **aqui**: o banco guarda só o SHA-256 dele; o link da tela é
montado pelo integrador):

```json
{
  "id": "d47406cf-d66d-4a0f-9d93-0b11daefe849", "titulo": "Contrato de matrícula", "status": "PENDENTE",
  "externalRef": "contrato-123", "criadoEm": "...", "expiraEm": "...", "assinadoEm": null,
  "sha256Original": "252ac4...", "sha256Final": null,
  "signatarios": [{"nome": "Maria da Silva", "email": "maria@exemplo.com", "celular": "+5511999990000",
    "status": "PENDENTE", "token": "8Ip4KEMK...", "evidencia": null}]
}
```

### `GET /v1/envelopes/{id}`
Mesmo formato, sem `token`; `evidencia` (`assinadoEm`, `ip`, `userAgent`, `metodo`, `versaoTextoAceite`,
`sha256Documento`, `atestadoPor`) aparece por signatário assinado. `status`: `PENDENTE`, `ASSINADO`, `CANCELADO` ou `EXPIRADO`
(derivado da validade vencida).

### `GET /v1/envelopes/{id}/pdf`
O PDF final (`application/pdf`). **409** enquanto não estiver `ASSINADO`.

### `POST /v1/envelopes/{id}/cancelar`
Cancela um envelope não assinado (idempotente; **409** se já assinado). Devolve o envelope.

### `GET /v1/envelopes/{id}/historico`
O histórico do envelope e a verificação da cadeia (ver "Histórico imutável"). Continua respondendo depois da exclusão LGPD.

```json
{"envelopeId": "d47406cf-...", "verificacao": "ok", "quebradaEm": null, "ultimoHash": "9f2c...",
 "eventos": [{"seq": 1, "tipo": "CRIADO", "ocorridoEm": "...", "ator": "fitness-api", "signatarioId": null,
   "dados": {"sha256Original": "252ac4...", "signatarios": 1, "expiraEm": "..."},
   "pessoal": {"signatarios": [{"id": "...", "nome": "Maria da Silva", "email": "maria@exemplo.com"}]},
   "anonimizado": false, "hashAnterior": "000...0", "hash": "b974..."}]}
```

`verificacao`: `ok` ou `quebrada` (`quebradaEm` = `seq` do primeiro evento inconsistente). `pessoal` (IP, user-agent, nomes)
vira `null` com `anonimizado: true` depois da exclusão LGPD.

### `DELETE /v1/envelopes?externalRef=...` (LGPD)
Apaga envelopes, PDFs, signatários, CPF e a **chave do envelope** do cliente com aquele `externalRef`; o histórico fica,
com os campos pessoais ilegíveis e um evento `EXCLUIDO_LGPD` novo (ver "Histórico imutável"). Resposta `{"removidos": N}`
(0 se não houver).

### Callback
Quando todos assinam, `POST callbackUrl` com corpo `{"envelopeId":"...","status":"ASSINADO"}` e o cabeçalho
`X-Rubrica-Signature: sha256=<HMAC-SHA256 do corpo, hex>` (segredo do cliente em `CALLBACK_SECRETS`). Uma tentativa, 5 s,
sem seguir redirecionamento. **Confira a assinatura e releia `GET /v1/envelopes/{id}` antes de confiar.** Se o callback
falhar, o cliente ainda consulta o envelope.

### Erros
Sempre JSON `{"error": "...", "motivo": "..."}` sem stack trace nem eco do conteúdo recebido: 401 (JWT), 403 (escopo ou
token bloqueado), 404, 409, 410 (expirado/cancelado), 411/413 (enquadramento), 415, 422, 429 (com `Retry-After`), 503
(e-mail indisponível).

### Cópia assinada por e-mail
Quando o último signatário assina, **cada** signatário recebe um e-mail de confirmação com o PDF final (com a página de
evidências) anexo, a data e hora (UTC) da própria assinatura e o SHA-256 do arquivo. Enquanto faltar alguém, ninguém
recebe. O envio acontece depois da resposta do aceite: e-mail fora do ar não desfaz nem atrasa a assinatura. São até três
tentativas por signatário (espera de 5 s e 30 s), com a mesma `idempotency_key` (`<envelopeId>:<id do signatário>`), e a
falha de um não impede os outros; o log registra só as contagens. As tentativas ficam **em memória**: um reinício as perde
(fila durável no `BACKLOG.md`), e o integrador continua podendo baixar o PDF em `GET /v1/envelopes/{id}/pdf`.

## Rotas de assinatura (`/v1/assinaturas/{token}`, JWT de serviço)

O backend do integrador as chama em nome do signatário (o token é o que veio no link). Só vale para o cliente que criou
o envelope (outro cliente recebe 404, igual a token inexistente).

**Evidência repassada pelo integrador** (obrigatória em todas): `evidencia` com `ip` (IPv4 ou IPv6 válido) e `userAgent`
(1 a 512 caracteres, sem caractere de controle). Nos POST vai no corpo; nos GET vai nos cabeçalhos `X-Evidencia-Ip` e
`X-Evidencia-User-Agent`. O serviço grava o IP, o user-agent e o `iss` do integrador que **atestou** (quem repassou), mais a
data e a hora **do servidor** do rubrica. O integrador deve repassar o IP e o user-agent reais do navegador do signatário.

| Rota | O que faz |
|---|---|
| `GET /v1/assinaturas/{token}` | `{titulo, signatario:{nome, emailMascarado}, status, exigeCpf, expiraEm, textoAceite, versaoTextoAceite}`. `status` é do signatário (`PENDENTE` ou `ASSINADO`). |
| `GET /v1/assinaturas/{token}/pdf` | O PDF original (`application/pdf`), para o integrador exibir. |
| `POST /v1/assinaturas/{token}/codigo` | Corpo `{"evidencia": {...}}`. Envia código de 6 dígitos ao e-mail do signatário (vale 10 min; 60 s entre envios, máx. 5). 202. |
| `POST /v1/assinaturas/{token}/aceite` | Corpo `{"codigo":"123456","nome":"Maria da Silva","cpf":"...","evidencia":{...}}`. Nome conferido sem acento e sem diferença de caixa. |

Erros: 404 (token inexistente ou de outro cliente), 410 (envelope cancelado ou expirado), 409 (já assinado), 403 (token
bloqueado), 422 (evidência ausente ou inválida; código, nome ou CPF não conferem), 429 (com `Retry-After`).

Defesas: token de 32 bytes (`secrets.token_urlsafe`), só o SHA-256 no banco; código gerado com `secrets`, só o HMAC
guardado; comparações em tempo constante; **5 erros (código, nome ou CPF) bloqueiam o token**; limite por token em
memória (o IP não serve de chave: quem chama é o integrador). Não há rota pública: `/s/*` não existe e, fora de `/v1`, só
`/health` responde sem credencial.

## Histórico imutável (evidência no banco)

Cada envelope tem um histórico em `envelope_eventos`, **só de acréscimo**: um trigger do banco recusa `UPDATE`, `DELETE` e
`TRUNCATE`. Cada evento é gravado **na mesma transação da ação** (se a ação falha, o evento volta junto) com data e hora do
servidor, ator (o `iss` do integrador que atestou, ou `rubrica-service`), IP e user-agent repassados e os dados do evento.

Tipos: `CRIADO`, `LINK_ABERTO`, `CODIGO_ENVIADO`, `CODIGO_ERRADO`, `BLOQUEADO` (5º erro), `ASSINADO_POR`, `CONCLUIDO` (traz o
`sha256Final`), `CANCELADO`, `PDF_BAIXADO` (original ou final) e `EXCLUIDO_LGPD`. O código, o nome e o CPF digitados nunca são
gravados.

**Cadeia:** `hash = SHA-256(hash_anterior || JSON canônico do evento)`, JSON com chaves ordenadas, sem espaços, UTF-8
(`envelopeId`, `cliente`, `seq`, `tipo`, `ocorridoEm` em UTC, `ator`, `signatarioId`, `dados` e `pessoal`); o primeiro evento
usa `hash_anterior` de 64 zeros. Alterar ou apagar uma linha por fora do trigger (por exemplo, o dono do banco) quebra a
cadeia, e `GET .../historico` responde `verificacao: "quebrada"`.

**LGPD sem quebrar a cadeia (crypto-shredding):** os campos pessoais do evento ficam **cifrados com uma chave por
envelope** (AES-256-GCM; a chave fica em `envelope_chaves`, ela própria cifrada com a `PDF_ENCRYPTION_KEY`) e o hash cobre o
texto **cifrado**. A exclusão apaga o envelope e a chave e acrescenta `EXCLUIDO_LGPD`: nenhuma linha antiga é reescrita, os
campos pessoais ficam irrecuperáveis e a cadeia segue verificável. Atenção: backups do banco feitos antes da exclusão ainda
têm a chave; a política de retenção dos backups precisa cobrir esse prazo.

**O que a cadeia não prova sozinha:** quem controla o banco inteiro pode apagar o fim da cadeia ou refazê-la. Para ancorar,
a página de evidências do PDF final imprime o **hash do último evento** até a última assinatura (o `CONCLUIDO`, com o hash do
PDF final, vem logo depois e se encadeia nele), e o integrador pode guardar o `ultimoHash` do histórico.

## Variáveis de ambiente

Ver `.env.example`. Obrigatórias sempre: `DATABASE_URL`, `PDF_ENCRYPTION_KEY` (base64 de 32 bytes). Fora de
`local`/`teste` também: `SERVICE_JWT_PUBLIC_KEYS`, `EMAIL_PROVIDER_SERVICE_URL`, `EMAIL_PROVIDER_SERVICE_TOKEN`,
`EMAIL_FROM`. Opcionais: `EMAIL_FROM_NAME`, `CALLBACK_SECRETS`, `MAX_BODY_BYTES`. Variável obrigatória ausente recusa o
boot, e a mensagem cita só o **nome** dela. (`PUBLIC_BASE_URL` e `TRUST_PROXY` deixaram de existir: o serviço não tem
domínio público nem lê `X-Forwarded-For`.)

## Como integrar

1. `make chave-cliente CLIENTE=meu-sistema` gera o par Ed25519 (só imprime). A pública entra no JSON
   `SERVICE_JWT_PUBLIC_KEYS` (`{"meu-sistema": "<PEM>"}`; aceita lista de PEM para rotação); a privada fica só no sistema cliente.
2. Se quiser callback, defina `CALLBACK_SECRETS` (`{"meu-sistema": "<32+ caracteres>"}`) e guarde o mesmo segredo no cliente.
3. O cliente emite um JWT curto a cada chamada, cria o envelope e monta, na tela dele, o link com o `token` de cada
   signatário (entregue por e-mail, WhatsApp...). A tela do cliente chama `/v1/assinaturas/{token}/...` pelo backend,
   repassando o IP e o user-agent reais do signatário em `evidencia`.
4. Ao receber o callback (ou por consulta), confere `status == ASSINADO` em `GET /v1/envelopes/{id}` e baixa o PDF final.
5. Retenção e exclusão (LGPD): o cliente decide o prazo e chama `DELETE /v1/envelopes?externalRef=...` ao fim dele.

O código de verificação e a cópia assinada saem pelo `email-provider-services` do ecossistema (`POST /internal/emails/send`,
`client: "rubrica-service"`; a cópia vai em `attachments`, que exige uma versão do provedor com anexos).
Ele responde 202 com o resultado em `status` (`sent` ou `failed`); só `sent` conta como e-mail enviado.

## Segurança e privacidade

PDF original e final **cifrados em repouso** (AES-256-GCM, nonce aleatório, contexto amarrado ao registro), o CPF também, e
os campos pessoais do histórico (chave por envelope).
O log registra só contagens e códigos fixos: nunca PDF, token, código, e-mail ou nome. O log de acesso do uvicorn fica
**desligado** (`--no-access-log`) porque o token está no caminho `/v1/assinaturas/{token}`; se houver proxy na frente,
desligue também o log de acesso dele para essa rota. Sem segredo no repositório: os testes geram chaves em memória.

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

Um único processo do uvicorn (o rate limit é em memória); callback sem fila de reenvio. O IP e o user-agent do signatário
são atestados pelo integrador (o serviço confia no `iss` autenticado, não os observa). Ver `BACKLOG.md`.
