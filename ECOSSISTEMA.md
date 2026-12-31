# Ecossistema — leia antes de mexer

Este projeto é um serviço de **plataforma** do ecossistema alpha, mas com **repositório público** (diferente de
`ocr-service`, `email-provider-services` etc.). Documento **central** (topologia na VPS/Coolify, convenções e contratos):
`docs/ecossistema-alpha-vps-central.md` do `fitness-web`. Leia a seção 3 (contratos) e a 7 (quem é afetado) antes de mudar
contrato HTTP, e atualize o central quando mudar algo ali.

> Este serviço **ainda não está listado no central.** Antes do primeiro deploy em alpha, adicione uma linha em
> `rubrica-service` na tabela da seção 1 e um bloco de contrato na seção 3. Como o repositório é público, **nada do
> ecossistema privado (hosts, tokens, nomes de variável secreta de outros projetos) deve ser copiado para cá**; o que está
> neste arquivo é só o necessário para integrar.

## Papel

Serviço genérico de assinatura eletrônica avançada por evidências (MP 2.200-2/2001, art. 10, § 2º). Recebe um PDF pronto
e os dados dos signatários, conduz a assinatura (o integrador opera as rotas `/v1/assinaturas/{token}` em nome do signatário,
na tela do próprio sistema, repassando IP e user-agent) e devolve o PDF final com a página de evidências. **Não conhece aluno,
plano nem academia.** Roda como app único no Coolify (Dockerfile, sem compose), com Postgres próprio.

## Consumidores

- **Orkaup (`fitness-web`)**, cliente `fitness-api` — contratos de matrícula (issue #948). Modelos de contrato, variáveis,
  geração do PDF, envio do link (botão de WhatsApp, #950), estado do contrato e cópia do PDF final à advogada ficam no
  Orkaup. Flag `contratos` desligada; `ASSINATURA_SERVICE_URL` + chave privada do JWT juntas ou nenhuma.
- **Sition (`sition-web`)** — possível depois.

## Dependências

- **`email-provider-services`** (central, seção 3.6): `POST /internal/emails/send` com `Authorization: Bearer <token>` e
  `client: "rubrica-service"`; envia o código de verificação e a cópia assinada (PDF final em `attachments`). Exige a versão
  do provedor **com anexos** (publicar o provedor antes: a antiga responde 400 ao campo). Fora do ar = 503 ao pedir o código;
  a cópia assinada tem três tentativas e não afeta a assinatura.
- **Postgres próprio** do app (migrations no boot).

## Contrato e JWT de serviço

Rotas e erros: `README.md`. JWT (mesmo formato do `ocr-service`): `alg: EdDSA`; `iss` = nome do cliente (`fitness-api`),
`aud = "rubrica-service"`, `scope = "rubrica"`, `exp` ≤ 5 min (cliente emite 60 s). Chave **pública** por cliente no JSON
`SERVICE_JWT_PUBLIC_KEYS`; **privada** só na variável do cliente no Coolify. Segredo do callback por cliente em
`CALLBACK_SECRETS`.

## O que não pode ser mudado sozinho

- Contrato das rotas `/v1/...`: mudança incompatível é rota ou versão nova, nunca alterar a existente.
- Nomes de cliente do JWT e `aud`/`scope`.
- Migration já aplicada (imutável).
- Chave `PDF_ENCRYPTION_KEY`: trocar sem recifrar os PDFs existentes os torna ilegíveis (ver `BACKLOG.md`).
- Um processo do uvicorn.
- A natureza **só interna** do serviço (sem domínio público, sem rota sem JWT além de `/health`): a tela de assinatura é do integrador.
- Licença MIT (decisão do dono); `docs/conformidade.md` descreve o papel de operador na LGPD.
