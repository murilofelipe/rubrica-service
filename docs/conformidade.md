# Conformidade legal do rubrica-service

> Mapa técnico-jurídico para quem integra e para a revisão da advogada. **Não é parecer jurídico.** O texto de aceite
> (`ACCEPT_TEXT`) e a página de evidências ainda precisam de revisão por advogado (pendência do dono, não bloqueia o código).

## 1. Base legal da assinatura

- **MP 2.200-2/2001, art. 10, § 2º:** a lei admite outros meios de comprovação de autoria e integridade de documentos
  eletrônicos, inclusive os que não usam certificado ICP-Brasil, **desde que as partes aceitem** o meio e ele seja admitido
  como válido por quem o opõe. É a base do serviço (assinatura eletrônica avançada **por evidências**).
- **Lei 14.063/2020:** disciplina assinaturas eletrônicas (simples, avançada e qualificada) nas interações com **entes
  públicos**, em atos de pessoas jurídicas e na saúde. **Não é a base** do serviço entre particulares; o serviço aproxima-se
  do conceito de assinatura *avançada* (identificação do signatário e detecção de alteração posterior), mas não alega a
  equivalência que a lei dá em relação ao Poder Público.
- **CPC, art. 411, II e III:** o documento é autêntico quando a autoria é identificada por qualquer meio legal de certificação,
  inclusive eletrônico, ou quando a parte contra quem foi produzido não o impugna. **CPC, art. 441:** documento eletrônico é
  admitido se produzido e conservado conforme a legislação específica. Na prática, em disputa o juiz avalia as evidências
  (hash do PDF, data e hora do servidor, IP, user-agent, e-mail, código, histórico encadeado) e a cláusula de aceite.

**Consequência para o contrato do integrador:** o documento precisa trazer a **cláusula em que as partes aceitam a assinatura
eletrônica por evidências** como válida (MP 2.200-2, art. 10, § 2º). O texto de aceite do serviço reforça, não substitui.

## 2. O que o serviço NÃO é

- **Não é ICP-Brasil:** sem certificado digital e **sem a presunção de validade do art. 10, § 1º** da MP 2.200-2. Nenhum texto,
  tela ou documento pode afirmar o contrário.
- **Não é autenticação forte da identidade civil:** o fator é a posse do e-mail (e do link); o CPF, quando informado, é
  conferido contra o cadastrado pelo integrador, não contra base oficial.
- **Não substitui exigências de forma** de atos que a lei manda fazer por escritura pública, notário ou certificado qualificado.

## 3. Papel na LGPD (Lei 13.709/2018)

- **Controlador:** o sistema integrador e/ou a empresa que contrata o signatário (ex.: a academia). Ele decide a finalidade, o
  prazo e a exclusão.
- **Operador:** o rubrica-service (art. 5º, VII e art. 39): trata os dados em nome do controlador e conforme as instruções
  dele (as chamadas de API). Quem opera a instância do rubrica deve ter contrato/cláusulas de operador com o controlador.
- **Encarregado, RIPD e aviso ao titular** são do controlador. O serviço oferece os meios técnicos (exclusão e histórico).

### Dados tratados

| Dado | Onde | Observação |
|---|---|---|
| PDF do contrato (original e final) | `envelopes`, cifrado (AES-256-GCM) | pode conter qualquer dado pessoal que o integrador colocar |
| Nome, e-mail, celular | `signers` | em claro no banco (necessários para o envio do código) |
| CPF (opcional) | `signers.cpf_enc`, cifrado | página de evidências mostra só o final (`***.***.***-NN`) |
| IP, user-agent, nome digitado | `signers` e `envelope_eventos.pessoal` | repassados pelo integrador; no histórico, cifrados com chave por envelope |
| Hash do código de verificação | `signers.otp_hash` | só HMAC; o código nunca é guardado |
| Hash do token | `signers.token_hash` | só SHA-256 |

Log do serviço: só contagens e códigos fixos; nunca PDF, token, código, e-mail, nome, CPF nem IP.

### Base legal do tratamento (a do controlador; o serviço atende a ambas)

- **Art. 7º, V (execução de contrato ou de procedimentos preliminares a pedido do titular):** coletar e assinar o contrato.
- **Art. 7º, VI (exercício regular de direitos em processo judicial, administrativo ou arbitral):** guardar as evidências para
  provar a assinatura em eventual disputa.
- Os dados de evidência de rede (IP e user-agent) servem a essa finalidade e a prevenir fraude; não devem ser reutilizados
  para outra (art. 6º, I e III: finalidade e necessidade).

### Retenção

Sugestão ao controlador: **prazo do contrato + 5 anos**, pela prescrição das pretensões de cobrança de dívida líquida
constante de instrumento particular (**Código Civil, art. 206, § 5º, I**). O prazo é **por envelope e decisão do integrador**:
hoje ele chama `DELETE /v1/envelopes?externalRef=...` ao fim dele (retenção automática está no `BACKLOG.md`). Obrigação legal
ou regulatória de guarda mais longa (ex.: fiscal) prevalece e é do controlador avaliar (LGPD, art. 16, I).

### Exclusão e anonimização (art. 18, IV e VI; art. 16)

`DELETE /v1/envelopes?externalRef=...` apaga envelope, PDFs, signatários e CPF e **destrói a chave do envelope**. O histórico
(`envelope_eventos`) é só de acréscimo e fica, mas seus campos pessoais ficam **irrecuperáveis** (crypto-shredding) e a
exclusão vira um evento `EXCLUIDO_LGPD`; sobram só tipo de evento, datas, hashes e identificadores sem vínculo (UUID). A cadeia
de hash continua verificável. **Ressalva:** backups anteriores à exclusão ainda guardam a chave; o prazo de retenção dos
backups deve ser compatível (e informado ao titular, se pedir).

### Segurança (art. 46 e 6º, VII)

Cifra em repouso (PDFs, CPF e campos pessoais do histórico); tráfego só na rede interna (sem domínio público; HTTPS é do
integrador na borda); JWT de serviço EdDSA de curta duração com chave por cliente; isolamento por cliente; token e código só
em hash; bloqueio após 5 erros e rate limit; histórico imutável com hash encadeado; repositório público **sem segredo nem
dado pessoal**; incidentes de segurança são comunicados pelo controlador à ANPD e ao titular (art. 48), com apoio do operador.

### Transferência internacional

Os e-mails (código e cópia assinada) passam pelo `email-provider-services` do ecossistema; se o provedor de e-mail final
estiver fora do Brasil, a transferência, **inclusive a do PDF assinado com os dados pessoais**, é do controlador e precisa de
base no art. 33 da LGPD (verificar no deploy).

### Cópia assinada por e-mail

Concluído o envelope, o **PDF final, com os dados pessoais que ele contém**, vai anexado por e-mail a **todos** os
signatários, pelo provedor de e-mail (possivelmente fora do Brasil). Consequências que o controlador deve considerar (e
informar no aviso ao titular):

- A página de evidências mostra os dados de **todos** os signatários a **cada um** deles.
- O `DELETE` **não alcança** as caixas de e-mail dos destinatários nem a retenção do provedor de e-mail.
- O `email-provider-services` não armazena os anexos (nem em log, nem na trilha de envios).

### Direitos do titular (art. 18)

Acesso, correção e exclusão são atendidos pelo controlador. O serviço entrega: dados do envelope e evidências
(`GET /v1/envelopes/{id}`), histórico (`/historico`) e exclusão (`DELETE`). A exclusão não apaga o que o controlador deve
guardar por obrigação legal; nesse caso ele **não** chama o `DELETE` até o fim do prazo.

## 4. Normas estaduais (Mato Grosso do Sul)

Pesquisa feita em 19/12/2026 (WebSearch/WebFetch). Só o que foi encontrado, com a fonte:

- **Lei estadual 5.597, de 24/11/2020 (MS):** proíbe cláusula de fidelização e a multa por fidelidade em contratos de
  serviços continuados, citando **academias**, telefonia, internet e TV por assinatura. Fontes (reportagens; **o texto oficial
  não foi aberto**, confirmar no site da Assembleia): [acritica.net](https://acritica.net/politica/lei-fim-multa-fidelidade-consumidor-mato-grosso-do-sul/) e
  [acritica.net](https://acritica.net/politica/alems-cartaz-lei-fidelizacao-stf-telefonia-internet-ms/). A segunda matéria
  registra que o STF restringiu leis estaduais de fidelização **em telecomunicações** (ADI 7211, RJ) e que não viu decisão
  contra a Lei 5.597; e que o PL 168/2025 (aviso obrigatório sobre a lei em academias) ainda não estava sancionado.
  **Impacto no Orkaup:** é regra de **conteúdo do contrato** (cláusula de fidelidade/cancelamento da academia), que é do
  integrador (issue do Orkaup). Não muda o rubrica-service.
- **Decreto estadual 15.622, de 01/03/2021 (MS):** institui grupo de trabalho para adaptar o Estado à Lei 14.063/2020.
  Fonte: [agepen.ms.gov.br](https://www.agepen.ms.gov.br/wp-content/uploads/2021/10/Decreto-n.-15.621-2021-Alteracao-eDOC-Protocolo-DO10423_02_03_2021.pdf).
  Vale para a **administração estadual**; não regula assinatura entre particulares.
- **Lei estadual 5.486, de 18/12/2019 (MS):** altera o processo administrativo **tributário** estadual e define assinatura
  eletrônica nesse processo. Fonte: [normasbrasil.com.br](https://www.normasbrasil.com.br/norma/lei-5486-2019-ms_387750.html).
  Não se aplica a contratos entre particulares.
- **Conclusão:** **não foi encontrada norma estadual de MS específica sobre assinatura eletrônica entre particulares.** As
  buscas ("Mato Grosso do Sul lei assinatura eletrônica documentos estadual decreto") devolveram normas da administração
  estadual (acima) e muitos resultados de Mato Grosso (MT), que não se aplicam. Consulta ao Código de Defesa do Consumidor
  estadual consolidado da Assembleia (`al.ms.gov.br`) não foi feita; fica como pendência da revisão jurídica.

## 5. Normas municipais (Anastácio-MS)

Buscas feitas em 19/12/2026: "Anastácio MS lei municipal assinatura eletrônica documentos decreto" e "Anastácio Mato Grosso do
Sul prefeitura legislação municipal assinatura eletrônica OR documentos eletrônicos lei". **Nenhuma norma municipal de
Anastácio sobre assinatura eletrônica foi encontrada** (os resultados eram de outros municípios, como Campo Grande e Curitiba,
ou irrelevantes). Não há como afirmar que não existe: a legislação municipal de Anastácio não foi localizada em base
consultável por essas buscas. Competência municipal sobre direito civil e contratos privados é, em regra, inexistente (compete
à União), então não se espera norma municipal que condicione a validade da assinatura; o que pode haver é norma de **posturas,
alvará ou defesa do consumidor** que afete a academia, e isso é do integrador. **Pendência:** confirmar com a advogada.

## 6. Conteúdo do contrato (fora do escopo do serviço)

Cláusulas de academia (fidelidade, cancelamento, reajuste, atestado médico), CDC (Lei 8.078/1990) e a regra estadual acima
são **do integrador**, na issue do Orkaup. O rubrica-service assina qualquer PDF e **não valida o conteúdo**.

## 7. Pendências

- [ ] Advogada revisa `ACCEPT_TEXT`, a página de evidências e este mapa (subir `ACCEPT_TEXT_VERSION` se o texto mudar).
- [ ] Confirmar o texto oficial da Lei MS 5.597/2020 e eventual lei posterior (PL 168/2025).
- [ ] Contrato/cláusulas de operador entre quem opera o rubrica e cada controlador.
- [ ] Política de retenção dos backups do Postgres compatível com a exclusão (chave do envelope).
