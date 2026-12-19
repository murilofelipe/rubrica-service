-- 0003_historico_eventos: histórico imutável do envelope, encadeado por hash (evidência).
--
-- `envelope_eventos` é SÓ DE ACRÉSCIMO: o trigger recusa UPDATE, DELETE e TRUNCATE. Não há FK para
-- `envelopes`: a exclusão LGPD apaga o envelope e o histórico fica, com os campos pessoais ilegíveis.
-- Cada linha guarda hash = sha256(hash_anterior || json canônico do evento); alterar ou apagar
-- uma linha por fora do trigger (ex.: dono do banco) quebra a cadeia, e GET .../historico acusa.
--
-- Os campos pessoais do evento (IP, user-agent, nomes) ficam em `pessoal`, CIFRADOS com a chave do
-- envelope (`envelope_chaves`). O hash cobre o texto cifrado, não o claro: apagar a chave
-- (crypto-shredding, na exclusão LGPD) anonimiza sem reescrever linha e sem quebrar a cadeia.

CREATE TABLE envelope_chaves (
    envelope_id   uuid  PRIMARY KEY REFERENCES envelopes (id) ON DELETE CASCADE,
    chave_cifrada bytea NOT NULL  -- chave AES-256 do envelope, cifrada com a PDF_ENCRYPTION_KEY
);

CREATE TABLE envelope_eventos (
    envelope_id   uuid        NOT NULL,
    seq           integer     NOT NULL CHECK (seq >= 1),
    client        text        NOT NULL,
    tipo          text        NOT NULL CHECK (tipo IN (
        'CRIADO', 'LINK_ABERTO', 'CODIGO_ENVIADO', 'CODIGO_ERRADO', 'BLOQUEADO', 'ASSINADO_POR',
        'CONCLUIDO', 'CANCELADO', 'PDF_BAIXADO', 'EXCLUIDO_LGPD')),
    ocorrido_em   timestamptz NOT NULL,
    ator          text        NOT NULL,
    signatario_id uuid,
    dados         text        NOT NULL,
    pessoal       bytea,
    hash_anterior text        NOT NULL,
    hash          text        NOT NULL,
    PRIMARY KEY (envelope_id, seq)
);

CREATE FUNCTION envelope_eventos_somente_acrescimo() RETURNS trigger AS $$
BEGIN
    RAISE EXCEPTION 'envelope_eventos é somente de acréscimo (% recusado)', TG_OP
        USING ERRCODE = 'integrity_constraint_violation';
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER envelope_eventos_imutavel
    BEFORE UPDATE OR DELETE ON envelope_eventos
    FOR EACH ROW EXECUTE FUNCTION envelope_eventos_somente_acrescimo();

CREATE TRIGGER envelope_eventos_sem_truncate
    BEFORE TRUNCATE ON envelope_eventos
    FOR EACH STATEMENT EXECUTE FUNCTION envelope_eventos_somente_acrescimo();
