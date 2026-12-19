-- 0001_inicial: envelopes e signatários.
-- PDFs (original e final) e CPF ficam cifrados (AES-GCM) pela aplicação: aqui são só bytea.

CREATE TABLE envelopes (
    id              uuid PRIMARY KEY,
    client          text        NOT NULL,
    title           text        NOT NULL,
    status          text        NOT NULL CHECK (status IN ('PENDENTE', 'ASSINADO', 'CANCELADO')),
    external_ref    text,
    callback_url    text,
    original_sha256 text        NOT NULL,
    original_pdf    bytea       NOT NULL,
    final_sha256    text,
    final_pdf       bytea,
    created_at      timestamptz NOT NULL,
    expires_at      timestamptz NOT NULL,
    signed_at       timestamptz
);

CREATE INDEX envelopes_client_external_ref ON envelopes (client, external_ref);
CREATE UNIQUE INDEX envelopes_external_ref_ativo
    ON envelopes (client, external_ref)
    WHERE external_ref IS NOT NULL AND status <> 'CANCELADO';

CREATE TABLE signers (
    id                  uuid PRIMARY KEY,
    envelope_id         uuid        NOT NULL REFERENCES envelopes (id) ON DELETE CASCADE,
    position            integer     NOT NULL,
    token_hash          text        NOT NULL UNIQUE,
    name                text        NOT NULL,
    email               text        NOT NULL,
    phone               text,
    cpf_enc             bytea,
    status              text        NOT NULL CHECK (status IN ('PENDENTE', 'ASSINADO')),
    failed_attempts     integer     NOT NULL DEFAULT 0,
    blocked             boolean     NOT NULL DEFAULT false,
    otp_hash            text,
    otp_expires_at      timestamptz,
    otp_sends           integer     NOT NULL DEFAULT 0,
    otp_last_sent_at    timestamptz,
    signed_at           timestamptz,
    ip                  text,
    user_agent          text,
    method              text,
    accept_text_version text,
    signed_name         text,
    UNIQUE (envelope_id, position)
);
