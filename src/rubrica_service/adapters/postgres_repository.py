"""Repositório Postgres (psycopg 3). Uma conexão por transação; PDFs e CPF cifrados aqui."""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

import psycopg
from psycopg.rows import dict_row

from rubrica_service import domain as d
from rubrica_service.adapters.aes_cipher import AesGcmCipher


class _PgTx:
    def __init__(self, conn: psycopg.Connection[dict[str, Any]], cipher: AesGcmCipher) -> None:
        self._conn = conn
        self._cipher = cipher

    # --- escrita -------------------------------------------------------------------------------
    def add_envelope(
        self, envelope: d.Envelope, original_pdf: bytes, token_hashes: dict[str, str]
    ) -> None:
        self._conn.execute(
            "INSERT INTO envelopes (id, client, title, status, external_ref, callback_url, "
            "original_sha256, original_pdf, created_at, expires_at) "
            "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)",
            (
                envelope.id,
                envelope.client,
                envelope.title,
                envelope.status,
                envelope.external_ref,
                envelope.callback_url,
                envelope.original_sha256,
                self._cipher.encrypt(original_pdf, f"{envelope.id}:original"),
                envelope.created_at,
                envelope.expires_at,
            ),
        )
        for s in envelope.signers:
            cpf_enc = self._cipher.encrypt(s.cpf.encode(), f"{s.id}:cpf") if s.cpf else None
            self._conn.execute(
                "INSERT INTO signers (id, envelope_id, position, token_hash, name, email, phone, "
                "cpf_enc, status) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)",
                (
                    s.id,
                    envelope.id,
                    s.position,
                    token_hashes[s.id],
                    s.name,
                    s.email,
                    s.phone,
                    cpf_enc,
                    s.status,
                ),
            )

    def save_signer(self, signer: d.Signer) -> None:
        self._conn.execute(
            "UPDATE signers SET status=%s, failed_attempts=%s, blocked=%s, otp_hash=%s, "
            "otp_expires_at=%s, otp_sends=%s, otp_last_sent_at=%s, signed_at=%s, ip=%s, "
            "user_agent=%s, method=%s, accept_text_version=%s, signed_name=%s, attested_by=%s "
            "WHERE id=%s",
            (
                signer.status,
                signer.failed_attempts,
                signer.blocked,
                signer.otp_hash,
                signer.otp_expires_at,
                signer.otp_sends,
                signer.otp_last_sent_at,
                signer.signed_at,
                signer.ip,
                signer.user_agent,
                signer.method,
                signer.accept_text_version,
                signer.signed_name,
                signer.attested_by,
                signer.id,
            ),
        )

    def mark_signed(self, envelope: d.Envelope, final_pdf: bytes) -> None:
        self._conn.execute(
            "UPDATE envelopes SET status=%s, signed_at=%s, final_sha256=%s, final_pdf=%s "
            "WHERE id=%s",
            (
                d.ASSINADO,
                envelope.signed_at,
                envelope.final_sha256,
                self._cipher.encrypt(final_pdf, f"{envelope.id}:final"),
                envelope.id,
            ),
        )

    def cancel(self, envelope_id: str) -> None:
        self._conn.execute("UPDATE envelopes SET status=%s WHERE id=%s", (d.CANCELADO, envelope_id))

    def delete_by_external_ref(self, client: str, external_ref: str) -> int:
        cur = self._conn.execute(
            "DELETE FROM envelopes WHERE client=%s AND external_ref=%s", (client, external_ref)
        )
        return cur.rowcount

    # --- leitura -------------------------------------------------------------------------------
    def external_ref_in_use(self, client: str, external_ref: str) -> bool:
        row = self._conn.execute(
            "SELECT 1 FROM envelopes WHERE client=%s AND external_ref=%s AND status <> %s",
            (client, external_ref, d.CANCELADO),
        ).fetchone()
        return row is not None

    def get_envelope(
        self, envelope_id: str, client: str | None, lock: bool = False
    ) -> d.Envelope | None:
        row = self._conn.execute(
            "SELECT id::text, client, title, status, external_ref, callback_url, "
            "original_sha256, final_sha256, created_at, expires_at, signed_at "
            "FROM envelopes WHERE id=%s"
            + (" AND client=%s" if client else "")
            + (" FOR UPDATE" if lock else ""),
            (envelope_id, client) if client else (envelope_id,),
        ).fetchone()
        return self._load(row) if row else None

    def find_signer(
        self, token_hash: str, lock: bool = False
    ) -> tuple[d.Envelope, d.Signer] | None:
        row = self._conn.execute(
            "SELECT envelope_id::text AS envelope_id, id::text AS signer_id, token_hash "
            "FROM signers "
            "WHERE token_hash=%s",
            (token_hash,),
        ).fetchone()
        # Índice por hash; a comparação em tempo constante fecha o ciclo (defesa em profundidade).
        if row is None or not d.same(row["token_hash"], token_hash):
            return None
        if lock:
            # Primeiro o envelope: assinaturas do mesmo envelope se serializam aqui, e quem entra
            # depois já enxerga o aceite do anterior (necessário para detectar "todos assinaram").
            self._conn.execute(
                "SELECT 1 FROM envelopes WHERE id=%s FOR UPDATE", (row["envelope_id"],)
            )
        envelope_row = self._conn.execute(
            "SELECT id::text, client, title, status, external_ref, callback_url, "
            "original_sha256, final_sha256, created_at, expires_at, signed_at "
            "FROM envelopes WHERE id=%s",
            (row["envelope_id"],),
        ).fetchone()
        if envelope_row is None:
            return None
        envelope = self._load(envelope_row)
        signer = next(s for s in envelope.signers if s.id == row["signer_id"])
        return envelope, signer

    def original_pdf(self, envelope_id: str) -> bytes:
        row = self._conn.execute(
            "SELECT original_pdf FROM envelopes WHERE id=%s", (envelope_id,)
        ).fetchone()
        assert row is not None
        return self._cipher.decrypt(bytes(row["original_pdf"]), f"{envelope_id}:original")

    def final_pdf(self, envelope_id: str) -> bytes | None:
        row = self._conn.execute(
            "SELECT final_pdf FROM envelopes WHERE id=%s", (envelope_id,)
        ).fetchone()
        if row is None or row["final_pdf"] is None:
            return None
        return self._cipher.decrypt(bytes(row["final_pdf"]), f"{envelope_id}:final")

    def _load(self, row: dict[str, Any]) -> d.Envelope:
        envelope = d.Envelope(**row)
        for s in self._conn.execute(
            "SELECT id::text, position, name, email, phone, cpf_enc, status, failed_attempts, "
            "blocked, otp_hash, otp_expires_at, otp_sends, otp_last_sent_at, signed_at, ip, "
            "user_agent, method, accept_text_version, signed_name, attested_by "
            "FROM signers WHERE envelope_id=%s ORDER BY position",
            (envelope.id,),
        ).fetchall():
            cpf_enc = s.pop("cpf_enc")
            cpf = (
                self._cipher.decrypt(bytes(cpf_enc), f"{s['id']}:cpf").decode() if cpf_enc else None
            )
            envelope.signers.append(d.Signer(cpf=cpf, **s))
        return envelope


class PostgresRepository:
    def __init__(self, database_url: str, cipher: AesGcmCipher) -> None:
        self._url = database_url
        self._cipher = cipher

    @contextmanager
    def transaction(self) -> Iterator[_PgTx]:
        # `with connect()` confirma ao sair sem erro e desfaz com exceção: é o contrato do Tx.
        with psycopg.connect(self._url, row_factory=dict_row) as conn:
            yield _PgTx(conn, self._cipher)
