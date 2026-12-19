"""PDF: validação e página de evidências (reportlab) anexada ao original (pypdf)."""

from __future__ import annotations

import io
from datetime import datetime
from xml.sax.saxutils import escape

from pypdf import PdfReader, PdfWriter
from pypdf.errors import PyPdfError
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.lib.units import cm
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from rubrica_service import domain as d


def _fmt(moment: datetime | None) -> str:
    return moment.strftime("%d/%m/%Y %H:%M:%S UTC") if moment else "-"


def _p(text: str | None, style: object) -> Paragraph:
    return Paragraph(escape(text or "-"), style)  # type: ignore[arg-type]


class PypdfReportlabTools:
    def inspect(self, pdf: bytes) -> int:
        if not pdf.startswith(b"%PDF-"):
            raise d.InvalidRequest("o arquivo não é um PDF")
        try:
            reader = PdfReader(io.BytesIO(pdf))
            if reader.is_encrypted:
                raise d.InvalidRequest("PDF protegido por senha não é aceito")
            pages = len(reader.pages)
        except PyPdfError:
            raise d.InvalidRequest("PDF ilegível") from None
        if pages < 1:
            raise d.InvalidRequest("PDF sem páginas")
        return pages

    def with_evidence(self, original: bytes, envelope: d.Envelope) -> bytes:
        writer = PdfWriter()
        writer.append(PdfReader(io.BytesIO(original)))
        writer.append(PdfReader(io.BytesIO(self._evidence_page(envelope))))
        out = io.BytesIO()
        writer.write(out)
        return out.getvalue()

    def _evidence_page(self, envelope: d.Envelope) -> bytes:
        styles = getSampleStyleSheet()
        small = styles["BodyText"].clone("small", fontSize=8, leading=10)
        story: list[object] = [
            Paragraph("Página de evidências da assinatura eletrônica", styles["Title"]),
            Paragraph(f"<b>Documento:</b> {escape(envelope.title)}", styles["BodyText"]),
            Paragraph(f"<b>Envelope:</b> {escape(envelope.id)}", styles["BodyText"]),
            Paragraph(
                f"<b>SHA-256 do documento original:</b><br/>{envelope.original_sha256}",
                styles["BodyText"],
            ),
            Paragraph(f"<b>Concluído em:</b> {_fmt(envelope.signed_at)}", styles["BodyText"]),
            Spacer(1, 0.4 * cm),
            Paragraph(
                "Assinatura eletrônica avançada por evidências (MP 2.200-2/2001, art. 10, § 2º). "
                "Não é assinatura digital ICP-Brasil.",
                small,
            ),
            Spacer(1, 0.4 * cm),
        ]
        for s in envelope.signers:
            rows = [
                ["Signatário", s.name],
                ["E-mail", s.email],
                ["Celular", s.phone or "-"],
                ["CPF", d.mask_cpf(s.cpf) if s.cpf else "-"],
                ["Assinou em", _fmt(s.signed_at)],
                ["Endereço IP", s.ip or "-"],
                ["Navegador", s.user_agent or "-"],
                ["IP e navegador atestados por", f"{s.attested_by or '-'} (sistema integrador)"],
                ["Método", f"{s.method} (código enviado por e-mail)"],
                ["Texto de aceite", f"versão {s.accept_text_version}"],
                ["Nome digitado", s.signed_name or "-"],
            ]
            table = Table(
                [[_p(k, small), _p(v, small)] for k, v in rows], colWidths=[3.5 * cm, 13 * cm]
            )
            table.setStyle(
                TableStyle(
                    [
                        ("GRID", (0, 0), (-1, -1), 0.3, "#999999"),
                        ("BACKGROUND", (0, 0), (0, -1), "#eeeeee"),
                        ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ]
                )
            )
            story += [table, Spacer(1, 0.4 * cm)]
        story.append(Paragraph(f"Texto de aceite: {escape(d.ACCEPT_TEXT)}", small))
        buffer = io.BytesIO()
        SimpleDocTemplate(buffer, pagesize=A4, title="Evidências", author="rubrica-service").build(
            story  # type: ignore[arg-type]
        )
        return buffer.getvalue()
