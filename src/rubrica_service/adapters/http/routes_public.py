"""Rotas públicas `/s/{token}`: página mobile e as duas ações (JSON, same-origin)."""

from __future__ import annotations

import secrets
from collections.abc import Callable
from datetime import UTC, datetime
from html import escape

from fastapi import APIRouter, BackgroundTasks, Request, Response
from fastapi.responses import HTMLResponse

from rubrica_service import domain as d
from rubrica_service.adapters.http.rate_limit import RateLimiter
from rubrica_service.adapters.http.schemas import AcceptIn, CodeIn
from rubrica_service.ports import CallbackNotifier, RequestContext
from rubrica_service.use_cases import Signing

_CSS = """
body{font-family:system-ui,sans-serif;margin:0;padding:16px;max-width:640px;margin:auto;color:#111}
h1{font-size:1.25rem}iframe{width:100%;height:60vh;border:1px solid #ccc;border-radius:6px}
label{display:block;margin:12px 0 4px;font-weight:600}
input[type=text],input[type=tel]{width:100%;box-sizing:border-box;padding:12px;font-size:1rem}
button{width:100%;padding:14px;font-size:1rem;margin-top:12px;border:0;border-radius:6px;
background:#0b5fff;color:#fff}button:disabled{background:#999}
.msg{margin-top:12px;padding:10px;border-radius:6px;background:#f3f3f3}
.err{background:#fde8e8}.ok{background:#e6f6ea}small{color:#555}
"""

_SCRIPT = """
const base = location.pathname.replace(/\\/$/, '');
const $ = (id) => document.getElementById(id);
function say(text, cls) { const m = $('msg'); m.textContent = text; m.className = 'msg ' + cls; }
async function post(path, body) {
  const r = await fetch(base + path, {method: 'POST', credentials: 'same-origin',
    headers: {'Content-Type': 'application/json'}, body: JSON.stringify(body)});
  let data = {}; try { data = await r.json(); } catch (e) {}
  return {ok: r.ok, data};
}
$('enviar').addEventListener('click', async () => {
  $('enviar').disabled = true;
  const r = await post('/codigo', {});
  if (r.ok) { say('Enviamos um código de 6 dígitos para o seu e-mail.', 'ok');
    $('aceite').hidden = false; }
  else { say(r.data.motivo || 'Não foi possível enviar o código.', 'err'); }
  setTimeout(() => { $('enviar').disabled = false; }, 60000);
});
$('aceite').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  const body = {codigo: $('codigo').value.trim(), nome: $('nome').value.trim()};
  if ($('cpf')) body.cpf = $('cpf').value.trim();
  const r = await post('/aceite', body);
  if (r.ok) { location.reload(); }
  else { say(r.data.motivo || 'Não foi possível assinar.', 'err'); }
});
"""


def _document(title: str, body: str, nonce: str) -> str:
    return (
        '<!doctype html><html lang="pt-BR"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        '<meta name="robots" content="noindex,nofollow">'
        f'<title>{escape(title)}</title><style nonce="{nonce}">{_CSS}</style></head>'
        f"<body>{body}</body></html>"
    )


def _csp(nonce: str) -> str:
    return (
        f"default-src 'none'; script-src 'nonce-{nonce}'; style-src 'nonce-{nonce}'; "
        "connect-src 'self'; frame-src 'self'; img-src 'self' data:; object-src 'none'; "
        "base-uri 'none'; form-action 'none'; frame-ancestors 'self'"
    )


def message_page(status: int, title: str, text: str) -> HTMLResponse:
    nonce = secrets.token_urlsafe(16)
    html = _document(title, f"<h1>{escape(title)}</h1><p>{escape(text)}</p>", nonce)
    return HTMLResponse(html, status_code=status, headers={"Content-Security-Policy": _csp(nonce)})


def build_public_router(
    signing: Signing,
    callback: CallbackNotifier,
    limiter: RateLimiter,
    get_ip: Callable[[Request], str],
) -> APIRouter:
    router = APIRouter(prefix="/s")

    def throttle(token: str, action: str, limit: int, window: float) -> None:
        # A chave usa o hash do token: nada que o visitante digitou fica guardado em memória.
        if not limiter.allow(f"tok:{action}:{d.hash_token(token)}", limit, window):
            raise d.TooManyRequests("muitas tentativas, aguarde um pouco")

    @router.get("/{token}")
    def page(token: str) -> Response:
        throttle(token, "page", 60, 60)
        try:
            view = signing.view(token)
        except d.NotFound:
            return message_page(404, "Link inválido", "Este link de assinatura não existe.")
        except d.Gone:
            return message_page(
                410, "Link indisponível", "Este documento expirou ou foi cancelado."
            )
        signer = view.signer
        title = escape(view.envelope.title)
        if signer.status == d.ASSINADO:
            return message_page(200, "Documento assinado", "Sua assinatura já foi registrada.")
        if signer.blocked:
            return message_page(
                403, "Link bloqueado", "Houve tentativas demais. Peça um novo link a quem o enviou."
            )
        cpf_field = (
            '<label for="cpf">CPF</label><input id="cpf" type="text" inputmode="numeric" '
            'autocomplete="off" required>'
            if signer.cpf
            else ""
        )
        nonce = secrets.token_urlsafe(16)
        body = (
            f"<h1>{title}</h1><p>Olá, {escape(signer.name)}. Leia o documento e assine.</p>"
            f'<iframe src="{escape(f"/s/{token}/pdf", quote=True)}" title="Documento"></iframe>'
            '<button id="enviar" type="button">Enviar código por e-mail</button>'
            '<div id="msg" class="msg" role="status">'
            "Para assinar, peça o código de verificação.</div>"
            '<form id="aceite" hidden><label for="codigo">Código de 6 dígitos</label>'
            '<input id="codigo" type="text" inputmode="numeric" pattern="\\d{6}" maxlength="6" '
            'autocomplete="one-time-code" required>'
            '<label for="nome">Seu nome completo</label>'
            '<input id="nome" type="text" autocomplete="off" required>'
            f"{cpf_field}"
            f"<p><small>{escape(d.ACCEPT_TEXT)}</small></p>"
            '<button type="submit">Li e concordo — assinar</button></form>'
            f'<script nonce="{nonce}">{_SCRIPT}</script>'
        )
        return HTMLResponse(
            _document(view.envelope.title, body, nonce),
            headers={"Content-Security-Policy": _csp(nonce)},
        )

    @router.get("/{token}/pdf")
    def pdf(token: str) -> Response:
        throttle(token, "pdf", 30, 60)
        return Response(
            signing.original_pdf(token),
            media_type="application/pdf",
            headers={
                "Content-Disposition": 'inline; filename="documento.pdf"',
                "Content-Security-Policy": "frame-ancestors 'self'",
            },
        )

    @router.post("/{token}/codigo", status_code=202)
    def code(token: str, _: CodeIn) -> dict[str, str]:
        throttle(token, "codigo", 10, 60)
        signing.request_code(token)
        return {"status": "enviado"}

    @router.post("/{token}/aceite")
    def accept(
        token: str, body: AcceptIn, request: Request, background: BackgroundTasks
    ) -> dict[str, str]:
        throttle(token, "aceite", 10, 60)
        ctx = RequestContext(
            ip=get_ip(request),
            user_agent=request.headers.get("user-agent", "")[:300],
            now=datetime.now(UTC),
        )
        result = signing.accept(token, body.codigo, body.nome, body.cpf, ctx)
        if result.finalized:
            background.add_task(callback.notify, result.envelope)
        return {"status": "assinado"}

    return router
