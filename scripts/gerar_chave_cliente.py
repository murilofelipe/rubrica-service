"""Gera um par de chaves Ed25519 para um cliente do rubrica-service e IMPRIME (nunca grava arquivo).

Uso: python scripts/gerar_chave_cliente.py <cliente>     (ex.: fitness-api)
"""

from __future__ import annotations

import re
import sys

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

NOME_VALIDO = re.compile(r"^[a-z0-9][a-z0-9-]{1,39}$")


def main(argv: list[str]) -> int:
    if len(argv) != 2 or not NOME_VALIDO.fullmatch(argv[1]):
        print(
            "Uso: python scripts/gerar_chave_cliente.py <cliente>  (ex.: fitness-api)",
            file=sys.stderr,
        )
        return 2
    cliente = argv[1]
    chave = Ed25519PrivateKey.generate()
    privada = chave.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode()
    publica = (
        chave.public_key()
        .public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        .decode()
    )
    print(
        f"# CHAVE PRIVADA de {cliente}: vai para a variável do CLIENTE no Coolify; "
        "nunca para arquivo."
    )
    print(privada)
    print(
        f"# CHAVE PÚBLICA de {cliente}: entra no JSON SERVICE_JWT_PUBLIC_KEYS do rubrica-service, "
        f"na chave '{cliente}'."
    )
    print(publica)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
