"""Regra de dependência: o miolo não importa framework, driver, biblioteca de PDF nem adaptador."""

from __future__ import annotations

import ast
from pathlib import Path

CORE = ("domain.py", "ports.py", "use_cases.py")
FORBIDDEN = {
    "fastapi", "starlette", "pydantic", "psycopg", "httpx", "jwt", "pypdf", "reportlab",
    "cryptography", "uvicorn",
}  # fmt: skip


def test_miolo_sem_dependencias_de_framework() -> None:
    root = Path(__file__).parent.parent / "src" / "rubrica_service"
    for name in CORE:
        tree = ast.parse((root / name).read_text())
        for node in ast.walk(tree):
            modules = []
            if isinstance(node, ast.Import):
                modules = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom) and node.module:
                modules = [node.module]
            for module in modules:
                assert module.split(".")[0] not in FORBIDDEN, (name, module)
                assert "adapters" not in module, (name, module)
