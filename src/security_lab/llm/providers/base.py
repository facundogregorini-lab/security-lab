"""Interfaz común de proveedores.

Un proveedor traduce una ``ChatRequest`` (sistema + un mensaje de usuario + esquema
JSON) al formato de su API y devuelve texto y uso de tokens. Ninguno envía
definiciones de herramientas ni funciones: el modelo solo puede devolver texto, que
la pasarela valida como datos.
"""

from __future__ import annotations

from typing import Any, Protocol

from security_lab.llm.core import ChatRequest, ChatResponse, ProviderError

FORBIDDEN_BODY_KEYS = frozenset(
    {"tools", "tool_choice", "functions", "function_call", "mcp_servers"}
)


class Provider(Protocol):
    def complete(self, request: ChatRequest) -> ChatResponse: ...


def check_body(body: dict[str, Any]) -> dict[str, Any]:
    """Defensa en profundidad: ningún cuerpo de petición puede ofrecer herramientas."""
    bad = FORBIDDEN_BODY_KEYS & body.keys()
    if bad:
        raise ProviderError(f"Petición con campos prohibidos: {sorted(bad)}")
    return body


def as_int(value: Any) -> int:
    return value if isinstance(value, int) and value >= 0 else 0


def json_instruction(schema: dict[str, Any]) -> str:
    import json

    return (
        "Responde únicamente con un objeto JSON válido, sin texto adicional ni bloques de "
        "código, que cumpla este esquema JSON:\n" + json.dumps(schema, ensure_ascii=False)
    )
