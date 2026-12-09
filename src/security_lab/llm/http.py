"""Cliente HTTP restringido. Es el único módulo autorizado a abrir conexiones de red.

* Solo ``POST`` y ``GET`` de JSON hacia la URL base de un modelo configurado.
* Sin redirecciones (``follow_redirects=False``): una redirección no puede desviar el
  tráfico, ni las credenciales, a otro destino.
* ``trust_env=False``: no se leen proxies ni ``.netrc`` del entorno.
* TLS verificado siempre; tiempo de espera y tamaño máximo de respuesta acotados.
* Los modelos nunca llaman a este módulo: lo usan los proveedores, que a su vez solo
  invoca la pasarela con peticiones construidas por código propio.
"""

from __future__ import annotations

import json
from typing import Any

import httpx

from security_lab.llm.core import ProviderError

MAX_RESPONSE_BYTES = 4 * 1024 * 1024
RETRYABLE_STATUS = {408, 409, 425, 429, 500, 502, 503, 504, 529}


class HttpClient:
    def __init__(self, transport: httpx.BaseTransport | None = None) -> None:
        self._transport = transport

    def _client(self, timeout_s: float) -> httpx.Client:
        return httpx.Client(
            transport=self._transport,
            follow_redirects=False,
            trust_env=False,
            verify=True,
            timeout=httpx.Timeout(timeout_s, connect=min(10.0, timeout_s)),
            headers={"user-agent": "security-lab"},
        )

    def request_json(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        body: dict[str, Any] | None = None,
        timeout_s: float = 120.0,
    ) -> dict[str, Any]:
        if method not in {"GET", "POST"}:
            raise ProviderError(f"Método no permitido: {method}")
        try:
            with (
                self._client(timeout_s) as client,
                client.stream(method, url, headers=headers, json=body) as resp,
            ):
                data = bytearray()
                for chunk in resp.iter_bytes():
                    data.extend(chunk)
                    if len(data) > MAX_RESPONSE_BYTES:
                        raise ProviderError("La respuesta supera el tamaño máximo permitido")
                status = resp.status_code
        except httpx.TimeoutException as exc:
            raise ProviderError("Tiempo de espera agotado", retryable=True) from exc
        except httpx.ConnectError as exc:
            raise ProviderError(
                "No se pudo conectar con el servidor (¿está arrancado y es correcta la URL?)",
                retryable=True,
            ) from exc
        except httpx.HTTPError as exc:
            raise ProviderError(f"Error de conexión: {type(exc).__name__}", retryable=True) from exc

        if 300 <= status < 400:
            raise ProviderError(f"Redirección rechazada (HTTP {status})", status=status)
        if status >= 400:
            raise ProviderError(
                f"HTTP {status}: {_error_message(bytes(data))}",
                retryable=status in RETRYABLE_STATUS,
                status=status,
            )
        try:
            parsed = json.loads(data.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ProviderError("La respuesta del proveedor no es JSON") from exc
        if not isinstance(parsed, dict):
            raise ProviderError("La respuesta del proveedor no es un objeto JSON")
        return parsed


def _error_message(data: bytes) -> str:
    """Mensaje de error breve; nunca se devuelve el cuerpo completo."""
    try:
        parsed = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return "respuesta no JSON"
    err = parsed.get("error") if isinstance(parsed, dict) else None
    if isinstance(err, dict):
        msg = err.get("message") or err.get("type") or ""
    elif isinstance(err, str):
        msg = err
    else:
        msg = ""
    return str(msg)[:300] or "sin detalle"
