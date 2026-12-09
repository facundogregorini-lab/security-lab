"""Anthropic Messages API (``/v1/messages``) mediante HTTP directo.

Se usa HTTP directo en lugar del SDK oficial para que todo el tráfico de red pase por
un único módulo auditado (``llm/http.py``) con las mismas restricciones que el resto
de proveedores, y para garantizar que nunca se envían herramientas.

Versión de API ``2026-10-21``: los parámetros de muestreo (``temperature``, ``top_p``)
ya no se aceptan, así que no se envían y el manifiesto los registra como no aplicados.
La salida estructurada usa ``output_config.format`` con un esquema JSON; la
profundidad de razonamiento se controla con ``output_config.effort``.
"""

from __future__ import annotations

from typing import Any

from security_lab.llm.core import ChatRequest, ChatResponse, ProviderError
from security_lab.llm.http import HttpClient
from security_lab.llm.providers.base import as_int, check_body, json_instruction

API_VERSION = "2026-10-21"


class AnthropicProvider:
    def __init__(self, http: HttpClient, base_url: str, api_key: str | None) -> None:
        if not api_key:
            raise ProviderError("Falta la clave de API de Anthropic")
        self._http = http
        self._url = f"{base_url}/v1/messages"
        self._headers = {"x-api-key": api_key, "anthropic-version": API_VERSION}

    def build_body(self, request: ChatRequest) -> dict[str, Any]:
        p = request.params
        system = request.system
        output_config: dict[str, Any] = {}
        if p.structured_output == "json_schema":
            output_config["format"] = {"type": "json_schema", "schema": request.json_schema}
        else:
            system = f"{system}\n\n{json_instruction(request.json_schema)}"
        if p.effort:
            output_config["effort"] = p.effort
        body: dict[str, Any] = {
            "model": request.model,
            "max_tokens": p.max_output_tokens,
            "system": system,
            "messages": [{"role": "user", "content": request.user}],
        }
        if output_config:
            body["output_config"] = output_config
        return check_body(body)

    def complete(self, request: ChatRequest) -> ChatResponse:
        body = self.build_body(request)
        data = self._http.request_json(
            "POST", self._url, headers=self._headers, body=body, timeout_s=request.params.timeout_s
        )
        stop_reason = str(data.get("stop_reason") or "")
        if stop_reason == "refusal":
            raise ProviderError("El modelo rechazó la petición (stop_reason=refusal)")
        content = data.get("content")
        if not isinstance(content, list):
            raise ProviderError("Respuesta sin 'content'")
        if any(isinstance(b, dict) and b.get("type") == "tool_use" for b in content):
            raise ProviderError("El modelo intentó llamar a herramientas; respuesta descartada")
        text = "".join(
            b["text"]
            for b in content
            if isinstance(b, dict) and b.get("type") == "text" and isinstance(b.get("text"), str)
        )
        usage_raw = data.get("usage")
        usage: dict[str, Any] = usage_raw if isinstance(usage_raw, dict) else {}
        tokens_in = (
            as_int(usage.get("input_tokens"))
            + as_int(usage.get("cache_creation_input_tokens"))
            + as_int(usage.get("cache_read_input_tokens"))
        )
        applied: dict[str, Any] = {"max_tokens": body["max_tokens"]}
        if request.params.effort:
            applied["effort"] = request.params.effort
        ignored = [
            k for k in ("temperature", "top_p", "seed") if getattr(request.params, k) is not None
        ]
        if ignored:
            applied["no_aplicados"] = ignored
        return ChatResponse(
            text=text,
            tokens_in=tokens_in,
            tokens_out=as_int(usage.get("output_tokens")),
            model_reported=str(data.get("model") or request.model)[:200],
            finish_reason=stop_reason[:40],
            params_applied=applied,
        )
