"""API de chat compatible con OpenAI (``/chat/completions``).

Sirve para OpenAI y para cualquier servidor compatible: vLLM, LM Studio, llama.cpp,
servidores de inferencia privados y proveedores remotos de modelos abiertos.
"""

from __future__ import annotations

from typing import Any

from security_lab.llm.core import ChatRequest, ChatResponse, ProviderError
from security_lab.llm.http import HttpClient
from security_lab.llm.providers.base import as_int, check_body, json_instruction


class OpenAICompatibleProvider:
    def __init__(
        self,
        http: HttpClient,
        base_url: str,
        api_key: str | None = None,
        *,
        official: bool = False,
    ) -> None:
        self._http = http
        self._url = f"{base_url}/chat/completions"
        self._headers = {"authorization": f"Bearer {api_key}"} if api_key else {}
        # La API oficial usa ``max_completion_tokens``; los servidores compatibles, ``max_tokens``.
        self._max_tokens_field = "max_completion_tokens" if official else "max_tokens"

    def build_body(self, request: ChatRequest) -> dict[str, Any]:
        p = request.params
        body: dict[str, Any] = {
            "model": request.model,
            "messages": [
                {
                    "role": "system",
                    "content": f"{request.system}\n\n{json_instruction(request.json_schema)}",
                },
                {"role": "user", "content": request.user},
            ],
            self._max_tokens_field: p.max_output_tokens,
            "stream": False,
        }
        if p.temperature is not None:
            body["temperature"] = p.temperature
        if p.top_p is not None:
            body["top_p"] = p.top_p
        if p.seed is not None:
            body["seed"] = p.seed
        if p.structured_output == "json_schema":
            body["response_format"] = {
                "type": "json_schema",
                "json_schema": {"name": "resultado", "schema": request.json_schema},
            }
        elif p.structured_output == "json_object":
            body["response_format"] = {"type": "json_object"}
        return check_body(body)

    def complete(self, request: ChatRequest) -> ChatResponse:
        body = self.build_body(request)
        data = self._http.request_json(
            "POST", self._url, headers=self._headers, body=body, timeout_s=request.params.timeout_s
        )
        choices = data.get("choices")
        if not isinstance(choices, list) or not choices or not isinstance(choices[0], dict):
            raise ProviderError("Respuesta sin 'choices'")
        message = choices[0].get("message") or {}
        if message.get("tool_calls") or message.get("function_call"):
            raise ProviderError("El modelo intentó llamar a herramientas; respuesta descartada")
        if message.get("refusal"):
            raise ProviderError("El modelo rechazó la petición")
        content = message.get("content")
        if not isinstance(content, str):
            raise ProviderError("Respuesta sin contenido de texto")
        usage_raw = data.get("usage")
        usage: dict[str, Any] = usage_raw if isinstance(usage_raw, dict) else {}
        applied = {
            k: body[k]
            for k in ("temperature", "top_p", "seed", self._max_tokens_field)
            if k in body
        }
        return ChatResponse(
            text=content,
            tokens_in=as_int(usage.get("prompt_tokens")),
            tokens_out=as_int(usage.get("completion_tokens")),
            model_reported=str(data.get("model") or request.model)[:200],
            finish_reason=str(choices[0].get("finish_reason") or "")[:40],
            params_applied=applied,
        )
