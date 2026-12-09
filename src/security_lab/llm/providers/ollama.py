"""Ollama (``/api/chat``), normalmente en esta máquina o en un servidor propio."""

from __future__ import annotations

from typing import Any

from security_lab.llm.core import ChatRequest, ChatResponse, ProviderError
from security_lab.llm.http import HttpClient
from security_lab.llm.providers.base import as_int, check_body, json_instruction


class OllamaProvider:
    def __init__(self, http: HttpClient, base_url: str, api_key: str | None = None) -> None:
        self._http = http
        self._url = f"{base_url}/api/chat"
        self._headers = {"authorization": f"Bearer {api_key}"} if api_key else {}

    def build_body(self, request: ChatRequest) -> dict[str, Any]:
        p = request.params
        options: dict[str, Any] = {"num_predict": p.max_output_tokens}
        if p.temperature is not None:
            options["temperature"] = p.temperature
        if p.top_p is not None:
            options["top_p"] = p.top_p
        if p.seed is not None:
            options["seed"] = p.seed
        body: dict[str, Any] = {
            "model": request.model,
            "stream": False,
            "messages": [
                {
                    "role": "system",
                    "content": f"{request.system}\n\n{json_instruction(request.json_schema)}",
                },
                {"role": "user", "content": request.user},
            ],
            "options": options,
        }
        if p.structured_output == "json_schema":
            body["format"] = request.json_schema
        elif p.structured_output == "json_object":
            body["format"] = "json"
        return check_body(body)

    def complete(self, request: ChatRequest) -> ChatResponse:
        body = self.build_body(request)
        data = self._http.request_json(
            "POST", self._url, headers=self._headers, body=body, timeout_s=request.params.timeout_s
        )
        message = data.get("message")
        if not isinstance(message, dict) or not isinstance(message.get("content"), str):
            raise ProviderError("Respuesta de Ollama sin contenido")
        if message.get("tool_calls"):
            raise ProviderError("El modelo intentó llamar a herramientas; respuesta descartada")
        return ChatResponse(
            text=message["content"],
            tokens_in=as_int(data.get("prompt_eval_count")),
            tokens_out=as_int(data.get("eval_count")),
            model_reported=str(data.get("model") or request.model)[:200],
            finish_reason=str(data.get("done_reason") or "")[:40],
            params_applied=body["options"],
        )
