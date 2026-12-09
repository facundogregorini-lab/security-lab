"""Proveedor simulado para tests: no abre red y registra cada petición recibida."""

from __future__ import annotations

from collections.abc import Callable

from security_lab.llm.core import ChatRequest, ChatResponse, ProviderError

Responder = Callable[[ChatRequest], str]


class FakeProvider:
    def __init__(self, responses: list[str | Exception] | Responder | None = None) -> None:
        self.requests: list[ChatRequest] = []
        self._responses = responses if responses is not None else ['{"ok": true}']

    def complete(self, request: ChatRequest) -> ChatResponse:
        self.requests.append(request)
        if callable(self._responses):
            text = self._responses(request)
        else:
            if not self._responses:
                raise ProviderError("FakeProvider sin respuestas")
            item = self._responses.pop(0) if len(self._responses) > 1 else self._responses[0]
            if isinstance(item, Exception):
                raise item
            text = item
        return ChatResponse(
            text=text,
            tokens_in=len(request.system + request.user) // 4,
            tokens_out=len(text) // 4,
            model_reported=f"fake/{request.model}",
            finish_reason="stop",
        )
