"""Fixtures de la pasarela de modelos: un transporte HTTP simulado que registra todo."""

from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

import httpx
import pytest

from security_lab.config import Settings
from security_lab.context import AppContext, build_context
from security_lab.domain.enums import ProviderKind, ProviderTrust
from security_lab.llm.http import HttpClient
from security_lab.services.models import ModelInput
from tests.conftest import FakeDNS

Handler = Callable[[httpx.Request], httpx.Response]

FAKE_ANTHROPIC_KEY = "sk-ant-" + "api03-" + "T3stK3y" * 6
FAKE_OPENAI_KEY = "sk-" + "proj-" + "0p3nAiT3st" * 4


@dataclass
class Spy:
    """Transporte que guarda cada petición y responde con ``handler``."""

    handler: Handler
    requests: list[httpx.Request] = field(default_factory=list)

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        return self.handler(request)

    def bodies(self) -> list[dict[str, Any]]:
        return [json.loads(r.content) for r in self.requests if r.content]

    def wire(self) -> str:
        """Todo lo que salió por la red: URL, cabeceras y cuerpos."""
        out = []
        for r in self.requests:
            out.append(str(r.url))
            out.extend(f"{k}: {v}" for k, v in r.headers.items())
            out.append(r.content.decode("utf-8", "replace"))
        return "\n".join(out)


def anthropic_reply(text: str, **extra: Any) -> dict[str, Any]:
    return {
        "id": "msg_test",
        "type": "message",
        "role": "assistant",
        "model": "claude-test",
        "content": [{"type": "text", "text": text}],
        "stop_reason": "end_turn",
        "usage": {"input_tokens": 1000, "output_tokens": 200},
        **extra,
    }


def openai_reply(text: str) -> dict[str, Any]:
    return {
        "id": "c1",
        "model": "gpt-test",
        "choices": [
            {"index": 0, "message": {"role": "assistant", "content": text}, "finish_reason": "stop"}
        ],
        "usage": {"prompt_tokens": 500, "completion_tokens": 100},
    }


def ollama_reply(text: str) -> dict[str, Any]:
    return {
        "model": "qwen2.5-coder:7b",
        "message": {"role": "assistant", "content": text},
        "done": True,
        "done_reason": "stop",
        "prompt_eval_count": 300,
        "eval_count": 50,
    }


def auto_reply(text: str = '{"ok": true}') -> Handler:
    """Responde en el formato del proveedor según la ruta pedida."""

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path.endswith("/v1/messages"):
            return httpx.Response(200, json=anthropic_reply(text))
        if path.endswith("/chat/completions"):
            return httpx.Response(200, json=openai_reply(text))
        if path.endswith("/api/chat"):
            return httpx.Response(200, json=ollama_reply(text))
        return httpx.Response(404, json={"error": "not found"})

    return handler


@pytest.fixture
def spy() -> Spy:
    return Spy(auto_reply())


@pytest.fixture
def llm_ctx(
    settings: Settings, dns: FakeDNS, spy: Spy, monkeypatch: pytest.MonkeyPatch
) -> AppContext:
    monkeypatch.setenv("TEST_ANTHROPIC_KEY", FAKE_ANTHROPIC_KEY)
    monkeypatch.setenv("TEST_OPENAI_KEY", FAKE_OPENAI_KEY)
    http = HttpClient(transport=httpx.MockTransport(spy))
    ctx = build_context(settings, resolver=dns, http=http)
    # Sin esperas reales entre reintentos.
    ctx.gateway._sleep = lambda _s: None
    return ctx


def anthropic_input(**kw: Any) -> ModelInput:
    base: dict[str, Any] = {
        "name": "Claude prueba",
        "provider_kind": ProviderKind.ANTHROPIC,
        "model_name": "claude-test",
        "api_key_env": "TEST_ANTHROPIC_KEY",
        "price_in_per_mtok": 4.0,
        "price_out_per_mtok": 20.0,
    }
    base.update(kw)
    return ModelInput(**base)


def ollama_input(**kw: Any) -> ModelInput:
    base: dict[str, Any] = {
        "name": "Ollama local",
        "provider_kind": ProviderKind.OLLAMA,
        "model_name": "qwen2.5-coder:7b",
        "trust": ProviderTrust.LOCAL,
    }
    base.update(kw)
    return ModelInput(**base)
