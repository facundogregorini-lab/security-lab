"""Pasarela: coste, caché, reintentos, registro inmutable y formato por proveedor."""

from __future__ import annotations

import sqlite3

import httpx
import pytest
from pydantic import BaseModel, ConfigDict

from security_lab.context import AppContext
from security_lab.domain.enums import ProviderKind
from security_lab.llm.gateway import PromptSpec, extract_json, recent_calls, strict_json_schema
from tests.llm.conftest import Spy, anthropic_input, anthropic_reply, ollama_input, openai_reply

PROMPT = PromptSpec("clasificar", "1", "Clasifica el hallazgo.")


class Verdict(BaseModel):
    model_config = ConfigDict(extra="forbid")

    severity: str
    reasons: list[str]


GOOD = '{"severity": "high", "reasons": ["sqli"]}'


def _ask(ctx: AppContext, model_id: int, **kw: object):  # type: ignore[no-untyped-def]
    view = ctx.models.get(model_id)
    assert view is not None
    return ctx.gateway.complete_structured(
        actor="tester",
        config=view,
        task="classify",
        prompt=PROMPT,
        instructions="Clasifica.",
        schema=Verdict,
        **kw,  # type: ignore[arg-type]
    )


def test_cost_from_prices_and_tokens(llm_ctx: AppContext, spy: Spy) -> None:
    spy.handler = lambda _r: httpx.Response(200, json=anthropic_reply(GOOD))
    m = llm_ctx.models.create("tester", anthropic_input())  # 4 $ / 20 $ por millón
    r = _ask(llm_ctx, m.id)
    assert r.ok and r.output.severity == "high"
    assert (r.tokens_in, r.tokens_out) == (1000, 200)
    assert r.cost_usd == pytest.approx(1000 * 4 / 1e6 + 200 * 20 / 1e6)
    usage = llm_ctx.models.usage()[m.id]
    assert usage.calls == 1 and usage.cost_usd == pytest.approx(r.cost_usd)


def test_cache_hit_costs_nothing_and_skips_network(llm_ctx: AppContext, spy: Spy) -> None:
    spy.handler = lambda _r: httpx.Response(200, json=anthropic_reply(GOOD))
    m = llm_ctx.models.create("tester", anthropic_input())
    first, second = _ask(llm_ctx, m.id), _ask(llm_ctx, m.id)
    assert len(spy.requests) == 1
    assert not first.cache_hit and second.cache_hit
    assert second.cost_usd == 0 and second.output == first.output
    _ask(llm_ctx, m.id, use_cache=False)
    assert len(spy.requests) == 2


def test_retries_invalid_json_then_succeeds(llm_ctx: AppContext, spy: Spy) -> None:
    replies = iter(["no es json", '{"severity": 3}', GOOD])
    spy.handler = lambda _r: httpx.Response(200, json=anthropic_reply(next(replies)))
    m = llm_ctx.models.create("tester", anthropic_input())
    r = _ask(llm_ctx, m.id)
    assert r.ok and r.attempts == 3
    assert r.tokens_in == 3000  # se cobran todos los intentos


def test_gives_up_after_invalid_retries(llm_ctx: AppContext, spy: Spy) -> None:
    spy.handler = lambda _r: httpx.Response(200, json=anthropic_reply("nada"))
    m = llm_ctx.models.create("tester", anthropic_input())
    r = _ask(llm_ctx, m.id)
    assert not r.ok and r.attempts == 3 and "JSON" in r.error
    call = recent_calls(llm_ctx.sessions, 1)[0]
    assert call.valid is False and call.response_text == "nada"


def test_transient_errors_are_retried(llm_ctx: AppContext, spy: Spy) -> None:
    statuses = iter([529, 503])

    def handler(_r: httpx.Request) -> httpx.Response:
        status = next(statuses, 200)
        if status != 200:
            return httpx.Response(status, json={"error": {"message": "overloaded"}})
        return httpx.Response(200, json=anthropic_reply(GOOD))

    spy.handler = handler
    m = llm_ctx.models.create("tester", anthropic_input())
    assert _ask(llm_ctx, m.id).ok
    assert len(spy.requests) == 3


def test_auth_errors_are_not_retried(llm_ctx: AppContext, spy: Spy) -> None:
    spy.handler = lambda _r: httpx.Response(401, json={"error": {"message": "invalid x-api-key"}})
    m = llm_ctx.models.create("tester", anthropic_input())
    r = _ask(llm_ctx, m.id)
    assert not r.ok and "401" in r.error and len(spy.requests) == 1


def test_missing_key_fails_without_network(llm_ctx: AppContext, spy: Spy, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.delenv("TEST_ANTHROPIC_KEY")
    m = llm_ctx.models.create("tester", anthropic_input())
    r = _ask(llm_ctx, m.id)
    assert not r.ok and "TEST_ANTHROPIC_KEY" in r.error
    assert spy.requests == []
    assert llm_ctx.models.key_status(m) is False


def test_refusal_is_reported(llm_ctx: AppContext, spy: Spy) -> None:
    spy.handler = lambda _r: httpx.Response(
        200, json=anthropic_reply("", stop_reason="refusal", content=[])
    )
    m = llm_ctx.models.create("tester", anthropic_input())
    r = _ask(llm_ctx, m.id)
    assert not r.ok and "rechaz" in r.error


def test_llm_calls_are_append_only(llm_ctx: AppContext) -> None:
    m = llm_ctx.models.create("tester", anthropic_input())
    llm_ctx.models.test_connection("tester", m.id)
    con = sqlite3.connect(llm_ctx.settings.db_path)
    with pytest.raises(sqlite3.IntegrityError):
        con.execute("UPDATE llm_calls SET cost_usd = 0")
    with pytest.raises(sqlite3.IntegrityError):
        con.execute("DELETE FROM llm_calls")


def test_anthropic_request_shape(llm_ctx: AppContext, spy: Spy) -> None:
    spy.handler = lambda _r: httpx.Response(200, json=anthropic_reply(GOOD))
    m = llm_ctx.models.create(
        "tester",
        anthropic_input(params={"temperature": 0.2, "effort": "low", "max_output_tokens": 2000}),
    )
    r = _ask(llm_ctx, m.id)
    req = spy.requests[0]
    body = spy.bodies()[0]
    assert str(req.url) == "https://api.anthropic.com/v1/messages"
    assert req.headers["anthropic-version"] == "2026-10-21"
    assert body["max_tokens"] == 2000
    assert body["output_config"]["effort"] == "low"
    fmt = body["output_config"]["format"]
    assert fmt["type"] == "json_schema" and fmt["schema"]["additionalProperties"] is False
    # La versión de API actual rechaza los parámetros de muestreo: no se envían.
    assert "temperature" not in body and "top_p" not in body
    call = recent_calls(llm_ctx.sessions, 1)[0]
    assert call.params_applied["no_aplicados"] == ["temperature"]
    assert r.model_reported == "claude-test"


def test_openai_request_shape(llm_ctx: AppContext, spy: Spy) -> None:
    spy.handler = lambda _r: httpx.Response(200, json=openai_reply(GOOD))
    m = llm_ctx.models.create(
        "tester",
        anthropic_input(
            name="OpenAI",
            provider_kind=ProviderKind.OPENAI,
            model_name="gpt-test",
            api_key_env="TEST_OPENAI_KEY",
            params={"temperature": 0, "seed": 7},
        ),
    )
    r = _ask(llm_ctx, m.id)
    body = spy.bodies()[0]
    assert str(spy.requests[0].url) == "https://api.openai.com/v1/chat/completions"
    assert body["temperature"] == 0 and body["seed"] == 7
    assert "max_completion_tokens" in body
    assert body["response_format"]["type"] == "json_schema"
    assert [msg["role"] for msg in body["messages"]] == ["system", "user"]
    assert (r.tokens_in, r.tokens_out) == (500, 100)


def test_ollama_request_shape(llm_ctx: AppContext, spy: Spy) -> None:
    m = llm_ctx.models.create("tester", ollama_input(params={"temperature": 0, "seed": 1}))
    spy.handler = lambda _r: httpx.Response(
        200,
        json={"model": "q", "message": {"content": GOOD}, "prompt_eval_count": 3, "eval_count": 4},
    )
    r = _ask(llm_ctx, m.id)
    body = spy.bodies()[0]
    assert str(spy.requests[0].url) == "http://127.0.0.1:11434/api/chat"
    assert body["stream"] is False and body["format"]["type"] == "object"
    assert body["options"] == {"num_predict": 4096, "temperature": 0, "seed": 1}
    assert r.ok and r.cost_usd == 0  # modelo local: precio 0 por defecto


def test_compat_json_object_mode(llm_ctx: AppContext, spy: Spy) -> None:
    spy.handler = lambda _r: httpx.Response(200, json=openai_reply(f"```json\n{GOOD}\n```"))
    m = llm_ctx.models.create(
        "tester",
        anthropic_input(
            name="Groq-like",
            provider_kind=ProviderKind.OPENAI_COMPATIBLE,
            base_url="https://api.example-inference.com/openai/v1",
            api_key_env="TEST_OPENAI_KEY",
            params={"structured_output": "json_object"},
        ),
    )
    r = _ask(llm_ctx, m.id)
    body = spy.bodies()[0]
    assert body["response_format"] == {"type": "json_object"}
    assert "max_tokens" in body and "Responde únicamente" in body["messages"][0]["content"]
    assert r.ok


def test_extract_json_variants() -> None:
    assert extract_json('{"a": 1}') == {"a": 1}
    assert extract_json('```json\n{"a": 1}\n```') == {"a": 1}
    assert extract_json('Aquí tienes: {"a": 1} ¡listo!') == {"a": 1}


def test_strict_schema_closes_objects() -> None:
    class Inner(BaseModel):
        x: int

    class Outer(BaseModel):
        inner: Inner

    schema = strict_json_schema(Outer)
    assert schema["additionalProperties"] is False
    assert schema["$defs"]["Inner"]["additionalProperties"] is False


def test_task_schemas_must_forbid_extra_fields(llm_ctx: AppContext) -> None:
    from security_lab.llm.core import PolicyError

    class Loose(BaseModel):
        ok: bool

    m = llm_ctx.models.create("tester", anthropic_input())
    view = llm_ctx.models.get(m.id)
    assert view is not None
    with pytest.raises(PolicyError):
        llm_ctx.gateway.complete_structured(
            actor="t", config=view, task="x", prompt=PROMPT, instructions="", schema=Loose
        )
