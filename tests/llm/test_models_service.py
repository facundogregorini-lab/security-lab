"""Alta, edición y activación de modelos, siempre auditadas."""

from __future__ import annotations

import pytest

from security_lab.context import AppContext
from security_lab.domain.enums import ProviderKind, ProviderTrust, WeightsAvailability
from security_lab.services.models import ModelConfigError
from tests.llm.conftest import anthropic_input, ollama_input


def test_defaults_per_provider(llm_ctx: AppContext) -> None:
    claude = llm_ctx.models.create("tester", anthropic_input())
    assert claude.trust == ProviderTrust.EXTERNAL
    assert claude.weights == WeightsAvailability.CLOSED
    assert claude.base_url == "https://api.anthropic.com"
    local = llm_ctx.models.create("tester", ollama_input())
    assert local.base_url == "http://127.0.0.1:11434"
    assert local.trust == ProviderTrust.LOCAL and local.weights == WeightsAvailability.OPEN


def test_validation_errors(llm_ctx: AppContext) -> None:
    with pytest.raises(ModelConfigError):
        llm_ctx.models.create("tester", anthropic_input(name="x"))
    with pytest.raises(ModelConfigError):
        llm_ctx.models.create("tester", anthropic_input(model_name="modelo con espacios"))
    with pytest.raises(ModelConfigError):
        llm_ctx.models.create("tester", anthropic_input(api_key_env=None))
    with pytest.raises(ModelConfigError):
        llm_ctx.models.create("tester", anthropic_input(price_in_per_mtok=-1))
    with pytest.raises(ModelConfigError):
        llm_ctx.models.create("tester", anthropic_input(params={"temperature": 5}))
    with pytest.raises(ModelConfigError):
        llm_ctx.models.create("tester", anthropic_input(trust=ProviderTrust.LOCAL))
    llm_ctx.models.create("tester", anthropic_input())
    with pytest.raises(ModelConfigError, match="Ya existe"):
        llm_ctx.models.create("tester", anthropic_input())


def test_update_records_changes(llm_ctx: AppContext) -> None:
    m = llm_ctx.models.create("tester", anthropic_input())
    llm_ctx.models.update("tester", m.id, anthropic_input(price_in_per_mtok=2.0))
    entry = llm_ctx.audit.recent(limit=1, action_prefix="model.")[0]
    assert entry.action == "model.update"
    assert entry.details == {"price_in": {"antes": 4.0, "despues": 2.0}}


def test_enable_disable_and_listing(llm_ctx: AppContext) -> None:
    a = llm_ctx.models.create("tester", anthropic_input())
    b = llm_ctx.models.create("tester", ollama_input())
    llm_ctx.models.set_enabled("tester", a.id, False)
    assert [m.id for m in llm_ctx.models.list(only_enabled=True)] == [b.id]
    assert len(llm_ctx.models.list()) == 2
    actions = [e.action for e in llm_ctx.audit.recent(limit=10, action_prefix="model.")]
    assert "model.disable" in actions and actions.count("model.create") == 2


def test_connection_test_is_audited(llm_ctx: AppContext) -> None:
    m = llm_ctx.models.create("tester", ollama_input())
    result = llm_ctx.models.test_connection("tester", m.id)
    assert result.ok and result.output is not None and result.output.ok
    actions = [e.action for e in llm_ctx.audit.recent(limit=5)]
    assert actions[:2] == ["llm.call", "model.test"]


def test_private_server_with_optional_key(llm_ctx: AppContext) -> None:
    m = llm_ctx.models.create(
        "tester",
        anthropic_input(
            name="vLLM propio",
            provider_kind=ProviderKind.OPENAI_COMPATIBLE,
            base_url="http://10.0.0.8:8000/v1",
            api_key_env=None,
            price_in_per_mtok=0,
            price_out_per_mtok=0,
        ),
    )
    assert m.trust == ProviderTrust.PRIVATE and m.allow_source_code is True
    assert llm_ctx.models.key_status(m) is None
    assert llm_ctx.models.test_connection("tester", m.id).ok
