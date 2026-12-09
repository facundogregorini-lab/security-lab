"""Construye el proveedor adecuado a partir de una configuración guardada."""

from __future__ import annotations

from collections.abc import Callable

from security_lab.domain.enums import ProviderKind
from security_lab.llm.core import ModelConfigView, ProviderError
from security_lab.llm.credentials import KeySource
from security_lab.llm.http import HttpClient
from security_lab.llm.providers.anthropic import AnthropicProvider
from security_lab.llm.providers.base import Provider
from security_lab.llm.providers.ollama import OllamaProvider
from security_lab.llm.providers.openai_compat import OpenAICompatibleProvider

ProviderFactory = Callable[[ModelConfigView, HttpClient, KeySource], Provider]
KEY_REQUIRED = {ProviderKind.OPENAI, ProviderKind.ANTHROPIC}


def build_provider(config: ModelConfigView, http: HttpClient, keys: KeySource) -> Provider:
    api_key = keys.get(config.api_key_env) if config.api_key_env else None
    if config.provider_kind in KEY_REQUIRED and not api_key:
        raise ProviderError(
            f"La variable de entorno {config.api_key_env or '(sin definir)'} no tiene valor"
        )
    match config.provider_kind:
        case ProviderKind.OLLAMA:
            return OllamaProvider(http, config.base_url, api_key)
        case ProviderKind.OPENAI_COMPATIBLE:
            return OpenAICompatibleProvider(http, config.base_url, api_key)
        case ProviderKind.OPENAI:
            return OpenAICompatibleProvider(http, config.base_url, api_key, official=True)
        case ProviderKind.ANTHROPIC:
            return AnthropicProvider(http, config.base_url, api_key)
    raise ProviderError(f"Proveedor no soportado: {config.provider_kind}")
