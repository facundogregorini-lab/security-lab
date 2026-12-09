"""Tipos comunes de la pasarela de modelos."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from security_lab.domain.enums import ProviderKind, ProviderTrust, WeightsAvailability


class ProviderError(RuntimeError):
    """Fallo al hablar con un proveedor. ``retryable`` indica si tiene sentido reintentar."""

    def __init__(self, message: str, *, retryable: bool = False, status: int | None = None):
        super().__init__(message)
        self.retryable = retryable
        self.status = status


class PolicyError(RuntimeError):
    """La llamada infringe una política de seguridad y no se envía."""


class ModelParams(BaseModel):
    """Parámetros de inferencia configurables. ``None`` = valor por defecto del proveedor."""

    model_config = ConfigDict(extra="forbid")

    temperature: float | None = Field(default=None, ge=0, le=2)
    top_p: float | None = Field(default=None, gt=0, le=1)
    max_output_tokens: int = Field(default=4096, ge=16, le=64_000)
    seed: int | None = Field(default=None, ge=0, le=2**31 - 1)
    effort: str | None = Field(default=None, pattern=r"^(low|medium|high|xhigh|max)$")
    timeout_s: float = Field(default=120.0, gt=0, le=900)
    # json_schema: salida restringida por esquema; json_object: solo JSON; prompt: instrucciones
    structured_output: str = Field(
        default="json_schema", pattern=r"^(json_schema|json_object|prompt)$"
    )


@dataclass(frozen=True)
class ModelConfigView:
    id: int
    name: str
    provider_kind: ProviderKind
    base_url: str
    trust: ProviderTrust
    weights: WeightsAvailability
    model_name: str
    api_key_env: str | None
    params: ModelParams
    price_in_per_mtok: float
    price_out_per_mtok: float
    allow_source_code: bool
    enabled: bool
    created_by: str
    created_at: str
    notes: str = ""

    @property
    def endpoint_host(self) -> str:
        from urllib.parse import urlsplit

        return urlsplit(self.base_url).hostname or ""


@dataclass(frozen=True)
class ChatRequest:
    """Una única consulta: instrucciones de sistema y un mensaje de usuario. Sin herramientas."""

    model: str
    system: str
    user: str
    json_schema: dict[str, Any]
    params: ModelParams


@dataclass(frozen=True)
class ChatResponse:
    text: str
    tokens_in: int
    tokens_out: int
    model_reported: str
    finish_reason: str
    params_applied: dict[str, Any] = field(default_factory=dict)
