"""Manifiesto de reproducibilidad de una ejecución de experimento.

Separa las *condiciones* (lo que define un experimento equivalente) de los
*resultados* (lo que se mide). ``equivalence_key`` solo depende de las
condiciones, de modo que repetir un experimento genera ejecuciones con la misma
clave y resultados comparables.
"""

from __future__ import annotations

import hashlib
import json
import platform
import sys
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from security_lab import __version__
from security_lab.domain.enums import ExperimentMode, ProviderKind, ProviderTrust


class _Frozen(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class ModelSpec(_Frozen):
    provider_kind: ProviderKind
    provider_name: str  # p. ej. "ollama-local", "together", "anthropic"
    endpoint_host: str | None = None  # solo host, nunca credenciales ni query string
    trust: ProviderTrust
    model_name: str
    model_version: str | None = None  # versión/fecha exacta informada por el proveedor
    model_digest: str | None = None  # p. ej. digest de Ollama o hash de pesos


class InferenceParams(_Frozen):
    temperature: float | None = None
    top_p: float | None = None
    max_output_tokens: int | None = None
    seed: int | None = None
    extra: dict[str, Any] = Field(default_factory=dict)


class CodeRef(_Frozen):
    name: str
    git_commit: str | None = None
    git_dirty: bool | None = None
    content_sha256: str | None = None  # hash del árbol analizado si no hay git


class ToolVersion(_Frozen):
    name: str
    version: str
    image_digest: str | None = None
    ruleset: str | None = None


class PromptRef(_Frozen):
    prompt_id: str
    version: str
    sha256: str


class Conditions(_Frozen):
    mode: ExperimentMode
    model: ModelSpec | None = None  # None en TOOLS_ONLY
    inference: InferenceParams = InferenceParams()
    code: CodeRef | None = None
    dataset_sha256: str | None = None
    tools: tuple[ToolVersion, ...] = ()
    prompts: tuple[PromptRef, ...] = ()
    pipeline_version: str = __version__


class Results(BaseModel):
    model_config = ConfigDict(extra="forbid")

    tokens_in: int = 0
    tokens_out: int = 0
    wall_time_s: float = 0.0
    tools_time_s: float = 0.0  # lo que tardaron las herramientas (laboratorio)
    cost_usd: float = 0.0
    confirmed_findings: int = 0
    false_positives: int = 0
    human_interventions: int = 0


class RuntimeInfo(_Frozen):
    app_version: str = __version__
    python_version: str = Field(default_factory=lambda: sys.version.split()[0])
    platform: str = Field(default_factory=platform.platform)


class RunManifest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    conditions: Conditions
    runtime: RuntimeInfo = Field(default_factory=RuntimeInfo)
    results: Results = Field(default_factory=Results)

    def equivalence_key(self) -> str:
        payload = self.conditions.model_dump(mode="json")
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()
