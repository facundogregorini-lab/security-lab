"""Alta, edición y prueba de modelos desde la interfaz, sin tocar el código."""

from __future__ import annotations

import math
import re
from dataclasses import dataclass
from typing import Any

from pydantic import BaseModel, ConfigDict, ValidationError
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, sessionmaker

from security_lab.db.models import LLMCall, ModelConfig
from security_lab.domain.enums import ProviderKind, ProviderTrust, WeightsAvailability
from security_lab.llm.core import ModelConfigView, ModelParams, PolicyError
from security_lab.llm.credentials import KeySource, validate_env_name
from security_lab.llm.endpoints import DEFAULT_BASE_URLS, FORCED_EXTERNAL, validate_base_url
from security_lab.llm.gateway import LLMGateway, LLMResult, PromptSpec
from security_lab.llm.registry import KEY_REQUIRED
from security_lab.policies.audit import AuditLog
from security_lab.services._time import now_iso

MODEL_NAME_RE = re.compile(r"^[A-Za-z0-9._:/@+\-]{1,200}$")
MAX_PRICE_PER_MTOK = 1000.0

CONNECTION_PROMPT = PromptSpec(
    prompt_id="connection_test",
    version="1",
    system='Prueba de conexión. Devuelve exactamente {"ok": true}.',
)


class ConnectionCheck(BaseModel):
    model_config = ConfigDict(extra="forbid")
    ok: bool


class ModelConfigError(ValueError):
    """Configuración de modelo no válida."""


@dataclass(frozen=True)
class ModelInput:
    name: str
    provider_kind: ProviderKind
    model_name: str
    base_url: str = ""
    trust: ProviderTrust | None = None
    weights: WeightsAvailability = WeightsAvailability.OPEN
    api_key_env: str | None = None
    params: dict[str, Any] | None = None
    price_in_per_mtok: float = 0.0
    price_out_per_mtok: float = 0.0
    allow_source_code: bool | None = None
    notes: str = ""


@dataclass(frozen=True)
class ModelUsage:
    calls: int
    tokens_in: int
    tokens_out: int
    cost_usd: float


def default_trust(kind: ProviderKind) -> ProviderTrust:
    if kind in FORCED_EXTERNAL:
        return ProviderTrust.EXTERNAL
    if kind == ProviderKind.OLLAMA:
        return ProviderTrust.LOCAL
    return ProviderTrust.PRIVATE


def _view(row: ModelConfig) -> ModelConfigView:
    return ModelConfigView(
        id=row.id,
        name=row.name,
        provider_kind=ProviderKind(row.provider_kind),
        base_url=row.base_url,
        trust=ProviderTrust(row.trust),
        weights=WeightsAvailability(row.weights),
        model_name=row.model_name,
        api_key_env=row.api_key_env,
        params=ModelParams.model_validate(row.params),
        price_in_per_mtok=row.price_in_per_mtok,
        price_out_per_mtok=row.price_out_per_mtok,
        allow_source_code=row.allow_source_code,
        enabled=row.enabled,
        created_by=row.created_by,
        created_at=row.created_at,
        notes=row.notes,
    )


def _price(value: float, label: str) -> float:
    if not math.isfinite(value) or not 0 <= value <= MAX_PRICE_PER_MTOK:
        raise ModelConfigError(f"Precio de {label} no válido (0–{MAX_PRICE_PER_MTOK:g} $/M tokens)")
    return float(value)


def _validate(data: ModelInput) -> dict[str, Any]:
    name = data.name.strip()
    if not 2 <= len(name) <= 80:
        raise ModelConfigError("El nombre debe tener entre 2 y 80 caracteres")
    model_name = data.model_name.strip()
    if not MODEL_NAME_RE.match(model_name):
        raise ModelConfigError("Identificador de modelo no válido")
    kind = data.provider_kind
    trust = data.trust or default_trust(kind)
    weights = WeightsAvailability.CLOSED if kind in FORCED_EXTERNAL else data.weights
    try:
        base_url = validate_base_url(data.base_url or DEFAULT_BASE_URLS[kind], kind, trust)
        api_key_env = validate_env_name(data.api_key_env) if data.api_key_env else None
    except PolicyError as exc:
        raise ModelConfigError(str(exc)) from exc
    if kind in KEY_REQUIRED and not api_key_env:
        raise ModelConfigError("Este proveedor necesita el nombre de la variable con la clave")
    try:
        params = ModelParams.model_validate(data.params or {})
    except ValidationError as exc:
        raise ModelConfigError(f"Parámetros no válidos: {exc.errors()[0]['msg']}") from exc
    # Por defecto, el código fuente solo se envía a modelos en esta máquina o propios.
    allow_code = (
        trust != ProviderTrust.EXTERNAL
        if data.allow_source_code is None
        else data.allow_source_code
    )
    return {
        "name": name,
        "provider_kind": kind.value,
        "base_url": base_url,
        "trust": trust.value,
        "weights": weights.value,
        "model_name": model_name,
        "api_key_env": api_key_env,
        "params": params.model_dump(mode="json"),
        "price_in_per_mtok": _price(data.price_in_per_mtok, "entrada"),
        "price_out_per_mtok": _price(data.price_out_per_mtok, "salida"),
        "allow_source_code": allow_code,
        "notes": data.notes.strip()[:1000],
    }


class ModelService:
    def __init__(
        self,
        sessions: sessionmaker[Session],
        audit: AuditLog,
        gateway: LLMGateway,
        keys: KeySource,
    ) -> None:
        self._sessions = sessions
        self._audit = audit
        self._gateway = gateway
        self._keys = keys

    def create(self, actor: str, data: ModelInput) -> ModelConfigView:
        values = _validate(data)
        now = now_iso()
        try:
            with self._sessions.begin() as s:
                row = ModelConfig(
                    **values, enabled=True, created_by=actor[:100], created_at=now, updated_at=now
                )
                s.add(row)
                s.flush()
                view = _view(row)
        except IntegrityError as exc:
            raise ModelConfigError(f"Ya existe un modelo llamado '{values['name']}'") from exc
        self._audit.record(actor, "model.create", target=f"model:{view.id}", details=_audit(view))
        return view

    def update(self, actor: str, model_id: int, data: ModelInput) -> ModelConfigView:
        values = _validate(data)
        with self._sessions.begin() as s:
            row = s.get(ModelConfig, model_id)
            if row is None:
                raise ModelConfigError("El modelo no existe")
            before = _audit(_view(row))
            for key, value in values.items():
                setattr(row, key, value)
            row.updated_at = now_iso()
            s.flush()
            view = _view(row)
        after = _audit(view)
        changes = {
            k: {"antes": before[k], "despues": v} for k, v in after.items() if before[k] != v
        }
        self._audit.record(actor, "model.update", target=f"model:{model_id}", details=changes)
        return view

    def set_enabled(self, actor: str, model_id: int, enabled: bool) -> ModelConfigView:
        with self._sessions.begin() as s:
            row = s.get(ModelConfig, model_id)
            if row is None:
                raise ModelConfigError("El modelo no existe")
            row.enabled = enabled
            row.updated_at = now_iso()
            s.flush()
            view = _view(row)
        self._audit.record(
            actor, "model.enable" if enabled else "model.disable", target=f"model:{model_id}"
        )
        return view

    def get(self, model_id: int) -> ModelConfigView | None:
        with self._sessions() as s:
            row = s.get(ModelConfig, model_id)
            return _view(row) if row else None

    def list(self, *, only_enabled: bool = False) -> list[ModelConfigView]:
        with self._sessions() as s:
            stmt = select(ModelConfig).order_by(ModelConfig.name)
            if only_enabled:
                stmt = stmt.where(ModelConfig.enabled.is_(True))
            return [_view(r) for r in s.scalars(stmt)]

    def key_status(self, view: ModelConfigView) -> bool | None:
        """``True``/``False`` si la variable tiene valor; ``None`` si no hace falta clave."""
        if not view.api_key_env:
            return None
        return self._keys.is_set(view.api_key_env)

    def usage(self) -> dict[int, ModelUsage]:
        with self._sessions() as s:
            rows = s.execute(
                select(
                    LLMCall.model_config_id,
                    func.count(),
                    func.sum(LLMCall.tokens_in),
                    func.sum(LLMCall.tokens_out),
                    func.sum(LLMCall.cost_usd),
                ).group_by(LLMCall.model_config_id)
            ).all()
        return {
            r[0]: ModelUsage(int(r[1]), int(r[2] or 0), int(r[3] or 0), float(r[4] or 0))
            for r in rows
        }

    def test_connection(self, actor: str, model_id: int) -> LLMResult[ConnectionCheck]:
        view = self.get(model_id)
        if view is None:
            raise ModelConfigError("El modelo no existe")
        self._audit.record(actor, "model.test", target=f"model:{model_id}")
        return self._gateway.complete_structured(
            actor=actor,
            config=view,
            task="connection_test",
            prompt=CONNECTION_PROMPT,
            instructions='Responde {"ok": true}.',
            schema=ConnectionCheck,
            use_cache=False,
        )


def _audit(view: ModelConfigView) -> dict[str, Any]:
    return {
        "name": view.name,
        "provider": view.provider_kind.value,
        "base_url": view.base_url,
        "trust": view.trust.value,
        "model_name": view.model_name,
        "key_variable": view.api_key_env,
        "params": view.params.model_dump(mode="json"),
        "price_in": view.price_in_per_mtok,
        "price_out": view.price_out_per_mtok,
        "allow_source_code": view.allow_source_code,
    }
