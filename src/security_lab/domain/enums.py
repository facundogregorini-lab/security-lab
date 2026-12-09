"""Enumeraciones de dominio compartidas por todas las capas."""

from __future__ import annotations

from enum import StrEnum


class ExperimentMode(StrEnum):
    """Modalidades de experimentación, independientes entre sí.

    - ``TOOLS_ONLY``: solo herramientas convencionales (Semgrep, Trivy, ZAP), sin IA.
    - ``AI_CODE_REVIEW``: la IA analiza código propio en modo de solo lectura, sin
      ver resultados de herramientas.
    - ``TOOLS_PLUS_AI``: herramientas convencionales y, después, la IA enriquece sus
      hallazgos (clasificar, deduplicar, priorizar, remediar) y puede proponer
      hallazgos adicionales.
    """

    TOOLS_ONLY = "tools_only"
    AI_CODE_REVIEW = "ai_code_review"
    TOOLS_PLUS_AI = "tools_plus_ai"


class FindingOrigin(StrEnum):
    """Quién detectó originalmente un hallazgo. Inmutable una vez creado.

    Un modelo solo recibe crédito de detección por hallazgos con origen ``AI``.
    Clasificar o priorizar un hallazgo de herramienta es un *enriquecimiento*
    (registro aparte) y nunca cambia su origen.
    """

    TOOL = "tool"
    AI = "ai"
    HUMAN = "human"


class ProviderKind(StrEnum):
    """Tipo de API del proveedor de inferencia (cómo se habla con él)."""

    OLLAMA = "ollama"
    OPENAI_COMPATIBLE = (
        "openai_compatible"  # vLLM, LM Studio, Together, Groq, OpenRouter, servidores privados…
    )
    OPENAI = "openai"
    ANTHROPIC = "anthropic"


class ProviderTrust(StrEnum):
    """Dónde se procesan los datos. Determina las políticas de envío, no el tipo de API."""

    LOCAL = "local"  # en esta máquina (loopback)
    PRIVATE = "private"  # servidor de inferencia propio/controlado
    EXTERNAL = "external"  # tercero (APIs comerciales, proveedores de pesos abiertos)


class WeightsAvailability(StrEnum):
    OPEN = "open"
    CLOSED = "closed"
