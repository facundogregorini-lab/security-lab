"""Conceptos del pipeline de IA: ejecuciones, sugerencias y atribución."""

from __future__ import annotations

from enum import StrEnum


class AITask(StrEnum):
    TRIAGE = "triage"  # clasificar, priorizar, remediar y proponer fusiones
    CODE_REVIEW = "code_review"  # revisar código propio en solo lectura


class SuggestionKind(StrEnum):
    TRIAGE = "triage"  # enriquecimiento de un hallazgo existente
    NEW_FINDING = "new_finding"  # hallazgo nuevo propuesto por el modelo


class SuggestionStatus(StrEnum):
    PENDING = "pending"
    NEEDS_HUMAN = "needs_human"  # el modelo no dio una respuesta válida
    ACCEPTED = "accepted"
    REJECTED = "rejected"


class Attribution(StrEnum):
    """A quién se atribuye la detección de un hallazgo propuesto por la IA.

    - ``CREDITED``: detección propia del modelo.
    - ``OVERLAP_TOOL``: el modelo no vio los resultados de herramientas
      (``ai_code_review``) y aun así coincide con uno: cuenta para el modelo y se
      señala la coincidencia.
    - ``DUPLICATE_OF_TOOL``: el modelo había visto los resultados de herramientas
      (``tools_plus_ai``) y el hallazgo coincide con uno: no cuenta para el modelo.
    """

    NOT_APPLICABLE = ""
    CREDITED = "credited"
    OVERLAP_TOOL = "overlap_tool"
    DUPLICATE_OF_TOOL = "duplicate_of_tool"


class RunStatus(StrEnum):
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"


def base_priority(severity: str) -> int:
    """Prioridad determinista (1 = más urgente) a partir de la severidad."""
    return {"critical": 1, "high": 2, "medium": 3, "low": 4}.get(severity, 5)
