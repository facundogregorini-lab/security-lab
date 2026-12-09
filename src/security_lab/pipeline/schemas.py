"""Esquemas de salida de las tareas de IA.

Todos prohíben campos extra y acotan longitudes y listas: la única forma en que un
modelo influye en el sistema es devolviendo datos que cumplan estos esquemas, que
después revisa una persona.
"""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

SeverityLiteral = Literal["critical", "high", "medium", "low", "info"]
REF_PATTERN = r"^H[0-9]{1,4}$"


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class TriageItem(_Strict):
    ref: str = Field(pattern=REF_PATTERN)
    verdict: Literal["true_positive", "false_positive", "uncertain"]
    severity: SeverityLiteral
    priority: int = Field(ge=1, le=5)
    cwe: str | None = Field(default=None, pattern=r"^CWE-[0-9]{1,5}$")
    rationale: str = Field(max_length=1500)
    remediation: str = Field(max_length=4000)
    same_issue_as: list[str] = Field(default_factory=list, max_length=20)


class TriageOutput(_Strict):
    items: list[TriageItem] = Field(max_length=100)


class CodeFindingOut(_Strict):
    file: str = Field(min_length=1, max_length=500)
    line_start: int = Field(ge=1, le=10_000_000)
    line_end: int | None = Field(default=None, ge=1, le=10_000_000)
    title: str = Field(min_length=3, max_length=200)
    cwe: str | None = Field(default=None, pattern=r"^CWE-[0-9]{1,5}$")
    severity: SeverityLiteral
    description: str = Field(max_length=3000)
    remediation: str = Field(max_length=4000)
    evidence: str = Field(default="", max_length=800)


class CodeReviewOutput(_Strict):
    findings: list[CodeFindingOut] = Field(max_length=50)
