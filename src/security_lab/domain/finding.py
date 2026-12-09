"""Hallazgo normalizado, común a todas las herramientas.

Todo el contenido procede de informes externos y es **no confiable**: se guarda como
dato, se trunca, se redactan los secretos y nunca se interpreta como instrucción.
"""

from __future__ import annotations

import re
from enum import StrEnum
from html import unescape
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator

from security_lab.policies.redaction import redact_text

MAX_TITLE = 300
MAX_TEXT = 5_000
MAX_EVIDENCE = 2_000
MAX_FIELD = 1_000


class Severity(StrEnum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return list(Severity).index(self)


class LocationKind(StrEnum):
    CODE = "code"
    DEPENDENCY = "dependency"
    URL = "url"


class SourceTool(StrEnum):
    SEMGREP = "semgrep"
    TRIVY = "trivy"
    ZAP = "zap"
    SARIF = "sarif"  # otras herramientas que exportan SARIF
    AI = "ai"  # hallazgo propuesto por un modelo y aceptado por una persona


_TAG_RE = re.compile(r"<[^>]{0,500}>")
_WS_RE = re.compile(r"[ \t]+")
_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def clean_text(value: Any, limit: int = MAX_TEXT, *, strip_html: bool = False) -> str:
    """Convierte a texto plano acotado, sin caracteres de control y con secretos redactados."""
    if value is None:
        return ""
    text = str(value)
    if strip_html:
        text = unescape(_TAG_RE.sub(" ", text))
    text = _CTRL_RE.sub("", text)
    text = _WS_RE.sub(" ", text).strip()
    text = redact_text(text)
    return text if len(text) <= limit else text[: limit - 1] + "…"


_CWE_RE = re.compile(r"CWE[-_ ]?(\d{1,5})", re.IGNORECASE)
_CVE_RE = re.compile(
    r"\b(CVE-\d{4}-\d{4,7}|GHSA(?:-[23456789cfghjmpqrvwx]{4}){3})\b", re.IGNORECASE
)


def extract_cwes(*values: Any) -> list[str]:
    found: set[str] = set()
    for v in values:
        items = v if isinstance(v, list | tuple) else [v]
        for item in items:
            if item is None:
                continue
            s = str(item)
            if s.isdigit() and 0 < int(s) < 100_000:
                found.add(f"CWE-{int(s)}")
            found.update(f"CWE-{int(m)}" for m in _CWE_RE.findall(s))
    return sorted(found, key=lambda c: int(c.split("-")[1]))


def extract_cves(*values: Any) -> list[str]:
    found: set[str] = set()
    for v in values:
        if v:
            found.update(m.upper() for m in _CVE_RE.findall(str(v)))
    return sorted(found)


class NormalizedFinding(BaseModel):
    model_config = ConfigDict(extra="forbid")

    source_tool: SourceTool
    tool_name: str = ""  # p. ej. el driver SARIF concreto
    rule_id: str
    title: str
    description: str = ""
    remediation: str = ""
    severity: Severity
    severity_raw: str = ""
    confidence: str = ""
    cwe: list[str] = Field(default_factory=list)
    cve: list[str] = Field(default_factory=list)
    owasp: list[str] = Field(default_factory=list)
    location_kind: LocationKind
    file_path: str = ""
    line_start: int | None = None
    line_end: int | None = None
    package: str = ""
    installed_version: str = ""
    fixed_version: str = ""
    target: str = ""  # artefacto analizado (imagen, lockfile…)
    url: str = ""
    method: str = ""
    param: str = ""
    evidence: str = ""
    references: list[str] = Field(default_factory=list)
    raw: dict[str, Any] = Field(default_factory=dict)

    @field_validator("rule_id", "title")
    @classmethod
    def _required(cls, v: str) -> str:
        if not v.strip():
            raise ValueError("campo obligatorio vacío")
        return v

    @field_validator("line_start", "line_end")
    @classmethod
    def _line(cls, v: int | None) -> int | None:
        if v is None:
            return None
        return v if 0 < v < 10_000_000 else None
