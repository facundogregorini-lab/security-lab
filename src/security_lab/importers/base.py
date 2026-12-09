"""Utilidades y límites comunes a los importadores.

Los informes son entrada no confiable: se aplican límites de tamaño, profundidad y número
de hallazgos; el JSON se parsea sin ``eval`` y el XML solo con ``defusedxml``.
"""

from __future__ import annotations

import json
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any

from pydantic import ValidationError

from security_lab.domain.finding import NormalizedFinding, SourceTool
from security_lab.policies.redaction import redact_data


class ReportImportError(ValueError):
    """El informe no se puede importar (formato, tamaño o contenido no válidos)."""


@dataclass(frozen=True)
class ImportLimits:
    max_bytes: int = 25 * 1024 * 1024
    max_findings: int = 20_000
    max_depth: int = 64
    max_raw_chars: int = 8_000


@dataclass
class ParsedReport:
    tool: SourceTool
    format: str
    tool_version: str = ""
    findings: list[NormalizedFinding] = field(default_factory=list)
    skipped: int = 0  # entradas ilegibles o incompletas, descartadas
    warnings: list[str] = field(default_factory=list)


def check_depth(value: Any, max_depth: int) -> None:
    """Rechaza estructuras anidadas en exceso (iterativo, sin recursión)."""
    stack: list[tuple[Any, int]] = [(value, 0)]
    while stack:
        node, depth = stack.pop()
        if depth > max_depth:
            raise ReportImportError(f"El informe supera la profundidad máxima ({max_depth})")
        if isinstance(node, dict):
            stack.extend((v, depth + 1) for v in node.values())
        elif isinstance(node, list):
            stack.extend((v, depth + 1) for v in node)


def load_json(data: bytes, limits: ImportLimits) -> Any:
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise ReportImportError("El fichero no está codificado en UTF-8") from exc
    try:
        obj = json.loads(text)
    except RecursionError as exc:
        raise ReportImportError("El JSON está anidado en exceso") from exc
    except json.JSONDecodeError as exc:
        raise ReportImportError(f"JSON no válido (línea {exc.lineno})") from exc
    check_depth(obj, limits.max_depth)
    return obj


def safe_raw(obj: Any, limits: ImportLimits) -> dict[str, Any]:
    """Copia redactada y acotada del registro original, para conservar trazabilidad."""
    redacted = redact_data(obj)
    text = json.dumps(redacted, ensure_ascii=False, default=str)
    if len(text) > limits.max_raw_chars:
        return {"_truncated": True, "preview": text[: limits.max_raw_chars]}
    return redacted if isinstance(redacted, dict) else {"value": redacted}


def as_dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def as_list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


def to_int(value: Any) -> int | None:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def collect(
    report: ParsedReport, candidates: Iterable[dict[str, Any] | None], limits: ImportLimits
) -> ParsedReport:
    """Valida cada candidato; descarta los inválidos y aplica el máximo de hallazgos."""
    for candidate in candidates:
        if len(report.findings) >= limits.max_findings:
            raise ReportImportError(
                f"El informe supera el máximo de {limits.max_findings} hallazgos"
            )
        if candidate is None:
            report.skipped += 1
            continue
        try:
            report.findings.append(NormalizedFinding(**candidate))
        except (ValidationError, TypeError):
            report.skipped += 1
    if report.skipped:
        report.warnings.append(f"{report.skipped} entradas incompletas o ilegibles descartadas")
    return report
