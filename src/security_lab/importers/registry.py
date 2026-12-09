"""Detección de formato e importación."""

from __future__ import annotations

from security_lab.importers import sarif, semgrep, trivy, zap
from security_lab.importers.base import ImportLimits, ParsedReport, ReportImportError, load_json


def detect_and_parse(data: bytes, limits: ImportLimits | None = None) -> ParsedReport:
    limits = limits or ImportLimits()
    if len(data) > limits.max_bytes:
        raise ReportImportError(
            f"El fichero supera el tamaño máximo ({limits.max_bytes // (1024 * 1024)} MB)"
        )
    head = data.lstrip()[:200]
    if head.startswith(b"<"):
        return zap.parse_xml(data, limits)
    obj = load_json(data, limits)
    if sarif.looks_like(obj):
        return sarif.parse(obj, limits)
    if semgrep.looks_like(obj):
        return semgrep.parse(obj, limits)
    if trivy.looks_like(obj):
        return trivy.parse(obj, limits)
    if zap.looks_like_json(obj):
        return zap.parse_json(obj, limits)
    raise ReportImportError(
        "Formato no reconocido. Se admiten: Semgrep (JSON o SARIF), Trivy (JSON) y "
        "OWASP ZAP (JSON o XML)."
    )
