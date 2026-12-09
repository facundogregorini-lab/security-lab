"""Semgrep: salida ``semgrep --json``."""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

from security_lab.domain.finding import (
    MAX_EVIDENCE,
    MAX_FIELD,
    MAX_TITLE,
    LocationKind,
    Severity,
    SourceTool,
    clean_text,
    extract_cwes,
)
from security_lab.importers.base import (
    ImportLimits,
    ParsedReport,
    as_dict,
    as_list,
    collect,
    safe_raw,
    to_int,
)

SEVERITY = {
    "ERROR": Severity.HIGH,
    "WARNING": Severity.MEDIUM,
    "INFO": Severity.LOW,
    "CRITICAL": Severity.CRITICAL,
    "HIGH": Severity.HIGH,
    "MEDIUM": Severity.MEDIUM,
    "LOW": Severity.LOW,
}


def looks_like(obj: Any) -> bool:
    if not isinstance(obj, dict) or not isinstance(obj.get("results"), list):
        return False
    first = obj["results"][0] if obj["results"] else {}
    return "check_id" in as_dict(first) or ("errors" in obj and "paths" in obj)


def parse(obj: dict[str, Any], limits: ImportLimits) -> ParsedReport:
    report = ParsedReport(
        tool=SourceTool.SEMGREP,
        format="semgrep-json",
        tool_version=clean_text(obj.get("version"), 50),
    )
    return collect(report, _candidates(obj, limits), limits)


def _candidates(obj: dict[str, Any], limits: ImportLimits) -> Iterator[dict[str, Any] | None]:
    for item in as_list(obj.get("results")):
        r = as_dict(item)
        extra = as_dict(r.get("extra"))
        meta = as_dict(extra.get("metadata"))
        sev_raw = str(extra.get("severity") or meta.get("impact") or "").upper()
        start, end = as_dict(r.get("start")), as_dict(r.get("end"))
        check_id = clean_text(r.get("check_id"), MAX_FIELD)
        if not check_id or not r.get("path"):
            yield None
            continue
        message = clean_text(extra.get("message"))
        yield {
            "source_tool": SourceTool.SEMGREP,
            "tool_name": "semgrep",
            "rule_id": check_id,
            "title": clean_text(check_id.rsplit(".", 1)[-1].replace("-", " "), MAX_TITLE),
            "description": message,
            "remediation": clean_text(extra.get("fix")),
            "severity": SEVERITY.get(sev_raw, Severity.MEDIUM),
            "severity_raw": sev_raw,
            "confidence": clean_text(meta.get("confidence"), 30).lower(),
            "cwe": extract_cwes(meta.get("cwe")),
            "owasp": [clean_text(o, 120) for o in as_list(meta.get("owasp"))][:10],
            "location_kind": LocationKind.CODE,
            "file_path": clean_text(r.get("path"), MAX_FIELD),
            "line_start": to_int(start.get("line")),
            "line_end": to_int(end.get("line")),
            "evidence": clean_text(extra.get("lines"), MAX_EVIDENCE),
            "references": [clean_text(u, 500) for u in as_list(meta.get("references"))][:10],
            "raw": safe_raw(r, limits),
        }
