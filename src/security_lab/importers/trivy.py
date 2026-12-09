"""Trivy: salida ``trivy ... --format json`` (vulnerabilidades, configuraciones y secretos)."""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

from security_lab.domain.finding import (
    MAX_FIELD,
    MAX_TITLE,
    LocationKind,
    Severity,
    SourceTool,
    clean_text,
    extract_cves,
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
from security_lab.policies.redaction import REDACTED

SEVERITY = {
    "CRITICAL": Severity.CRITICAL,
    "HIGH": Severity.HIGH,
    "MEDIUM": Severity.MEDIUM,
    "LOW": Severity.LOW,
    "UNKNOWN": Severity.INFO,
}


def looks_like(obj: Any) -> bool:
    return (
        isinstance(obj, dict)
        and isinstance(obj.get("Results"), list)
        and ("SchemaVersion" in obj or "ArtifactName" in obj)
    )


def parse(obj: dict[str, Any], limits: ImportLimits) -> ParsedReport:
    report = ParsedReport(
        tool=SourceTool.TRIVY,
        format="trivy-json",
        tool_version=clean_text(as_dict(obj.get("Trivy")).get("Version"), 50),
    )
    return collect(report, _candidates(obj, limits), limits)


def _sev(value: Any) -> Severity:
    return SEVERITY.get(str(value or "").upper(), Severity.MEDIUM)


def _candidates(obj: dict[str, Any], limits: ImportLimits) -> Iterator[dict[str, Any] | None]:
    artifact = clean_text(obj.get("ArtifactName"), MAX_FIELD)
    for res in as_list(obj.get("Results")):
        res = as_dict(res)
        target = clean_text(res.get("Target"), MAX_FIELD)
        for v in as_list(res.get("Vulnerabilities")):
            v = as_dict(v)
            vid = clean_text(v.get("VulnerabilityID"), 80)
            if not vid or not v.get("PkgName"):
                yield None
                continue
            yield {
                "source_tool": SourceTool.TRIVY,
                "tool_name": "trivy",
                "rule_id": vid,
                "title": clean_text(v.get("Title") or f"{vid} en {v.get('PkgName')}", MAX_TITLE),
                "description": clean_text(v.get("Description")),
                "remediation": (
                    f"Actualizar {clean_text(v.get('PkgName'), 200)} a "
                    f"{clean_text(v.get('FixedVersion'), 200)}"
                    if v.get("FixedVersion")
                    else ""
                ),
                "severity": _sev(v.get("Severity")),
                "severity_raw": str(v.get("Severity", "")),
                "cwe": extract_cwes(as_list(v.get("CweIDs"))),
                "cve": extract_cves(vid) or [],
                "location_kind": LocationKind.DEPENDENCY,
                "package": clean_text(v.get("PkgName"), 200),
                "installed_version": clean_text(v.get("InstalledVersion"), 100),
                "fixed_version": clean_text(v.get("FixedVersion"), 200),
                "target": target or artifact,
                "file_path": clean_text(v.get("PkgPath"), MAX_FIELD),
                "references": [clean_text(v.get("PrimaryURL"), 500)] if v.get("PrimaryURL") else [],
                "raw": safe_raw(v, limits),
            }
        for m in as_list(res.get("Misconfigurations")):
            m = as_dict(m)
            mid = clean_text(m.get("AVDID") or m.get("ID"), 80)
            if not mid:
                yield None
                continue
            cause = as_dict(m.get("CauseMetadata"))
            yield {
                "source_tool": SourceTool.TRIVY,
                "tool_name": "trivy",
                "rule_id": mid,
                "title": clean_text(m.get("Title") or mid, MAX_TITLE),
                "description": clean_text(m.get("Description") or m.get("Message")),
                "remediation": clean_text(m.get("Resolution")),
                "severity": _sev(m.get("Severity")),
                "severity_raw": str(m.get("Severity", "")),
                "location_kind": LocationKind.CODE,
                "file_path": target,
                "line_start": to_int(cause.get("StartLine")),
                "line_end": to_int(cause.get("EndLine")),
                "references": [clean_text(m.get("PrimaryURL"), 500)] if m.get("PrimaryURL") else [],
                "raw": safe_raw(m, limits),
            }
        for s in as_list(res.get("Secrets")):
            s = as_dict(s)
            rid = clean_text(s.get("RuleID"), 120)
            if not rid:
                yield None
                continue
            # El valor del secreto nunca se conserva: ni en evidencia ni en el registro original.
            raw = {k: v for k, v in s.items() if k not in {"Match", "Code"}}
            yield {
                "source_tool": SourceTool.TRIVY,
                "tool_name": "trivy",
                "rule_id": f"secret:{rid}",
                "title": clean_text(s.get("Title") or f"Secreto expuesto ({rid})", MAX_TITLE),
                "description": f"Categoría: {clean_text(s.get('Category'), 100)}",
                "remediation": "Revocar el secreto, eliminarlo del repositorio y del historial.",
                "severity": _sev(s.get("Severity")),
                "severity_raw": str(s.get("Severity", "")),
                "cwe": ["CWE-798"],
                "location_kind": LocationKind.CODE,
                "file_path": target,
                "line_start": to_int(s.get("StartLine")),
                "line_end": to_int(s.get("EndLine")),
                "evidence": REDACTED,
                "raw": safe_raw(raw, limits),
            }
