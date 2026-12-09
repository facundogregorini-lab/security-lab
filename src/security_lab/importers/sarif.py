"""SARIF 2.1.0 (Semgrep ``--sarif``, CodeQL y otras herramientas)."""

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

LEVEL = {
    "error": Severity.HIGH,
    "warning": Severity.MEDIUM,
    "note": Severity.LOW,
    "none": Severity.INFO,
}


def looks_like(obj: Any) -> bool:
    return (
        isinstance(obj, dict)
        and isinstance(obj.get("runs"), list)
        and ("sarif" in str(obj.get("$schema", "")).lower() or str(obj.get("version")) == "2.1.0")
    )


def _cvss_severity(value: Any) -> Severity | None:
    try:
        score = float(value)
    except (TypeError, ValueError):
        return None
    if score >= 9.0:
        return Severity.CRITICAL
    if score >= 7.0:
        return Severity.HIGH
    if score >= 4.0:
        return Severity.MEDIUM
    if score > 0:
        return Severity.LOW
    return Severity.INFO


def parse(obj: dict[str, Any], limits: ImportLimits) -> ParsedReport:
    runs = as_list(obj.get("runs"))
    driver = as_dict(as_dict(as_dict(runs[0]).get("tool")).get("driver")) if runs else {}
    name = clean_text(driver.get("name"), 60).lower()
    tool = SourceTool.SEMGREP if "semgrep" in name else SourceTool.SARIF
    report = ParsedReport(
        tool=tool,
        format="sarif",
        tool_version=clean_text(driver.get("semanticVersion") or driver.get("version"), 50),
    )
    return collect(report, _candidates(runs, tool, limits), limits)


def _candidates(
    runs: list[Any], tool: SourceTool, limits: ImportLimits
) -> Iterator[dict[str, Any] | None]:
    for run in runs:
        run = as_dict(run)
        driver = as_dict(as_dict(run.get("tool")).get("driver"))
        tool_name = clean_text(driver.get("name"), 60)
        rules = {as_dict(r).get("id"): as_dict(r) for r in as_list(driver.get("rules"))}
        for item in as_list(run.get("results")):
            res = as_dict(item)
            rule_id = clean_text(res.get("ruleId"), MAX_FIELD)
            rule = rules.get(res.get("ruleId"), {})
            props = {**as_dict(rule.get("properties")), **as_dict(res.get("properties"))}
            loc = as_dict(as_list(res.get("locations"))[0]) if res.get("locations") else {}
            phys = as_dict(loc.get("physicalLocation"))
            uri = as_dict(phys.get("artifactLocation")).get("uri")
            region = as_dict(phys.get("region"))
            if not rule_id or not uri:
                yield None
                continue
            level = str(
                res.get("level")
                or as_dict(rule.get("defaultConfiguration")).get("level")
                or "warning"
            ).lower()
            severity = _cvss_severity(props.get("security-severity")) or LEVEL.get(
                level, Severity.MEDIUM
            )
            short = as_dict(rule.get("shortDescription")).get("text")
            yield {
                "source_tool": tool,
                "tool_name": tool_name,
                "rule_id": rule_id,
                "title": clean_text(short or rule.get("name") or rule_id, MAX_TITLE),
                "description": clean_text(as_dict(res.get("message")).get("text")),
                "remediation": clean_text(as_dict(rule.get("help")).get("text")),
                "severity": severity,
                "severity_raw": level,
                "cwe": extract_cwes(props.get("tags"), props.get("cwe")),
                "location_kind": LocationKind.CODE,
                "file_path": clean_text(uri, MAX_FIELD),
                "line_start": to_int(region.get("startLine")),
                "line_end": to_int(region.get("endLine")),
                "evidence": clean_text(as_dict(region.get("snippet")).get("text"), MAX_EVIDENCE),
                "references": [clean_text(rule.get("helpUri"), 500)] if rule.get("helpUri") else [],
                "raw": safe_raw(res, limits),
            }
