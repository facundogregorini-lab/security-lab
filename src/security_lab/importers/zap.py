"""OWASP ZAP: informes JSON (``-J``) y XML (``-x``)."""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

import defusedxml.ElementTree as SafeET
from defusedxml import DefusedXmlException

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
    ReportImportError,
    as_dict,
    as_list,
    check_depth,
    collect,
    safe_raw,
)

RISK = {"0": Severity.INFO, "1": Severity.LOW, "2": Severity.MEDIUM, "3": Severity.HIGH}
CONFIDENCE = {"0": "falso positivo", "1": "low", "2": "medium", "3": "high", "4": "confirmed"}


def looks_like_json(obj: Any) -> bool:
    return (
        isinstance(obj, dict)
        and isinstance(obj.get("site"), list)
        and ("@programName" in obj or "@version" in obj or "@generated" in obj)
    )


def parse_json(obj: dict[str, Any], limits: ImportLimits) -> ParsedReport:
    report = ParsedReport(
        tool=SourceTool.ZAP, format="zap-json", tool_version=clean_text(obj.get("@version"), 50)
    )
    return collect(report, _candidates(as_list(obj.get("site")), limits), limits)


def parse_xml(data: bytes, limits: ImportLimits) -> ParsedReport:
    try:
        root = SafeET.fromstring(data, forbid_dtd=True, forbid_entities=True, forbid_external=True)
    except DefusedXmlException as exc:
        raise ReportImportError("XML rechazado: contiene DTD o entidades") from exc
    except SafeET.ParseError as exc:
        raise ReportImportError(f"XML no válido: {exc}") from exc
    if root.tag != "OWASPZAPReport":
        raise ReportImportError("El XML no es un informe de OWASP ZAP")
    sites = [_xml_to_dict(site) for site in root.findall("site")]
    check_depth(sites, limits.max_depth)
    report = ParsedReport(
        tool=SourceTool.ZAP, format="zap-xml", tool_version=clean_text(root.get("version"), 50)
    )
    return collect(report, _candidates(sites, limits), limits)


def _xml_to_dict(site: Any) -> dict[str, Any]:
    alerts = []
    for item in site.findall("./alerts/alertitem"):
        alert = {child.tag: (child.text or "") for child in item if child.tag != "instances"}
        alert["instances"] = [
            {c.tag: (c.text or "") for c in inst} for inst in item.findall("./instances/instance")
        ]
        alerts.append(alert)
    return {"@name": site.get("name", ""), "alerts": alerts}


def _candidates(sites: list[Any], limits: ImportLimits) -> Iterator[dict[str, Any] | None]:
    for site in sites:
        site = as_dict(site)
        for a in as_list(site.get("alerts")):
            a = as_dict(a)
            plugin = clean_text(a.get("pluginid") or a.get("alertRef"), 40)
            name = clean_text(a.get("alert") or a.get("name"), MAX_TITLE)
            if not plugin or not name:
                yield None
                continue
            base = {
                "source_tool": SourceTool.ZAP,
                "tool_name": "zap",
                "rule_id": f"zap:{plugin}",
                "title": name,
                "description": clean_text(a.get("desc"), strip_html=True),
                "remediation": clean_text(a.get("solution"), strip_html=True),
                "severity": RISK.get(str(a.get("riskcode")), Severity.MEDIUM),
                "severity_raw": clean_text(a.get("riskdesc") or a.get("riskcode"), 60),
                "confidence": CONFIDENCE.get(str(a.get("confidence")), ""),
                "cwe": extract_cwes(a.get("cweid"))
                if str(a.get("cweid")) not in {"", "-1", "0"}
                else [],
                "location_kind": LocationKind.URL,
                "references": [
                    clean_text(r, 500)
                    for r in clean_text(a.get("reference"), strip_html=True).split(" ")
                    if r.startswith("http")
                ][:10],
            }
            instances = as_list(a.get("instances")) or [{"uri": site.get("@name", "")}]
            for inst in instances:
                inst = as_dict(inst)
                if not inst.get("uri"):
                    yield None
                    continue
                yield {
                    **base,
                    "url": clean_text(inst.get("uri"), MAX_FIELD),
                    "method": clean_text(inst.get("method"), 10).upper(),
                    "param": clean_text(inst.get("param"), 200),
                    "evidence": clean_text(inst.get("evidence"), MAX_EVIDENCE),
                    "raw": safe_raw(
                        {**{k: v for k, v in a.items() if k != "instances"}, "instance": inst},
                        limits,
                    ),
                }
