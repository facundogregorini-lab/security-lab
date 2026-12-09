from __future__ import annotations

from pathlib import Path

import pytest

from security_lab.domain.finding import LocationKind, Severity, SourceTool, extract_cwes
from security_lab.domain.fingerprint import compute_dedup_key, normalize_code_path, normalize_url
from security_lab.importers import ReportImportError, detect_and_parse
from tests.conftest import REPO_ROOT

FIX = REPO_ROOT / "data" / "fixtures"


def _parse(name: str):  # type: ignore[no-untyped-def]
    return detect_and_parse((FIX / name).read_bytes())


def test_semgrep_json() -> None:
    r = _parse("semgrep.json")
    assert r.tool == SourceTool.SEMGREP and r.format == "semgrep-json"
    assert r.tool_version == "1.95.0"
    assert len(r.findings) == 2 and r.skipped == 1
    redirect = r.findings[0]
    assert redirect.cwe == ["CWE-601"]
    assert redirect.severity == Severity.MEDIUM
    assert redirect.location_kind == LocationKind.CODE
    assert redirect.line_start == 19
    assert r.findings[1].severity == Severity.HIGH


def test_semgrep_sarif_matches_json_dedup_key() -> None:
    sarif = _parse("semgrep.sarif")
    assert sarif.tool == SourceTool.SEMGREP and sarif.format == "sarif"
    js = _parse("semgrep.json")
    # Mismo problema exportado en dos formatos → misma clave de deduplicación.
    assert compute_dedup_key(sarif.findings[0]) == compute_dedup_key(js.findings[0])


def test_trivy() -> None:
    r = _parse("trivy.json")
    kinds = {f.rule_id: f for f in r.findings}
    vuln = kinds["CVE-2015-9235"]
    assert vuln.location_kind == LocationKind.DEPENDENCY
    assert (vuln.package, vuln.installed_version, vuln.fixed_version) == (
        "jsonwebtoken",
        "0.4.0",
        "4.2.2",
    )
    assert vuln.severity == Severity.CRITICAL and vuln.cve == ["CVE-2015-9235"]
    assert kinds["AVD-DS-0002"].file_path == "Dockerfile"
    secret = kinds["secret:jwt-token"]
    assert secret.cwe == ["CWE-798"] and secret.line_start == 3


def test_zap_json_one_finding_per_instance() -> None:
    r = _parse("zap.json")
    assert r.tool == SourceTool.ZAP
    assert [f.url for f in r.findings] == ["http://127.0.0.1:3000/", "http://127.0.0.1:3000/ftp"]
    f = r.findings[0]
    assert f.severity == Severity.MEDIUM and f.cwe == ["CWE-693"]
    assert "<p>" not in f.description and f.description.startswith("Content Security Policy")


def test_zap_xml() -> None:
    r = _parse("zap.xml")
    assert r.format == "zap-xml" and len(r.findings) == 1
    f = r.findings[0]
    assert f.severity == Severity.LOW and f.cwe == ["CWE-200"]
    assert f.evidence == "Express"


def test_unknown_format() -> None:
    with pytest.raises(ReportImportError, match="Formato no reconocido"):
        detect_and_parse(b'{"hola": 1}')


def test_normalizers() -> None:
    assert normalize_code_path("./src\\app.ts") == "src/app.ts"
    assert normalize_url("HTTP://Host:80/a/?b=2&a=1") == "http://host/a?a&b"
    assert normalize_url("https://h:8443/x") == "https://h:8443/x"
    assert extract_cwes(["CWE-89: SQLi", "cwe_79"], "22") == ["CWE-22", "CWE-79", "CWE-89"]


def test_synthetic_bundle_is_deterministic(tmp_path: Path) -> None:
    from security_lab.synthetic import generate

    a, b = generate(7), generate(7)
    assert a.files == b.files and a.labels == b.labels
    assert generate(8).files != a.files
    for content in a.files.values():
        assert detect_and_parse(content).findings
