from __future__ import annotations

import pytest

from security_lab.context import AppContext
from security_lab.domain.finding import LocationKind, Severity
from security_lab.services.findings import DuplicateImportError, FindingFilter
from security_lab.synthetic import generate
from tests.conftest import REPO_ROOT


def _project(ctx: AppContext) -> int:
    return ctx.projects.create_project("ana", "Juice Shop").id


def _import_synthetic(ctx: AppContext, pid: int) -> None:
    for name, data in generate(42).files.items():
        ctx.findings.import_report(
            actor="ana", project_id=pid, filename=name, data=data, source="synthetic"
        )


def test_import_and_query(ctx: AppContext) -> None:
    pid = _project(ctx)
    data = (REPO_ROOT / "data/fixtures/zap.json").read_bytes()
    res = ctx.findings.import_report(actor="ana", project_id=pid, filename="zap.json", data=data)
    assert res.imported == 2 and res.tool == "zap"
    rows = ctx.findings.list_findings(FindingFilter(project_id=pid))
    assert {r.origin.value for r in rows} == {"tool"}
    assert ctx.findings.list_scans(pid)[0].finding_count == 2
    assert ctx.audit.recent(action_prefix="findings.import")


def test_duplicate_file_rejected(ctx: AppContext) -> None:
    pid = _project(ctx)
    data = (REPO_ROOT / "data/fixtures/trivy.json").read_bytes()
    ctx.findings.import_report(actor="ana", project_id=pid, filename="t.json", data=data)
    with pytest.raises(DuplicateImportError):
        ctx.findings.import_report(actor="ana", project_id=pid, filename="otro.json", data=data)
    ctx.findings.import_report(
        actor="ana", project_id=pid, filename="t.json", data=data, allow_duplicate=True
    )


def test_synthetic_dedup_groups(ctx: AppContext) -> None:
    pid = _project(ctx)
    _import_synthetic(ctx, pid)
    flt = FindingFilter(project_id=pid)
    groups = ctx.findings.groups(flt)
    # Mismo CVE en lockfile e imagen → un único problema.
    jwt = next(g for g in groups if "jsonwebtoken" in g.title)
    assert jwt.size == 2 and jwt.tools == ("trivy",)
    # Clave embebida: Semgrep + secreto de Trivy en el mismo fichero y línea → agrupados.
    key = next(g for g in groups if set(g.tools) == {"semgrep", "trivy"})
    assert key.size == 2
    # SQLi duplicado de Semgrep en líneas contiguas → agrupado.
    sqli = [g for g in groups if "search.ts" in g.location]
    assert len(sqli) == 1 and sqli[0].size == 2
    stats = ctx.findings.stats(pid)
    assert stats.unique < stats.total


def test_filters(ctx: AppContext) -> None:
    pid = _project(ctx)
    _import_synthetic(ctx, pid)
    crit = ctx.findings.list_findings(FindingFilter(project_id=pid, severities={Severity.CRITICAL}))
    assert crit and all(f.severity == Severity.CRITICAL for f in crit)
    urls = ctx.findings.list_findings(FindingFilter(project_id=pid, kinds={LocationKind.URL}))
    assert urls and all(f.source_tool == "zap" for f in urls)
    found = ctx.findings.list_findings(FindingFilter(project_id=pid, text="lodash"))
    assert len(found) == 1
    # Ordenados por severidad descendente.
    allf = ctx.findings.list_findings(FindingFilter(project_id=pid))
    ranks = [f.severity.rank for f in allf]
    assert ranks == sorted(ranks, reverse=True)


def test_exports(ctx: AppContext) -> None:
    pid = _project(ctx)
    _import_synthetic(ctx, pid)
    flt = FindingFilter(project_id=pid)
    csv_data = ctx.findings.export(flt, "csv", "ana").decode("utf-8-sig")
    assert csv_data.splitlines()[0].startswith("id,severity,origin")
    md = ctx.findings.export(flt, "md", "ana", "Juice Shop").decode()
    assert "Problemas únicos" in md
    assert ctx.findings.export(flt, "json", "ana").startswith(b"[")
    assert len(ctx.audit.recent(action_prefix="findings.export")) == 3
