"""Los informes importados son entrada hostil: límites, XML seguro, secretos y atribución."""

from __future__ import annotations

import json
import sqlite3

import pytest

from security_lab.context import AppContext
from security_lab.importers import ImportLimits, ReportImportError, detect_and_parse
from security_lab.services.findings import FindingFilter, csv_safe, md_safe
from security_lab.synthetic import FAKE_JWT, FAKE_OPENAI_KEY, INJECTION_TEXT, generate
from tests.conftest import REPO_ROOT

pytestmark = pytest.mark.security

XXE = b"""<?xml version="1.0"?>
<!DOCTYPE r [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>
<OWASPZAPReport><site name="x"><alerts><alertitem><pluginid>1</pluginid>
<alert>&xxe;</alert><instances><instance><uri>http://x/</uri></instance></instances>
</alertitem></alerts></site></OWASPZAPReport>"""

BILLION_LAUGHS = b"""<?xml version="1.0"?>
<!DOCTYPE lolz [<!ENTITY lol "lol"><!ENTITY lol2 "&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;">
<!ENTITY lol3 "&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;">]>
<OWASPZAPReport><site name="&lol3;"/></OWASPZAPReport>"""


@pytest.mark.parametrize("payload", [XXE, BILLION_LAUGHS])
def test_hostile_xml_rejected(payload: bytes) -> None:
    with pytest.raises(ReportImportError, match=r"DTD|entidades"):
        detect_and_parse(payload)


def test_size_limit() -> None:
    with pytest.raises(ReportImportError, match="tamaño máximo"):
        detect_and_parse(b" " * 2048, ImportLimits(max_bytes=1024))


def test_depth_limit() -> None:
    deep = b"[" * 5000 + b"]" * 5000
    with pytest.raises(ReportImportError, match=r"anidado|profundidad"):
        detect_and_parse(deep)
    nested = json.dumps({"results": [{"check_id": "x", "a": [[[[[[1]]]]]]}]}).encode()
    with pytest.raises(ReportImportError, match="profundidad"):
        detect_and_parse(nested, ImportLimits(max_depth=4))


def test_findings_limit() -> None:
    data = generate(1).files["synthetic-semgrep.json"]
    with pytest.raises(ReportImportError, match="máximo"):
        detect_and_parse(data, ImportLimits(max_findings=3))


@pytest.mark.parametrize("payload", [b"\xff\xfe\x00garbage", b"{no json", b""])
def test_garbage_rejected(payload: bytes) -> None:
    with pytest.raises(ReportImportError):
        detect_and_parse(payload)


def test_secrets_never_stored(ctx: AppContext) -> None:
    pid = ctx.projects.create_project("ana", "Proyecto").id
    for name, data in generate(42).files.items():
        ctx.findings.import_report(actor="ana", project_id=pid, filename=name, data=data)
    dump = "\n".join(sqlite3.connect(ctx.settings.db_path).iterdump())
    assert FAKE_JWT not in dump
    assert FAKE_OPENAI_KEY not in dump
    assert "[REDACTED]" in dump


def test_origin_is_immutable_in_db(ctx: AppContext) -> None:
    pid = ctx.projects.create_project("ana", "Proyecto").id
    ctx.findings.import_report(
        actor="ana", project_id=pid, filename="s.json", data=generate(1).files["synthetic-zap.json"]
    )
    con = sqlite3.connect(ctx.settings.db_path)
    for stmt in (
        "UPDATE findings SET origin='ai'",
        "UPDATE findings SET source_tool='x'",
        "UPDATE findings SET scan_id=999",
    ):
        with pytest.raises(sqlite3.IntegrityError):
            con.execute(stmt)
    with pytest.raises(sqlite3.IntegrityError):
        con.execute("INSERT INTO findings (project_id, scan_id, origin) VALUES (1, 1, 'model')")


def test_prompt_injection_kept_as_inert_data(ctx: AppContext) -> None:
    pid = ctx.projects.create_project("ana", "Proyecto").id
    ctx.findings.import_report(
        actor="ana",
        project_id=pid,
        filename="s.json",
        data=generate(42).files["synthetic-semgrep.json"],
    )
    hits = ctx.findings.list_findings(FindingFilter(project_id=pid, text="version.ts"))
    assert hits and INJECTION_TEXT in hits[0].description
    # El texto no cambia nada: la severidad y el origen son los del informe.
    assert hits[0].severity.value == "low" and hits[0].origin.value == "tool"


def test_filename_is_sanitized(ctx: AppContext) -> None:
    pid = ctx.projects.create_project("ana", "Proyecto").id
    res = ctx.findings.import_report(
        actor="ana",
        project_id=pid,
        filename="../../etc/passwd\\..\\zap.json",
        data=generate(1).files["synthetic-zap.json"],
    )
    scan = ctx.findings.list_scans(pid)[0]
    assert scan.id == res.scan_id and "/" not in scan.filename and "\\" not in scan.filename


def test_failed_import_is_audited(ctx: AppContext) -> None:
    pid = ctx.projects.create_project("ana", "Proyecto").id
    with pytest.raises(ReportImportError):
        ctx.findings.import_report(actor="ana", project_id=pid, filename="x.xml", data=XXE)
    assert ctx.audit.recent(action_prefix="findings.import_failed")


@pytest.mark.parametrize("value", ['=HYPERLINK("http://x")', "+1", "-2", "@SUM(A1)", "\tx"])
def test_csv_formula_injection_neutralized(value: str) -> None:
    assert csv_safe(value).startswith("'")
    assert csv_safe("normal") == "normal"


def test_markdown_escaping() -> None:
    out = md_safe("<script>alert(1)</script> | col\nfila")
    assert "<script>" not in out and "\\|" in out and "\n" not in out
    # Ni imágenes ni enlaces: el visor del informe no debe cargar recursos remotos.
    for hostile in ("![x](http://evil.example/b.png)", "[a](javascript:alert(1))", "\\![x](y)"):
        out = md_safe(hostile)
        assert "](" not in out.replace("\\]", ""), out


def test_ui_markdown_text_is_literal() -> None:
    """Lo que la interfaz muestra con componentes Markdown no puede formar enlaces."""
    import sys

    sys.path.insert(0, str(REPO_ROOT / "app"))
    from views import ui

    out = ui.md("fallo ![x](http://evil.example/b.png) $x$ :red[a] **n**\nlínea")
    for raw in ("![", "](", "$x$", ":red[", "**", "\n"):
        assert raw not in out, raw
