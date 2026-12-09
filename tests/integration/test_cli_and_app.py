from __future__ import annotations

from pathlib import Path

import pytest
import streamlit as st
from streamlit.testing.v1 import AppTest

from security_lab import cli
from security_lab.config import get_settings
from tests.conftest import REPO_ROOT


@pytest.fixture
def env_home(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    home = tmp_path / "home"
    monkeypatch.setenv("SECURITY_LAB_HOME", str(home))
    get_settings.cache_clear()
    st.cache_resource.clear()  # el contexto de la interfaz se cachea por proceso
    yield home
    get_settings.cache_clear()
    st.cache_resource.clear()


def test_cli_init_verify_checkpoint(env_home: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(["init"]) == 0
    assert cli.main(["verify-audit"]) == 0
    assert "INTEGRIDAD OK" in capsys.readouterr().out
    assert cli.main(["checkpoint"]) == 0
    cp = capsys.readouterr().out.strip()
    assert cp.startswith("1:")
    assert cli.main(["verify-audit", "--checkpoint", cp]) == 0
    bad = "1:" + "0" * 64
    assert cli.main(["verify-audit", "--checkpoint", bad]) == 1


def _html(at: AppTest) -> str:
    """Todo el HTML renderizado, incluido el de tarjetas y pestañas anidadas."""
    out: list[str] = []

    def walk(node: object) -> None:
        if getattr(node, "type", None) == "html":
            out.append(node.proto.body)  # type: ignore[attr-defined]
        for child in getattr(node, "children", {}).values():
            walk(child)

    walk(at._tree)
    return "\n".join(out)


def test_main_app_runs(env_home: Path) -> None:
    at = AppTest.from_file(str(REPO_ROOT / "app" / "main.py"), default_timeout=30)
    at.run()
    assert not at.exception, at.exception
    assert "Dashboard" in _html(at)


def _view_script(module: str) -> str:
    return (
        "import sys\n"
        f"sys.path.insert(0, {str(REPO_ROOT / 'app')!r})\n"
        "from views import ui\n"
        "ui.inject_css()\n"
        f"from views import {module}\n"
        f"{module}.render()\n"
    )


@pytest.mark.parametrize(
    "module", ["dashboard", "projects", "experiments", "findings", "models_config"]
)
def test_every_section_renders_empty(env_home: Path, module: str) -> None:
    at = AppTest.from_string(_view_script(module), default_timeout=30)
    at.run()
    assert not at.exception, at.exception


def test_projects_section_with_data(env_home: Path, tmp_path: Path) -> None:
    from security_lab.context import build_context
    from security_lab.domain.scope import ActorKind, EnvironmentKind, ScopeKind, TestType

    ctx = build_context()
    p = ctx.projects.create_project("ana", "Juice <b>Shop</b>")
    e = ctx.projects.create_environment("ana", p.id, "lab", EnvironmentKind.LAB)
    ctx.scope.request_change(
        actor="modelo",
        actor_kind=ActorKind.AI,
        project_id=p.id,
        environment_id=e.id,
        kind=ScopeKind.HOST,
        value="127.0.0.1:3000",
        test_types=[TestType.DYNAMIC_PASSIVE, TestType.DYNAMIC_ACTIVE],
        reason="<script>x</script>",
    )
    at = AppTest.from_string(_view_script("projects"), default_timeout=30)
    at.run()
    assert not at.exception, at.exception
    html = _html(at)
    assert "127.0.0.1:3000" in html
    # El contenido introducido por usuarios o modelos se escapa al insertarse en HTML.
    assert "<script>x</script>" not in html
    assert "&lt;script&gt;" in html

    # Aprobar sin las declaraciones falla y no crea alcance.
    approve = next(b for b in at.button if b.label == "Aprobar")
    approve.click().run()
    assert at.error
    assert ctx.scope.list_entries(p.id) == []

    for cb in at.checkbox:
        cb.check()
    next(b for b in at.button if b.label == "Aprobar").click().run()
    assert not at.exception, at.exception
    assert len(ctx.scope.list_entries(p.id)) == 1


def test_findings_section_flow(env_home: Path) -> None:
    from security_lab.context import build_context

    ctx = build_context()
    ctx.projects.create_project("ana", "Juice Shop")
    at = AppTest.from_string(_view_script("findings"), default_timeout=30)
    at.run()
    assert not at.exception, at.exception

    next(b for b in at.button if b.label == "Cargar datos sintéticos").click().run()
    assert not at.exception, at.exception
    assert len(at.success) == 3
    stats = ctx.findings.stats()
    assert stats.total > 20 and stats.unique < stats.total

    next(b for b in at.button if b.label == "Cargar datos sintéticos").click().run()
    assert len(at.info) >= 3  # reimportar no duplica

    next(b for b in at.button if b.label == "Generar").click().run()
    assert not at.exception, at.exception
    assert ctx.audit.recent(action_prefix="findings.export")
    assert "Duplicados" in [t.label for t in at.tabs]


def test_models_section_flow(env_home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from security_lab.context import build_context
    from security_lab.domain.enums import ProviderKind
    from security_lab.services.models import ModelInput

    monkeypatch.delenv("MISSING_TEST_KEY", raising=False)
    ctx = build_context()
    ctx.models.create(
        "ana",
        ModelInput(
            name="Claude <i>x</i>",
            provider_kind=ProviderKind.ANTHROPIC,
            model_name="claude-test",
            api_key_env="MISSING_TEST_KEY",
            price_in_per_mtok=4,
            price_out_per_mtok=20,
        ),
    )
    at = AppTest.from_string(_view_script("models_config"), default_timeout=30)
    at.run()
    assert not at.exception, at.exception
    html = _html(at)
    assert "MISSING_TEST_KEY" in html and "sin valor" in html
    assert "<i>x</i>" not in html  # nombres escapados

    # Alta de un modelo local desde la plantilla por defecto (Ollama).
    form_inputs = [t for t in at.text_input if t.label == "Nombre"]
    form_inputs[-1].input("Ollama qwen")
    next(b for b in at.button if b.label == "Añadir modelo").click().run()
    assert not at.exception, at.exception
    names = [m.name for m in ctx.models.list()]
    assert "Ollama qwen" in names
    assert ctx.audit.recent(limit=1, action_prefix="model.")[0].action == "model.create"

    # Probar un modelo sin clave no abre la red y muestra el error.
    next(b for b in at.button if b.label == "Probar").click().run()
    assert not at.exception, at.exception
    assert any("MISSING_TEST_KEY" in e.value.replace("\\", "") for e in at.error)


def test_ai_review_tab_flow(env_home: Path) -> None:
    import json

    import httpx

    from security_lab.context import build_context
    from security_lab.domain.ai import SuggestionStatus
    from security_lab.domain.enums import ExperimentMode, ProviderKind, ProviderTrust
    from security_lab.llm.http import HttpClient
    from security_lab.services.models import ModelInput
    from security_lab.synthetic import generate

    def handler(request: httpx.Request) -> httpx.Response:
        item = {
            "ref": "H1",
            "verdict": "true_positive",
            "severity": "high",
            "priority": 2,
            "rationale": "<script>alert(1)</script> explicación",
            "remediation": "Parametrizar.",
            "same_issue_as": [],
        }
        reply = {"model": "m", "message": {"content": json.dumps({"items": [item]})}, "done": True}
        return httpx.Response(200, json=reply)

    ctx = build_context(http=HttpClient(transport=httpx.MockTransport(handler)))
    pid = ctx.projects.create_project("ana", "Juice Shop").id
    for name, data in generate(42).files.items():
        ctx.findings.import_report(actor="ana", project_id=pid, filename=name, data=data)
    model = ctx.models.create(
        "ana",
        ModelInput(
            name="Local",
            provider_kind=ProviderKind.OLLAMA,
            model_name="qwen2.5-coder:7b",
            trust=ProviderTrust.LOCAL,
        ),
    )
    ctx.ai.run(actor="ana", project_id=pid, model_id=model.id, mode=ExperimentMode.TOOLS_PLUS_AI)
    open_before = ctx.ai.count_open(pid)
    assert open_before > 1

    at = AppTest.from_string(_view_script("findings"), default_timeout=30)
    at.run()
    assert not at.exception, at.exception
    assert any(t.label.startswith("Análisis con IA (") for t in at.tabs)
    html = _html(at)
    assert "<script>alert(1)</script>" not in html and "&lt;script&gt;" in html

    accepted = next(b for b in at.button if b.label == "Aceptar" and not b.disabled)
    accepted.click().run()
    assert not at.exception, at.exception
    sugs = ctx.ai.list_suggestions(pid)
    assert sum(s.status == SuggestionStatus.ACCEPTED for s in sugs) == 1
    assert ctx.ai.count_open(pid) == open_before - 1
    assert ctx.audit.recent(limit=1, action_prefix="ai.")[0].action == "ai.review"


def test_experiments_flow(env_home: Path) -> None:
    from security_lab.context import build_context
    from security_lab.synthetic import generate

    ctx = build_context()
    pid = ctx.projects.create_project("ana", "Juice Shop").id
    for name, data in generate(42).files.items():
        ctx.findings.import_report(actor="ana", project_id=pid, filename=name, data=data)

    at = AppTest.from_string(_view_script("experiments"), default_timeout=30)
    at.run()
    assert not at.exception, at.exception
    next(b for b in at.button if b.label.startswith("Usar la verdad sintética")).click().run()
    assert not at.exception, at.exception
    assert len(ctx.experiments.list_ground_truths(pid)) == 1

    next(t for t in at.text_input if t.label == "Nombre").input("<b>Base</b>")
    next(b for b in at.button if b.label == "Crear experimento").click().run()
    assert not at.exception, at.exception
    exps = ctx.experiments.list_experiments(pid)
    assert [e.name for e in exps] == ["<b>Base</b>"]

    next(b for b in at.button if b.label == "Ejecutar").click().run()
    assert not at.exception, at.exception
    runs = ctx.experiments.runs(exps[0].id)
    assert len(runs) == 1 and runs[0].status == "completed"
    assert "<b>Base</b>" not in _html(at)  # nombres escapados

    next(b for b in at.button if b.label == "Valorar").click().run()
    assert not at.exception, at.exception
    assert ctx.experiments.runs(exps[0].id)[0].ratings == 1
    assert len(ctx.experiments.compare(pid)) == 1


def test_lab_tab_requests_scope(env_home: Path) -> None:
    """La pestaña del laboratorio solo solicita alcance: no ejecuta nada sin aprobación."""
    from security_lab.context import build_context
    from security_lab.domain.scope import EnvironmentKind

    ctx = build_context()
    pid = ctx.projects.create_project("ana", "Juice Shop").id
    at = AppTest.from_string(_view_script("findings"), default_timeout=30)
    at.run()
    assert not at.exception, at.exception
    next(b for b in at.button if b.label == "Solicitar autorización").click().run()
    assert not at.exception, at.exception
    reqs = ctx.scope.list_requests(pid)
    assert len(reqs) == 1 and reqs[0].value == "http://juice-shop:3000/"
    assert [t.value for t in reqs[0].test_types] == ["dynamic_passive"]
    envs = ctx.projects.list_environments(pid)
    assert [e.kind for e in envs] == [EnvironmentKind.LAB]
    assert ctx.scope.list_entries(pid) == []  # sin aprobación humana no hay alcance
    assert ctx.lab.list_runs() == []


def test_finding_detail_escapes_report_content(env_home: Path) -> None:
    """Un informe es dato no confiable: su HTML nunca se interpreta en la interfaz."""
    import json

    from security_lab.context import build_context
    from security_lab.services.findings import FindingFilter

    ctx = build_context()
    pid = ctx.projects.create_project("ana", "Juice Shop").id
    payload = '<img src=x onerror="alert(1)"><script>alert(2)</script>'
    report = {
        "version": "1.95.0",
        "results": [
            {
                "check_id": f"regla-{payload}",
                "path": "routes/login.ts",
                "start": {"line": 10, "col": 1},
                "end": {"line": 10, "col": 20},
                "extra": {
                    "message": f"Mensaje {payload}",
                    "severity": "ERROR",
                    "lines": f"código {payload}",
                    "metadata": {
                        "cwe": [f"CWE-89: {payload}"],
                        "references": [f"javascript:alert(3)//{payload}"],
                    },
                },
            }
        ],
    }
    ctx.findings.import_report(
        actor="ana", project_id=pid, filename="x.json", data=json.dumps(report).encode()
    )
    (finding,) = ctx.findings.list_findings(FindingFilter(project_id=pid))
    script = (
        "import sys\n"
        f"sys.path.insert(0, {str(REPO_ROOT / 'app')!r})\n"
        "from views import ui, findings\n"
        "from security_lab.context import build_context\n"
        "from security_lab.services.findings import FindingFilter\n"
        "ui.inject_css()\n"
        f"f = build_context().findings.list_findings(FindingFilter(project_id={pid}))[0]\n"
        "findings._detail(f)\n"
    )
    at = AppTest.from_string(script, default_timeout=30)
    at.run()
    assert not at.exception, at.exception
    html = _html(at)
    assert finding.title and "&lt;script&gt;" in html
    for raw in ("<script", "<img", 'onerror="', "href="):
        assert raw not in html, raw


def test_priced_run_requires_cost_confirmation(env_home: Path) -> None:
    """Con un modelo de pago, la interfaz muestra el coste y no ejecuta sin confirmar."""
    from security_lab.context import build_context
    from security_lab.domain.enums import ProviderKind, ProviderTrust
    from security_lab.services.models import ModelInput
    from security_lab.synthetic import generate

    ctx = build_context()
    pid = ctx.projects.create_project("ana", "Juice Shop").id
    for name, data in generate(42).files.items():
        ctx.findings.import_report(actor="ana", project_id=pid, filename=name, data=data)
    ctx.models.create(
        "ana",
        ModelInput(
            name="Remoto de pago",
            provider_kind=ProviderKind.OLLAMA,
            model_name="qwen2.5-coder:32b",
            trust=ProviderTrust.LOCAL,
            price_in_per_mtok=3.0,
            price_out_per_mtok=15.0,
        ),
    )
    at = AppTest.from_string(_view_script("findings"), default_timeout=30)
    at.run()
    at.button(key="ai_run_btn").click().run()
    assert not at.exception, at.exception
    assert any("Coste máximo estimado" in w.value for w in at.warning)
    assert ctx.ai.list_runs(pid) == []  # nada se ejecutó todavía
    assert any(b.label == "Confirmar y ejecutar" for b in at.button)

    at.button(key="ai_cancel_btn").click().run()
    assert not at.exception, at.exception
    assert not any("Coste máximo estimado" in w.value for w in at.warning)
    assert ctx.ai.list_runs(pid) == []
