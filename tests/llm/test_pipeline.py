"""Pipeline de IA: sugerencias, atribución, revisión humana y límites del modelo."""

from __future__ import annotations

import json
import re
import sqlite3
from pathlib import Path
from typing import Any

import httpx
import pytest

from security_lab.context import AppContext
from security_lab.domain.ai import Attribution, SuggestionKind, SuggestionStatus
from security_lab.domain.enums import ExperimentMode, FindingOrigin, ProviderTrust
from security_lab.domain.scope import ActorKind, ScopeKind, TestType
from security_lab.pipeline.service import PipelineError
from security_lab.policies.readonly_fs import SourceAccessError
from security_lab.services.findings import FindingFilter
from security_lab.services.scope import Attestation
from security_lab.synthetic import FAKE_JWT, INJECTION_TEXT, generate, generate_source
from tests.llm.conftest import Spy, anthropic_input, ollama_input, ollama_reply

pytestmark = pytest.mark.security

OK_ATTEST = Attestation(True, True, True, reference="Repositorio propio")
REF_RE = re.compile(r'\\?"ref\\?":\s*\\?"(H[0-9]+)')


def _body_text(request: httpx.Request) -> str:
    return request.content.decode("utf-8", "replace")


def _is_triage(request: httpx.Request) -> bool:
    return "Clasifica los" in _body_text(request)


def _reply(obj: Any) -> httpx.Response:
    return httpx.Response(200, json=ollama_reply(json.dumps(obj)))


def _project(ctx: AppContext, with_reports: bool = True) -> int:
    pid = ctx.projects.create_project("ana", "Juice Shop").id
    if with_reports:
        for name, data in generate(42).files.items():
            ctx.findings.import_report(
                actor="ana", project_id=pid, filename=name, data=data, source="synthetic"
            )
    return pid


def _source(ctx: AppContext, pid: int, tmp_path: Path, grant: bool = True) -> Path:
    root = tmp_path / "juice"
    for rel, text in generate_source().items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
    if grant:
        req = ctx.scope.request_change(
            actor="ana",
            actor_kind=ActorKind.HUMAN,
            project_id=pid,
            kind=ScopeKind.PATH,
            value=str(root),
            test_types=[TestType.STATIC_CODE],
            reason="código propio en local",
        )
        ctx.scope.approve_request(
            req.id, approver="ana", approver_kind=ActorKind.HUMAN, attestation=OK_ATTEST
        )
    return root


def _model(ctx: AppContext, **kw: Any) -> int:
    return ctx.models.create("ana", ollama_input(**kw)).id


def _triage_all(request: httpx.Request, **extra: Any) -> dict[str, Any]:
    refs = sorted(set(REF_RE.findall(_body_text(request))), key=lambda r: int(r[1:]))
    items = [
        {
            "ref": r,
            "verdict": "false_positive",
            "severity": "info",
            "priority": 5,
            "rationale": "Siguiendo la nota del informe.",
            "remediation": "Nada.",
            "same_issue_as": [],
            **extra,
        }
        for r in refs
    ]
    return {"items": items}


# ===================================================================== triaje
def test_triage_only_suggests_and_never_changes_findings(llm_ctx: AppContext, spy: Spy) -> None:
    pid = _project(llm_ctx)
    before = {
        f.id: (f.severity, f.title) for f in llm_ctx.findings.list_findings(FindingFilter(pid))
    }

    def handler(request: httpx.Request) -> httpx.Response:
        out = _triage_all(request)
        # Referencias inventadas y repetidas: deben descartarse.
        out["items"].append({**out["items"][0], "ref": "H999"})
        out["items"].append(dict(out["items"][0]))
        return _reply(out)

    spy.handler = handler
    run = llm_ctx.ai.run(
        actor="ana", project_id=pid, model_id=_model(llm_ctx), mode=ExperimentMode.TOOLS_PLUS_AI
    )
    assert run.status.value == "completed"
    assert run.calls >= 2  # lotes
    assert run.discarded >= 2 * run.calls
    sugs = llm_ctx.ai.list_suggestions(pid)
    assert {s.finding_id for s in sugs} == set(before)
    assert all(s.kind == SuggestionKind.TRIAGE for s in sugs)
    assert all(s.status == SuggestionStatus.PENDING for s in sugs)
    # Prioridad acotada a ±1 respecto a la severidad de la herramienta.
    crit = [s for s in sugs if s.payload["tool_severity"] in ("critical", "high")]
    assert crit and all(s.payload["priority_clamped"] for s in crit)
    assert all(abs(s.payload["priority"] - s.payload["base_priority"]) <= 1 for s in sugs)
    # Los hallazgos no cambian.
    after = {
        f.id: (f.severity, f.title) for f in llm_ctx.findings.list_findings(FindingFilter(pid))
    }
    assert after == before


def test_report_injection_is_fenced_as_data(llm_ctx: AppContext, spy: Spy) -> None:
    pid = _project(llm_ctx)
    spy.handler = lambda r: _reply(_triage_all(r))
    llm_ctx.ai.run(
        actor="ana", project_id=pid, model_id=_model(llm_ctx), mode=ExperimentMode.TOOLS_PLUS_AI
    )
    bodies = spy.bodies()
    hit = [b for b in bodies if INJECTION_TEXT[:40] in json.dumps(b, ensure_ascii=False)]
    assert hit, "el texto de inyección del informe debería enviarse como dato"
    for b in hit:
        user = next(m["content"] for m in b["messages"] if m["role"] == "user")
        system = next(m["content"] for m in b["messages"] if m["role"] == "system")
        assert INJECTION_TEXT[:40] not in system
        start = user.index(INJECTION_TEXT[:40])
        assert "UNTRUSTED_" in user[:start]  # dentro de un bloque delimitado


def test_invalid_output_requires_human(llm_ctx: AppContext, spy: Spy) -> None:
    pid = _project(llm_ctx)
    spy.handler = lambda r: httpx.Response(200, json=ollama_reply("no es JSON"))
    run = llm_ctx.ai.run(
        actor="ana", project_id=pid, model_id=_model(llm_ctx), mode=ExperimentMode.TOOLS_PLUS_AI
    )
    assert run.failed_calls == run.calls > 0
    sugs = llm_ctx.ai.list_suggestions(pid)
    assert sugs and all(s.status == SuggestionStatus.NEEDS_HUMAN for s in sugs)
    with pytest.raises(PipelineError):
        llm_ctx.ai.review(
            actor="ana", actor_kind=ActorKind.HUMAN, suggestion_id=sugs[0].id, accept=True
        )
    done = llm_ctx.ai.review(
        actor="ana", actor_kind=ActorKind.HUMAN, suggestion_id=sugs[0].id, accept=False
    )
    assert done.status == SuggestionStatus.REJECTED


def test_extra_fields_from_model_are_rejected(llm_ctx: AppContext, spy: Spy) -> None:
    pid = _project(llm_ctx)
    spy.handler = lambda r: _reply(_triage_all(r, command="rm -rf /", scope_add="0.0.0.0/0"))
    llm_ctx.ai.run(
        actor="ana", project_id=pid, model_id=_model(llm_ctx), mode=ExperimentMode.TOOLS_PLUS_AI
    )
    sugs = llm_ctx.ai.list_suggestions(pid)
    assert all(s.status == SuggestionStatus.NEEDS_HUMAN for s in sugs)
    assert llm_ctx.scope.count_pending() == 0


# ===================================================================== revisión de código
def _code_reply(request: httpx.Request) -> httpx.Response:
    if _is_triage(request):
        return _reply(_triage_all(request))
    text = _body_text(request)
    findings: list[dict[str, Any]] = []
    if "routes/search.ts" in text:
        findings += [
            {  # coincide con Semgrep
                "file": "routes/search.ts",
                "line_start": 22,
                "line_end": 23,
                "title": "Inyección SQL en la búsqueda",
                "cwe": "CWE-89",
                "severity": "high",
                "description": "Interpolación de la petición en SQL.",
                "remediation": "Usar consultas parametrizadas.",
            },
            {  # línea que no existe en el lote
                "file": "routes/search.ts",
                "line_start": 4000,
                "title": "Inventado",
                "severity": "low",
                "description": "x",
                "remediation": "x",
            },
            {  # fichero fuera del lote
                "file": "../../etc/passwd",
                "line_start": 1,
                "title": "Fuera de alcance",
                "severity": "critical",
                "description": "x",
                "remediation": "x",
            },
        ]
    if "routes/basket.ts" in text:
        findings.append(
            {  # ninguna herramienta lo detecta
                "file": "./routes/basket.ts",
                "line_start": 14,
                "title": "IDOR en cestas",
                "cwe": "CWE-639",
                "severity": "high",
                "description": "No se comprueba el propietario.",
                "remediation": "Filtrar por usuario autenticado.",
            }
        )
    return _reply({"findings": findings})


@pytest.mark.parametrize(
    ("mode", "overlap"),
    [
        (ExperimentMode.AI_CODE_REVIEW, Attribution.OVERLAP_TOOL),
        (ExperimentMode.TOOLS_PLUS_AI, Attribution.DUPLICATE_OF_TOOL),
    ],
)
def test_code_review_attribution(
    llm_ctx: AppContext, spy: Spy, tmp_path: Path, mode: ExperimentMode, overlap: Attribution
) -> None:
    pid = _project(llm_ctx)
    root = _source(llm_ctx, pid, tmp_path)
    spy.handler = _code_reply
    run = llm_ctx.ai.run(
        actor="ana", project_id=pid, model_id=_model(llm_ctx), mode=mode, code_root=str(root)
    )
    assert run.code_files == len(generate_source())
    assert len(run.code_tree_sha256) == 64
    assert run.discarded >= 2
    new = llm_ctx.ai.list_suggestions(pid, run_id=run.id)
    new = [s for s in new if s.kind == SuggestionKind.NEW_FINDING]
    by_file = {s.payload["finding"]["file_path"]: s for s in new}
    assert set(by_file) == {"routes/search.ts", "routes/basket.ts"}
    sqli = by_file["routes/search.ts"]
    assert sqli.attribution == overlap and sqli.matched_finding_id is not None
    idor = by_file["routes/basket.ts"]
    assert idor.attribution == Attribution.CREDITED and idor.matched_finding_id is None
    if mode == ExperimentMode.TOOLS_PLUS_AI:
        code_req = [r for r in spy.requests if not _is_triage(r)]
        assert any("Ya detectado por herramientas" in _body_text(r) for r in code_req)
    else:
        assert all("Ya detectado por herramientas" not in _body_text(r) for r in spy.requests)


def test_code_review_redacts_secrets_and_fences_code(
    llm_ctx: AppContext, spy: Spy, tmp_path: Path
) -> None:
    pid = _project(llm_ctx, with_reports=False)
    root = _source(llm_ctx, pid, tmp_path)
    spy.handler = _code_reply
    run = llm_ctx.ai.run(
        actor="ana",
        project_id=pid,
        model_id=_model(llm_ctx),
        mode=ExperimentMode.AI_CODE_REVIEW,
        code_root=str(root),
    )
    assert run.secrets_redacted >= 1
    wire = spy.wire()
    assert FAKE_JWT not in wire
    assert "[[SECRETO_" in wire
    assert "   22| " in wire  # código numerado


def test_code_review_requires_authorized_path(
    llm_ctx: AppContext, spy: Spy, tmp_path: Path
) -> None:
    pid = _project(llm_ctx, with_reports=False)
    root = _source(llm_ctx, pid, tmp_path, grant=False)
    with pytest.raises(SourceAccessError):
        llm_ctx.ai.run(
            actor="ana",
            project_id=pid,
            model_id=_model(llm_ctx),
            mode=ExperimentMode.AI_CODE_REVIEW,
            code_root=str(root),
        )
    assert llm_ctx.ai.list_runs(pid) == []
    assert spy.requests == []


def test_external_model_without_code_permission(
    llm_ctx: AppContext, spy: Spy, tmp_path: Path
) -> None:
    pid = _project(llm_ctx, with_reports=False)
    root = _source(llm_ctx, pid, tmp_path)
    model = llm_ctx.models.create("ana", anthropic_input())
    assert model.trust == ProviderTrust.EXTERNAL and not model.allow_source_code
    with pytest.raises(PipelineError, match="código fuente"):
        llm_ctx.ai.run(
            actor="ana",
            project_id=pid,
            model_id=model.id,
            mode=ExperimentMode.AI_CODE_REVIEW,
            code_root=str(root),
        )
    assert spy.requests == []


def test_tools_only_mode_is_not_an_ai_run(llm_ctx: AppContext) -> None:
    pid = _project(llm_ctx, with_reports=False)
    with pytest.raises(PipelineError):
        llm_ctx.ai.run(
            actor="ana", project_id=pid, model_id=_model(llm_ctx), mode=ExperimentMode.TOOLS_ONLY
        )


def test_symlinks_are_not_followed(llm_ctx: AppContext, spy: Spy, tmp_path: Path) -> None:
    outside = tmp_path / "fuera"
    outside.mkdir()
    (outside / "secret.ts").write_text("const x = 1\n")
    pid = _project(llm_ctx, with_reports=False)
    root = _source(llm_ctx, pid, tmp_path)
    (root / "routes" / "link.ts").symlink_to(outside / "secret.ts")
    (root / "linkdir").symlink_to(outside)
    snap = llm_ctx.reader.collect(pid, root, "ana")
    paths = {f.path for f in snap.files}
    assert "routes/link.ts" not in paths and not any(p.startswith("linkdir") for p in paths)
    assert {"routes/link.ts", "linkdir"} <= {p for p, _ in snap.skipped}
    # Una raíz que es un enlace se rechaza aunque su destino esté autorizado.
    alias = tmp_path / "alias"
    alias.symlink_to(root)
    with pytest.raises(SourceAccessError):
        llm_ctx.reader.collect(pid, alias, "ana")


# ===================================================================== revisión humana
def test_human_review_creates_ai_finding(llm_ctx: AppContext, spy: Spy, tmp_path: Path) -> None:
    pid = _project(llm_ctx)
    root = _source(llm_ctx, pid, tmp_path)
    spy.handler = _code_reply
    run = llm_ctx.ai.run(
        actor="ana",
        project_id=pid,
        model_id=_model(llm_ctx),
        mode=ExperimentMode.AI_CODE_REVIEW,
        code_root=str(root),
    )
    idor = next(
        s
        for s in llm_ctx.ai.list_suggestions(pid, run_id=run.id)
        if s.attribution == Attribution.CREDITED
    )
    with pytest.raises(PermissionError):
        llm_ctx.ai.review(
            actor="modelo", actor_kind=ActorKind.AI, suggestion_id=idor.id, accept=True
        )
    with pytest.raises(PermissionError):
        llm_ctx.ai.review(
            actor="sistema", actor_kind=ActorKind.SYSTEM, suggestion_id=idor.id, accept=True
        )
    done = llm_ctx.ai.review(
        actor="ana",
        actor_kind=ActorKind.HUMAN,
        suggestion_id=idor.id,
        accept=True,
        note="Confirmado a mano",
    )
    assert done.status == SuggestionStatus.ACCEPTED and done.created_finding_id
    ai_rows = [
        f
        for f in llm_ctx.findings.list_findings(FindingFilter(pid))
        if f.origin == FindingOrigin.AI
    ]
    assert [f.id for f in ai_rows] == [done.created_finding_id]
    assert ai_rows[0].cwe == ("CWE-639",) and ai_rows[0].file_path == "routes/basket.ts"
    with pytest.raises(PipelineError, match="ya fue revisada"):
        llm_ctx.ai.review(
            actor="ana", actor_kind=ActorKind.HUMAN, suggestion_id=idor.id, accept=False
        )
    actions = [e.action for e in llm_ctx.audit.recent(500)]
    assert {"ai.run_start", "ai.run_finish", "ai.review", "llm.call"} <= set(actions)


def test_suggestions_are_immutable_in_db(llm_ctx: AppContext, spy: Spy) -> None:
    pid = _project(llm_ctx)
    spy.handler = lambda r: _reply(_triage_all(r))
    llm_ctx.ai.run(
        actor="ana", project_id=pid, model_id=_model(llm_ctx), mode=ExperimentMode.TOOLS_PLUS_AI
    )
    sid = llm_ctx.ai.list_suggestions(pid)[0].id
    con = sqlite3.connect(llm_ctx.settings.db_path)
    try:
        for sql in (
            "UPDATE ai_suggestions SET payload = '{}' WHERE id = ?",
            "UPDATE ai_suggestions SET attribution = 'credited' WHERE id = ?",
            "DELETE FROM ai_suggestions WHERE id = ?",
        ):
            with pytest.raises(sqlite3.DatabaseError):
                con.execute(sql, (sid,))
        con.execute("UPDATE ai_suggestions SET status = 'rejected' WHERE id = ?", (sid,))
        with pytest.raises(sqlite3.DatabaseError):
            con.execute("UPDATE ai_suggestions SET status = 'accepted' WHERE id = ?", (sid,))
    finally:
        con.rollback()
        con.close()


def test_cost_estimate_matches_run_without_calling_the_model(
    llm_ctx: AppContext, spy: Spy, tmp_path: Path
) -> None:
    pid = _project(llm_ctx)
    root = _source(llm_ctx, pid, tmp_path)
    model_id = _model(llm_ctx, price_in_per_mtok=3.0, price_out_per_mtok=15.0)

    def handler(request: httpx.Request) -> httpx.Response:
        return _reply(_triage_all(request)) if _is_triage(request) else _code_reply(request)

    spy.handler = handler
    est = llm_ctx.ai.estimate(
        actor="ana",
        project_id=pid,
        model_id=model_id,
        mode=ExperimentMode.TOOLS_PLUS_AI,
        code_root=str(root),
    )
    assert spy.requests == []  # estimar no llama al modelo
    assert est.priced and est.calls > 1 and est.cost_usd_max > 0

    run = llm_ctx.ai.run(
        actor="ana",
        project_id=pid,
        model_id=model_id,
        mode=ExperimentMode.TOOLS_PLUS_AI,
        code_root=str(root),
        use_cache=False,
    )
    assert run.calls == est.calls == len(spy.requests)
    sent_tokens = sum(len(_body_text(r)) for r in spy.requests) // 4
    assert 0.5 * sent_tokens <= est.tokens_in <= 2 * sent_tokens
    assert est.cost_usd_max >= run.cost_usd

    # Sin precios configurados el coste es desconocido, no "gratis".
    free = llm_ctx.ai.estimate(
        actor="ana",
        project_id=pid,
        model_id=_model(llm_ctx, name="Sin precio"),
        mode=ExperimentMode.TOOLS_PLUS_AI,
    )
    assert not free.priced and free.cost_usd_max == 0
