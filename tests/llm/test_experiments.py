"""Experimentos: condiciones congeladas, repeticiones, atribución, aislamiento y exportación."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import pytest

from security_lab.context import AppContext
from security_lab.domain.enums import ExperimentMode
from security_lab.domain.scope import ActorKind
from security_lab.experiments.service import ExperimentError
from security_lab.synthetic import ground_truth
from tests.llm.conftest import Spy
from tests.llm.test_pipeline import _code_reply, _model, _project, _reply, _source

pytestmark = pytest.mark.security


def _gt(ctx: AppContext, pid: int) -> int:
    data = json.dumps(ground_truth()).encode()
    return ctx.experiments.add_ground_truth(
        actor="ana", project_id=pid, data=data, source="synthetic"
    ).id


def _scans(ctx: AppContext, pid: int) -> list[int]:
    return [s.id for s in ctx.findings.list_scans(pid)]


def test_tools_only_baseline(llm_ctx: AppContext, spy: Spy) -> None:
    pid = _project(llm_ctx)
    exp = llm_ctx.experiments.create(
        actor="ana",
        project_id=pid,
        name="Línea base",
        mode=ExperimentMode.TOOLS_ONLY,
        ground_truth_id=_gt(llm_ctx, pid),
        scan_ids=_scans(llm_ctx, pid),
    )
    runs = llm_ctx.experiments.run(actor="ana", experiment_id=exp.id, repetitions=2)
    assert spy.requests == []  # sin IA no hay llamadas
    m = runs[0].metrics
    assert m is not None and runs[0].status == "completed"
    assert "JS-IDOR-BASKET" not in m.detected  # ninguna herramienta la detecta
    assert 0.5 < m.recall < 1 and m.false_positives > 0
    assert m.model_credited == []
    assert runs[0].manifest["conditions"]["model"] is None
    assert {r.equivalence_key for r in runs} == {runs[0].equivalence_key}
    assert [r.repetition for r in runs] == [1, 2]


def test_tools_plus_ai_credits_only_new_vulns(
    llm_ctx: AppContext, spy: Spy, tmp_path: Path
) -> None:
    pid = _project(llm_ctx)
    root = _source(llm_ctx, pid, tmp_path)
    spy.handler = _code_reply
    model_id = _model(llm_ctx)
    exp = llm_ctx.experiments.create(
        actor="ana",
        project_id=pid,
        name="Qwen + herramientas",
        mode=ExperimentMode.TOOLS_PLUS_AI,
        ground_truth_id=_gt(llm_ctx, pid),
        scan_ids=_scans(llm_ctx, pid),
        model_id=model_id,
        code_root=str(root),
    )
    runs = llm_ctx.experiments.run(actor="ana", experiment_id=exp.id, repetitions=2)
    calls_per_run = len(spy.requests) // 2
    assert calls_per_run > 0 and len(spy.requests) == 2 * calls_per_run  # sin caché
    for r in runs:
        m = r.metrics
        assert m is not None and r.status == "completed"
        assert m.model_credited == ["JS-IDOR-BASKET"]
        assert "JS-SQLI-SEARCH" in m.ai_overlap_tools  # ya la detectaba Semgrep
        assert "JS-IDOR-BASKET" in m.detected
        assert m.triage_total > 0 and m.tp_dismissed > 0  # el modelo espía lo descarta todo
        assert r.tokens > 0
    assert runs[0].equivalence_key == runs[1].equivalence_key
    man = runs[0].manifest["conditions"]
    assert man["model"]["model_name"] == "qwen2.5-coder:7b"
    assert {p["prompt_id"] for p in man["prompts"]} == {"triage", "code_review"}
    assert man["code"]["content_sha256"] and man["dataset_sha256"]
    assert {t["name"] for t in man["tools"]} == {"semgrep", "trivy", "zap"}


def test_ground_truth_is_never_sent(llm_ctx: AppContext, spy: Spy, tmp_path: Path) -> None:
    pid = _project(llm_ctx)
    root = _source(llm_ctx, pid, tmp_path)
    spy.handler = _code_reply
    exp = llm_ctx.experiments.create(
        actor="ana",
        project_id=pid,
        name="Revisión",
        mode=ExperimentMode.AI_CODE_REVIEW,
        ground_truth_id=_gt(llm_ctx, pid),
        scan_ids=_scans(llm_ctx, pid),
        model_id=_model(llm_ctx),
        code_root=str(root),
    )
    run = llm_ctx.experiments.run(actor="ana", experiment_id=exp.id)[0]
    wire = spy.wire()
    for v in ground_truth()["vulns"]:
        assert v["id"] not in wire
    # En esta modalidad el modelo tampoco ve resultados de herramientas.
    assert "Ya detectado por herramientas" not in wire and "Clasifica los" not in wire
    m = run.metrics
    assert m is not None
    assert m.model_credited == ["JS-IDOR-BASKET"] and "JS-SQLI-SEARCH" in m.ai_overlap_tools
    assert m.reachable_total >= 8 and m.recall_reachable is not None


def test_runs_are_isolated(llm_ctx: AppContext, spy: Spy, tmp_path: Path) -> None:
    pid = _project(llm_ctx, with_reports=False)
    root = _source(llm_ctx, pid, tmp_path)
    gt = _gt(llm_ctx, pid)
    exp = llm_ctx.experiments.create(
        actor="ana",
        project_id=pid,
        name="Aislamiento",
        mode=ExperimentMode.AI_CODE_REVIEW,
        ground_truth_id=gt,
        scan_ids=[],
        model_id=_model(llm_ctx),
        code_root=str(root),
    )
    spy.handler = _code_reply
    first = llm_ctx.experiments.run(actor="ana", experiment_id=exp.id)[0]
    spy.handler = lambda r: _reply({"findings": []})
    second = llm_ctx.experiments.run(actor="ana", experiment_id=exp.id)[0]
    assert first.metrics and first.metrics.ai_detected
    assert second.metrics and second.metrics.ai_detected == []
    # El resultado anterior no cambia.
    again = llm_ctx.experiments.get_run(first.id)
    assert again is not None and again.metrics == first.metrics


def test_conditions_change_key(llm_ctx: AppContext, spy: Spy, tmp_path: Path) -> None:
    pid = _project(llm_ctx, with_reports=False)
    root = _source(llm_ctx, pid, tmp_path)
    gt = _gt(llm_ctx, pid)
    spy.handler = lambda r: _reply({"findings": []})

    def exp(name: str, model_id: int) -> str:
        e = llm_ctx.experiments.create(
            actor="ana",
            project_id=pid,
            name=name,
            mode=ExperimentMode.AI_CODE_REVIEW,
            ground_truth_id=gt,
            scan_ids=[],
            model_id=model_id,
            code_root=str(root),
        )
        return llm_ctx.experiments.run(actor="ana", experiment_id=e.id)[0].equivalence_key

    a = exp("Modelo A", _model(llm_ctx))
    b = exp("Modelo B", _model(llm_ctx, name="Otro", model_name="llama3.1:8b"))
    assert a != b
    (root / "routes" / "search.ts").write_text("// cambiado\n")
    c = exp("Modelo A, código cambiado", _model(llm_ctx, name="Tercero"))
    assert c not in (a, b)


def test_create_validation(llm_ctx: AppContext, tmp_path: Path) -> None:
    pid = _project(llm_ctx)
    other = llm_ctx.projects.create_project("ana", "Otro").id
    gt = _gt(llm_ctx, pid)
    model_id = _model(llm_ctx)
    scans = _scans(llm_ctx, pid)
    base = {"actor": "ana", "project_id": pid, "ground_truth_id": gt}
    with pytest.raises(ExperimentError):
        llm_ctx.experiments.create(
            **base, name="x1x", mode=ExperimentMode.TOOLS_ONLY, scan_ids=scans, model_id=model_id
        )
    with pytest.raises(ExperimentError):
        llm_ctx.experiments.create(
            **base, name="x2x", mode=ExperimentMode.AI_CODE_REVIEW, scan_ids=[], model_id=model_id
        )
    with pytest.raises(ExperimentError):
        llm_ctx.experiments.create(
            actor="ana",
            project_id=other,
            ground_truth_id=gt,
            name="x3x",
            mode=ExperimentMode.TOOLS_ONLY,
            scan_ids=scans,
        )
    with pytest.raises(ExperimentError):
        llm_ctx.experiments.add_ground_truth(actor="ana", project_id=pid, data=b"no json")
    # La ruta no autorizada se detecta al ejecutar, sin llamadas.
    exp = llm_ctx.experiments.create(
        **base,
        name="Ruta sin permiso",
        mode=ExperimentMode.AI_CODE_REVIEW,
        scan_ids=[],
        model_id=model_id,
        code_root=str(tmp_path),
    )
    run = llm_ctx.experiments.run(actor="ana", experiment_id=exp.id)[0]
    assert run.status == "failed" and "no autorizada" in run.error


def test_results_are_frozen_in_db(llm_ctx: AppContext) -> None:
    pid = _project(llm_ctx)
    gt = _gt(llm_ctx, pid)
    exp = llm_ctx.experiments.create(
        actor="ana",
        project_id=pid,
        name="Congelado",
        mode=ExperimentMode.TOOLS_ONLY,
        ground_truth_id=gt,
        scan_ids=_scans(llm_ctx, pid),
    )
    run = llm_ctx.experiments.run(actor="ana", experiment_id=exp.id)[0]
    con = sqlite3.connect(llm_ctx.settings.db_path)
    try:
        for sql, arg in (
            ("UPDATE experiments SET scan_ids = '[]' WHERE id = ?", exp.id),
            ("DELETE FROM experiments WHERE id = ?", exp.id),
            ("UPDATE experiment_runs SET metrics = '{}' WHERE id = ?", run.id),
            ("UPDATE experiment_runs SET status = 'running' WHERE id = ?", run.id),
            ("DELETE FROM experiment_runs WHERE id = ?", run.id),
            ("UPDATE ground_truths SET content = '{}' WHERE id = ?", gt),
            ("DELETE FROM ground_truths WHERE id = ?", gt),
        ):
            with pytest.raises(sqlite3.DatabaseError):
                con.execute(sql, (arg,))
    finally:
        con.rollback()
        con.close()


def test_rating_and_export(llm_ctx: AppContext) -> None:
    pid = _project(llm_ctx)
    exp = llm_ctx.experiments.create(
        actor="ana",
        project_id=pid,
        name="=HYPERLINK(1)",
        mode=ExperimentMode.TOOLS_ONLY,
        ground_truth_id=_gt(llm_ctx, pid),
        scan_ids=_scans(llm_ctx, pid),
    )
    run = llm_ctx.experiments.run(actor="ana", experiment_id=exp.id)[0]
    with pytest.raises(PermissionError):
        llm_ctx.experiments.rate(actor="m", actor_kind=ActorKind.AI, run_id=run.id, score=5)
    with pytest.raises(ExperimentError):
        llm_ctx.experiments.rate(actor="ana", actor_kind=ActorKind.HUMAN, run_id=run.id, score=9)
    llm_ctx.experiments.rate(actor="ana", actor_kind=ActorKind.HUMAN, run_id=run.id, score=4)
    view = llm_ctx.experiments.rate(actor="ana", actor_kind=ActorKind.HUMAN, run_id=run.id, score=2)
    assert view.rating == 3 and view.ratings == 2

    rows = llm_ctx.experiments.compare(pid)
    assert len(rows) == 1 and rows[0].runs == 1 and rows[0].keys == 1
    assert rows[0].rating.mean == 3

    csv_data = llm_ctx.experiments.export(actor="ana", project_id=pid, fmt="csv").decode()
    assert "'=HYPERLINK(1)" in csv_data
    data = json.loads(llm_ctx.experiments.export(actor="ana", project_id=pid, fmt="json"))
    assert data[0]["manifiesto"]["conditions"]["mode"] == "tools_only"
    actions = {e.action for e in llm_ctx.audit.recent(200, action_prefix="experiment.")}
    assert {"experiment.create", "experiment.run_finish", "experiment.rate"} <= actions
    assert "experiment.export" in actions


def test_estimate_scales_with_repetitions(llm_ctx: AppContext, spy: Spy) -> None:
    pid = _project(llm_ctx)
    gt, scans = _gt(llm_ctx, pid), _scans(llm_ctx, pid)
    model = _model(llm_ctx, price_in_per_mtok=3.0, price_out_per_mtok=15.0)
    exp = llm_ctx.experiments.create(
        actor="ana",
        project_id=pid,
        name="Con IA",
        mode=ExperimentMode.TOOLS_PLUS_AI,
        model_id=model,
        ground_truth_id=gt,
        scan_ids=scans,
    )
    one = llm_ctx.experiments.estimate(actor="ana", experiment_id=exp.id, repetitions=1)
    three = llm_ctx.experiments.estimate(actor="ana", experiment_id=exp.id, repetitions=3)
    assert one is not None and three is not None and one.priced
    assert three.calls == 3 * one.calls and three.cost_usd_max >= 3 * one.cost_usd_max - 1e-6
    baseline = llm_ctx.experiments.create(
        actor="ana",
        project_id=pid,
        name="Base",
        mode=ExperimentMode.TOOLS_ONLY,
        ground_truth_id=gt,
        scan_ids=scans,
    )
    assert llm_ctx.experiments.estimate(actor="ana", experiment_id=baseline.id) is None
    assert spy.requests == []
