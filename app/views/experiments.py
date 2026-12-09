"""Experimentos: crear, ejecutar, repetir y comparar en condiciones equivalentes."""

from __future__ import annotations

import json

import streamlit as st

from security_lab.context import AppContext
from security_lab.domain.enums import ExperimentMode
from security_lab.domain.scope import ActorKind, ScopeKind
from security_lab.experiments.service import (
    MAX_REPETITIONS,
    ComparisonRow,
    ExperimentError,
    ExperimentRunView,
    ExperimentView,
)
from security_lab.services.projects import ProjectView
from security_lab.synthetic import ground_truth
from views import ui
from views.ai_review import cost_note
from views.common import current_user, get_context

MODE_LABEL = {
    ExperimentMode.TOOLS_ONLY: "Herramientas sin IA",
    ExperimentMode.AI_CODE_REVIEW: "IA sobre código propio",
    ExperimentMode.TOOLS_PLUS_AI: "Herramientas + IA",
}
MODES = [
    (
        ExperimentMode.TOOLS_ONLY,
        "Herramienta",
        "Semgrep, Trivy y ZAP. Es la línea base.",
    ),
    (
        ExperimentMode.AI_CODE_REVIEW,
        "Modelo (lo que también detectan las herramientas se informa aparte)",
        "El modelo lee el código en solo lectura, sin ver resultados de herramientas.",
    ),
    (
        ExperimentMode.TOOLS_PLUS_AI,
        "Herramienta; modelo solo si la vulnerabilidad es nueva",
        "La IA clasifica, prioriza y remedia los hallazgos, y puede proponer hallazgos nuevos.",
    ),
]
RECORDED = [
    "Modelo y versión exacta",
    "Proveedor de inferencia",
    "Versión del código evaluado",
    "Versiones de herramientas",
    "Versión de los prompts",
    "Parámetros de inferencia",
    "Tokens",
    "Tiempo y coste",
    "Confirmados y falsos positivos",
    "Intervenciones humanas",
]


def render() -> None:
    ctx = get_context()
    ui.page_header(
        "Laboratorio",
        "Experimentos",
        "Compara modelos abiertos y cerrados en condiciones equivalentes y repetibles.",
    )
    projects = ctx.projects.list_projects()
    if not projects:
        with ui.card("no-projects"):
            st.html(
                '<div class="sl-card-title">Primero crea un proyecto</div>'
                '<div class="sl-muted">Los experimentos se hacen sobre los informes y el '
                "código de un proyecto. Créalo en <b>Proyectos y alcance</b>.</div>"
            )
        _modes()
        return
    project = st.selectbox("Proyecto", projects, format_func=lambda p: p.name, key="exp_project")
    if project is None:
        return

    exps = ctx.experiments.list_experiments(project.id)
    runs = [r for e in exps for r in ctx.experiments.runs(e.id)]
    gts = ctx.experiments.list_ground_truths(project.id)
    c1, c2, c3, c4 = st.columns(4)
    with c1:
        ui.stat("Experimentos", len(exps), "condiciones congeladas")
    with c2:
        ui.stat("Ejecuciones", len(runs), "incluidas repeticiones")
    with c3:
        ui.stat("Verdad de referencia", len(gts), "versiones")
    with c4:
        ui.stat("Coste total", f"{sum(r.cost_usd for r in runs):.4f} $", "de las ejecuciones")
    st.write("")

    tabs = st.tabs(["Comparación", "Experimentos", "Nuevo", "Verdad de referencia", "Modalidades"])
    with tabs[0]:
        _comparison(ctx, project)
    with tabs[1]:
        _experiments(ctx, exps)
    with tabs[2]:
        _new(ctx, project)
    with tabs[3]:
        _ground_truth(ctx, project)
    with tabs[4]:
        _modes()


# --------------------------------------------------------------------------- comparación
def _comparison(ctx: AppContext, project: ProjectView) -> None:
    rows = ctx.experiments.compare(project.id)
    if not rows:
        st.caption("Todavía no hay ejecuciones terminadas. Crea un experimento en **Nuevo**.")
        return
    st.dataframe(
        [_comparison_row(r) for r in rows],
        hide_index=True,
        width="stretch",
        key="cmp_table",
    )
    st.caption(
        "Media ± desviación entre repeticiones. «Atribuidas al modelo»: vulnerabilidades "
        "conocidas que ninguna herramienta del conjunto de datos detectó. «Claves» > 1 "
        "indica que las condiciones cambiaron entre repeticiones (por ejemplo, el código)."
    )
    left, right = st.columns(2)
    with left, ui.card("cmp-recall"):
        st.html(
            '<div class="sl-card-title">Vulnerabilidades conocidas detectadas</div>'
            + ui.bars(
                [(r.experiment.name, round((r.recall.mean or 0) * 100), "#6366F1") for r in rows],
                suffix="%",
                top=100,
            )
        )
    with right, ui.card("cmp-fp"):
        st.html(
            '<div class="sl-card-title">Falsos positivos</div>'
            + ui.bars(
                [(r.experiment.name, round(r.false_positives.mean or 0), "#F59E0B") for r in rows]
            )
        )
    st.write("")
    with ui.card("exp-export"):
        st.html(
            '<div class="sl-card-title">Exportar</div><div class="sl-muted">Todas las '
            "ejecuciones con sus métricas; el JSON incluye el manifiesto completo de cada una. "
            "Cada exportación queda registrada.</div>"
        )
        fmt = st.segmented_control("Formato", ["csv", "json"], default="csv", key="exp_export_fmt")
        if st.button("Generar", icon=":material/description:", key="exp_export_btn") and fmt:
            st.session_state["exp_export"] = (
                fmt,
                ctx.experiments.export(actor=current_user(), project_id=project.id, fmt=fmt),
            )
        exported = st.session_state.get("exp_export")
        if exported:
            efmt, data = exported
            st.download_button(
                "Descargar",
                data,
                file_name=f"experimentos.{efmt}",
                mime="text/csv" if efmt == "csv" else "application/json",
                icon=":material/download:",
                type="primary",
                key="exp_download_btn",
            )


def _comparison_row(r: ComparisonRow) -> dict[str, object]:
    return {
        "Experimento": r.experiment.name,
        "Modalidad": MODE_LABEL[r.experiment.mode],
        "Modelo": r.experiment.model_name or "—",
        "Repeticiones": r.runs,
        "Claves": r.keys,
        "Detectadas (recall)": r.recall.fmt(0, pct=True),
        "Precisión": r.precision.fmt(0, pct=True),
        "Falsos positivos": r.false_positives.fmt(1),
        "Atribuidas al modelo": r.model_credited.fmt(1),
        "Exactitud clasificación": r.triage_accuracy.fmt(0, pct=True),
        "Verdaderos descartados": r.tp_dismissed.fmt(1),
        "Concordancia CWE": r.cwe_agreement.fmt(0, pct=True),
        "Intervenciones humanas": r.human_interventions.fmt(1),
        "Valoración (1–5)": r.rating.fmt(1),
        "Tiempo (s)": r.wall_time_s.fmt(1),
        "Tiempo herramientas (s)": r.tools_time_s.fmt(1),
        "Coste (USD)": r.cost_usd.fmt(4),
        "Tokens": r.tokens.fmt(0),
    }


# --------------------------------------------------------------------------- experimentos
def _experiments(ctx: AppContext, exps: list[ExperimentView]) -> None:
    if not exps:
        st.caption("Todavía no hay experimentos en este proyecto.")
        return
    exp = st.selectbox(
        "Experimento",
        list(reversed(exps)),
        format_func=lambda e: f"{e.name} · {MODE_LABEL[e.mode]}",
        key="exp_selected",
    )
    if exp is None:
        return
    with ui.card(f"exp-{exp.id}"):
        tags = [ui.badge(MODE_LABEL[exp.mode], "indigo")]
        if exp.model_name:
            tags.append(ui.badge(exp.model_name, "neutral"))
        st.html(
            f'<div style="display:flex;gap:.4rem;flex-wrap:wrap">{"".join(tags)}</div>'
            f'<div class="sl-card-title" style="margin-top:.6rem">{ui.escape(exp.name)}</div>'
            + (
                f'<div class="sl-muted">{ui.escape(exp.description)}</div>'
                if exp.description
                else ""
            )
            + f'<div class="sl-muted" style="margin-top:.4rem">Informes {ui.mono(", ".join(map(str, exp.scan_ids)) or "ninguno")}'
            + f" · conjunto {ui.mono(exp.dataset_sha256[:12])}"
            + (f" · código {ui.mono(exp.code_root)}" if exp.code_root else "")
            + "</div>"
        )
        c1, c2 = st.columns([1, 3])
        with c1:
            reps = st.number_input("Repeticiones", 1, MAX_REPETITIONS, 1, key=f"exp_reps_{exp.id}")
        pending_key = f"exp_pending_{exp.id}"
        pending = st.session_state.get(pending_key)
        if pending is not None and pending[0] != int(reps):
            pending = st.session_state[pending_key] = None  # cambiaron las repeticiones
        with c2:
            st.write("")
            st.write("")
            run_clicked = pending is None and st.button(
                "Ejecutar", type="primary", icon=":material/play_arrow:", key=f"exp_run_{exp.id}"
            )
        if run_clicked:
            try:
                est = ctx.experiments.estimate(
                    actor=current_user(), experiment_id=exp.id, repetitions=int(reps)
                )
            except ExperimentError as exc:
                st.error(ui.md(exc))
            else:
                if est is not None and est.priced:
                    # El coste se muestra antes; la ejecución exige confirmarlo.
                    st.session_state[pending_key] = (int(reps), est)
                    st.rerun()
                if est is not None:
                    st.caption(cost_note(est))
                _run_experiment(ctx, exp.id, int(reps))
        elif pending is not None:
            st.warning(cost_note(pending[1]), icon=":material/payments:")
            b1, b2 = st.columns([1, 4])
            if b1.button("Confirmar y ejecutar", type="primary", key=f"exp_confirm_{exp.id}"):
                st.session_state[pending_key] = None
                _run_experiment(ctx, exp.id, int(reps))
            if b2.button("Cancelar", key=f"exp_cancel_{exp.id}"):
                st.session_state[pending_key] = None
                st.rerun()
    runs = ctx.experiments.runs(exp.id)
    if not runs:
        return
    st.dataframe(
        [_run_row(r) for r in runs],
        hide_index=True,
        width="stretch",
        key=f"exp_runs_{exp.id}",
    )
    _run_detail(ctx, runs)


def _run_experiment(ctx: AppContext, experiment_id: int, reps: int) -> None:
    with st.spinner("Ejecutando…"):
        try:
            done = ctx.experiments.run(
                actor=current_user(), experiment_id=experiment_id, repetitions=reps
            )
        except ExperimentError as exc:
            st.error(ui.md(exc))
            return
    failed = [r for r in done if r.status != "completed"]
    if failed:
        st.warning(
            f"{len(failed)} de {len(done)} ejecuciones fallaron: {ui.md(failed[0].error)}",
            icon=":material/warning:",
        )
    else:
        st.success(f"{len(done)} ejecuciones terminadas.", icon=":material/check:")


def _run_row(r: ExperimentRunView) -> dict[str, object]:
    m = r.metrics
    return {
        "Repetición": r.repetition,
        "Estado": r.status,
        "Fecha (UTC)": r.started_at[:16].replace("T", " "),
        "Detectadas": f"{len(m.detected)}/{m.known_total}" if m else "—",
        "Falsos positivos": m.false_positives if m else None,
        "Atribuidas al modelo": len(m.model_credited) if m else None,
        "Intervenciones": m.human_interventions if m else None,
        "Valoración": r.rating,
        "Tiempo (s)": round(r.wall_time_s, 1),
        "Coste (USD)": round(r.cost_usd, 4),
        "Clave": r.equivalence_key[:12],
    }


def _run_detail(ctx: AppContext, runs: list[ExperimentRunView]) -> None:
    run = st.selectbox(
        "Detalle de la repetición",
        list(reversed(runs)),
        format_func=lambda r: f"Repetición {r.repetition} · {r.status}",
        key="exp_run_detail",
    )
    if run is None:
        return
    m = run.metrics
    if run.error:
        st.error(run.error)
    if m is not None:
        with ui.card(f"run-{run.id}"):
            st.html(
                '<div class="sl-card-title">Vulnerabilidades conocidas</div>'
                + _id_list("Detectadas", m.detected, "green")
                + _id_list("Atribuidas al modelo", m.model_credited, "indigo")
                + _id_list(
                    "La IA también las detecta, pero ya las tenían las herramientas",
                    m.ai_overlap_tools,
                    "amber",
                )
            )
            if m.triage_total:
                st.html(
                    '<div class="sl-muted" style="margin-top:.6rem">Clasificación: '
                    f"{m.triage_answered}/{m.triage_total} respondidas · {m.fp_filtered} falsos "
                    f"positivos filtrados · {m.tp_dismissed} verdaderos descartados · "
                    f"{m.uncertain} dudosos · {m.needs_human} sin respuesta válida</div>"
                )
            if m.reachable_total:
                st.html(
                    '<div class="sl-muted">Revisión de código: '
                    f"{len(m.ai_detected)} detectadas de {m.reachable_total} presentes en el "
                    f"código enviado · {m.ai_fp_proposals} propuestas sin correspondencia</div>"
                )
    if run.status != "running":
        with ui.card(f"rate-{run.id}"):
            st.html(
                '<div class="sl-card-title">Valoración humana de las recomendaciones</div>'
                '<div class="sl-muted">Revisa las sugerencias de esta ejecución en '
                "<b>Hallazgos e informes → Análisis con IA</b> y valora su utilidad (1–5).</div>"
            )
            c1, c2, c3 = st.columns([1, 3, 1])
            with c1:
                score = st.number_input("Puntuación", 1, 5, 3, key=f"rate_score_{run.id}")
            with c2:
                note = st.text_input("Nota (opcional)", key=f"rate_note_{run.id}")
            with c3:
                st.write("")
                st.write("")
                if st.button("Valorar", key=f"rate_btn_{run.id}"):
                    ctx.experiments.rate(
                        actor=current_user(),
                        actor_kind=ActorKind.HUMAN,
                        run_id=run.id,
                        score=int(score),
                        note=note,
                    )
                    st.rerun()
            if run.ratings:
                st.caption(f"Media {run.rating} de {run.ratings} valoraciones")
    with st.expander("Manifiesto de reproducibilidad"):
        st.code(json.dumps(run.manifest, ensure_ascii=False, indent=2), language="json")


def _id_list(label: str, ids: list[str], tone: ui.Tone) -> str:
    badges = " ".join(ui.badge(i, tone) for i in ids) or '<span class="sl-muted">ninguna</span>'
    return (
        f'<div style="margin-top:.5rem"><div class="sl-muted">{ui.escape(label)}</div>'
        f'<div style="display:flex;gap:.35rem;flex-wrap:wrap;margin-top:.2rem">{badges}</div></div>'
    )


# --------------------------------------------------------------------------- nuevo
def _new(ctx: AppContext, project: ProjectView) -> None:
    gts = ctx.experiments.list_ground_truths(project.id)
    scans = [s for s in ctx.findings.list_scans(project.id) if s.tool != "ai"]
    if not gts:
        st.info(
            "Para medir hace falta una verdad de referencia: cárgala en la pestaña "
            "**Verdad de referencia**.",
            icon=":material/info:",
        )
        return
    with ui.card("exp-new"):
        st.html(
            '<div class="sl-card-title">Nuevo experimento</div><div class="sl-muted">Las '
            "condiciones quedan congeladas al crearlo: para cambiar algo, crea otro "
            "experimento. La verdad de referencia nunca se envía al modelo.</div>"
        )
        mode = st.segmented_control(
            "Modalidad",
            list(MODE_LABEL),
            format_func=lambda m: MODE_LABEL[m],
            default=ExperimentMode.TOOLS_ONLY,
            key="new_mode",
        )
        if mode is None:
            return
        name = st.text_input("Nombre", key="new_name", placeholder="p. ej. Qwen 7B + herramientas")
        gt = st.selectbox(
            "Verdad de referencia",
            list(reversed(gts)),
            format_func=lambda g: f"{g.name} · {g.version} ({g.vuln_count} vulnerabilidades)",
            key="new_gt",
        )
        scan_help = (
            "En «IA sobre código propio» no se envían al modelo: solo sirven para saber qué "
            "habrían detectado ya las herramientas."
            if mode == ExperimentMode.AI_CODE_REVIEW
            else None
        )
        chosen = st.multiselect(
            "Informes de herramientas (conjunto de datos)",
            scans,
            default=scans,
            format_func=lambda s: f"{s.tool} · {s.filename}",
            help=scan_help,
            key=f"new_scans_{mode.value}",
        )
        model_id = None
        code_root = ""
        if mode != ExperimentMode.TOOLS_ONLY:
            models = ctx.models.list(only_enabled=True)
            if not models:
                st.caption("Activa un modelo en **Modelos y configuración**.")
                return
            model = st.selectbox(
                "Modelo",
                models,
                format_func=lambda m: f"{m.name} · {m.model_name} ({m.trust.value})",
                key="new_model",
            )
            model_id = model.id if model else None
            paths = [
                e.value for e in ctx.scope.list_entries(project.id) if e.kind == ScopeKind.PATH
            ]
            opts = ([] if mode == ExperimentMode.AI_CODE_REVIEW else [""]) + paths
            if opts:
                code_root = (
                    st.selectbox(
                        "Código fuente (ruta autorizada, solo lectura)",
                        opts,
                        format_func=lambda p: p or "Sin código",
                        key=f"new_root_{mode.value}",
                    )
                    or ""
                )
            else:
                st.caption(
                    "No hay rutas de código autorizadas. Puedes generar código de ejemplo en "
                    "**Hallazgos e informes → Análisis con IA**."
                )
        description = st.text_area("Descripción (opcional)", key="new_desc", height=80)
        if st.button("Crear experimento", type="primary", key="new_btn") and gt:
            try:
                created = ctx.experiments.create(
                    actor=current_user(),
                    project_id=project.id,
                    name=name,
                    mode=mode,
                    ground_truth_id=gt.id,
                    scan_ids=[s.id for s in chosen],
                    model_id=model_id,
                    code_root=code_root,
                    description=description,
                )
            except ExperimentError as exc:
                st.error(str(exc))
            else:
                st.toast(f"Experimento «{ui.md(created.name)}» creado: ejecútalo en Experimentos.")
                st.rerun()


# --------------------------------------------------------------------------- verdad de referencia
def _ground_truth(ctx: AppContext, project: ProjectView) -> None:
    gts = ctx.experiments.list_ground_truths(project.id)
    with ui.card("gt-load"):
        st.html(
            '<div class="sl-card-title">Cargar verdad de referencia</div><div class="sl-muted">'
            "Lista de vulnerabilidades conocidas del objetivo y sus ubicaciones (código, "
            "dependencia o URL), en JSON. Solo se usa para medir: nunca se envía a un "
            "modelo ni modifica hallazgos. Cada versión queda guardada y no se puede editar.</div>"
        )
        file = st.file_uploader("Fichero JSON", type=["json"], key="gt_file")
        c1, c2 = st.columns(2)
        if c1.button("Cargar fichero", key="gt_upload_btn", disabled=file is None) and file:
            _add_gt(ctx, project.id, file.getvalue(), "upload")
        if c2.button("Usar la verdad sintética (Juice Shop)", key="gt_synth_btn"):
            _add_gt(ctx, project.id, json.dumps(ground_truth()).encode(), "synthetic")
    if gts:
        st.dataframe(
            [
                {
                    "Id": g.id,
                    "Nombre": g.name,
                    "Versión": g.version,
                    "Vulnerabilidades": g.vuln_count,
                    "Origen": g.source,
                    "SHA-256": g.sha256[:16],
                    "Cargada por": g.created_by,
                    "Fecha (UTC)": g.created_at[:16].replace("T", " "),
                }
                for g in gts
            ],
            hide_index=True,
            width="stretch",
            key="gt_table",
        )
    with st.expander("Formato del fichero"):
        st.code(
            json.dumps(
                {
                    "name": "Mi aplicación",
                    "version": "2026-12",
                    "vulns": [
                        {
                            "id": "SQLI-LOGIN",
                            "cwe": "CWE-89",
                            "title": "Inyección SQL en el login",
                            "locations": [
                                {"kind": "code", "file": "routes/login.ts", "line_start": 34},
                                {"kind": "url", "url_path": "/rest/user/login", "param": "email"},
                            ],
                        },
                        {
                            "id": "DEP-LODASH",
                            "locations": [
                                {"kind": "dependency", "package": "lodash", "version": "4.17.4"}
                            ],
                        },
                    ],
                },
                ensure_ascii=False,
                indent=2,
            ),
            language="json",
        )


def _add_gt(ctx: AppContext, project_id: int, data: bytes, source: str) -> None:
    try:
        gt = ctx.experiments.add_ground_truth(
            actor=current_user(), project_id=project_id, data=data, source=source
        )
    except ExperimentError as exc:
        st.error(str(exc))
    else:
        st.toast(f"Verdad de referencia «{ui.md(gt.name)}» ({gt.vuln_count} vulnerabilidades).")
        st.rerun()


# --------------------------------------------------------------------------- modalidades
def _modes() -> None:
    st.subheader("Modalidades")
    cols = st.columns(3)
    for col, (mode, credit, text) in zip(cols, MODES, strict=True):
        with col, ui.card(f"exp-{mode.value}"):
            st.html(
                f'<div class="sl-card-title">{MODE_LABEL[mode]}</div>'
                f'<div style="margin:.15rem 0 .55rem">{ui.mono(mode.value)}</div>'
                f'<div class="sl-muted" style="margin-bottom:.6rem">{text}</div>'
                f'<div class="sl-muted">Crédito de detección</div>'
                f"{ui.badge(credit, 'indigo')}"
            )
    st.write("")
    st.subheader("Qué se registra en cada ejecución")
    with ui.card("recorded"):
        st.html(" ".join(ui.badge(item, "neutral") for item in RECORDED))
