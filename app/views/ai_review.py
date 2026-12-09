"""Análisis con IA: lanzar ejecuciones y revisar sus sugerencias.

Es el único punto de la aplicación que acepta o rechaza sugerencias de la IA, y lo hace
siempre en nombre de la persona que usa la interfaz (``ActorKind.HUMAN``).
"""

from __future__ import annotations

from pathlib import Path

import streamlit as st

from security_lab.context import AppContext
from security_lab.domain.ai import Attribution, SuggestionKind, SuggestionStatus
from security_lab.domain.enums import ExperimentMode
from security_lab.domain.scope import ActorKind, ScopeKind, TestType
from security_lab.llm.core import ModelConfigView
from security_lab.pipeline.service import CostEstimate, PipelineError, SuggestionView
from security_lab.policies.readonly_fs import SourceAccessError
from security_lab.services.projects import ProjectView
from security_lab.services.scope import ScopeError
from security_lab.synthetic import generate_source
from views import ui
from views.common import current_user, get_context

MODE_LABEL = {
    ExperimentMode.TOOLS_PLUS_AI: "Herramientas + IA",
    ExperimentMode.AI_CODE_REVIEW: "IA sobre código propio",
}
VERDICT_LABEL = {
    "true_positive": ("Verdadero positivo", "red"),
    "false_positive": ("Falso positivo", "green"),
    "uncertain": ("Dudoso", "amber"),
}
ATTRIBUTION_LABEL: dict[Attribution, tuple[str, ui.Tone]] = {
    Attribution.CREDITED: ("Nuevo: cuenta para el modelo", "indigo"),
    Attribution.OVERLAP_TOOL: ("También lo detecta una herramienta", "amber"),
    Attribution.DUPLICATE_OF_TOOL: ("Ya detectado por herramienta: no cuenta", "neutral"),
}
STATUS_LABEL = {
    SuggestionStatus.PENDING: "Pendiente",
    SuggestionStatus.NEEDS_HUMAN: "Requiere revisión manual",
    SuggestionStatus.ACCEPTED: "Aceptada",
    SuggestionStatus.REJECTED: "Rechazada",
}
OPEN = {SuggestionStatus.PENDING, SuggestionStatus.NEEDS_HUMAN}


def render(ctx: AppContext, project: ProjectView) -> None:
    _launch(ctx, project)
    st.write("")
    _runs(ctx, project.id)
    st.write("")
    _suggestions(ctx, project.id)


# --------------------------------------------------------------------------- lanzar
def _launch(ctx: AppContext, project: ProjectView) -> None:
    models = ctx.models.list(only_enabled=True)
    with ui.card("ai-launch"):
        st.html(
            '<div class="sl-card-title">Nueva ejecución</div>'
            '<div class="sl-muted">La IA solo propone: cada resultado queda como sugerencia '
            "hasta que una persona la acepta o la rechaza. Los secretos se ocultan antes de "
            "enviar nada al modelo.</div>"
        )
        if not models:
            st.caption("Configura y activa un modelo en **Modelos y configuración**.")
            return
        c1, c2 = st.columns(2)
        with c1:
            model = st.selectbox("Modelo", models, format_func=_model_label, key="ai_model")
        with c2:
            mode = st.segmented_control(
                "Modalidad",
                list(MODE_LABEL),
                format_func=lambda m: MODE_LABEL[m],
                default=ExperimentMode.TOOLS_PLUS_AI,
                key="ai_mode",
            )
        if model is None or mode is None:
            return
        paths = [e.value for e in ctx.scope.list_entries(project.id) if e.kind == ScopeKind.PATH]
        code_root: str | None = None
        if mode == ExperimentMode.AI_CODE_REVIEW or paths:
            options = ([] if mode == ExperimentMode.AI_CODE_REVIEW else [""]) + paths
            if options:
                code_root = (
                    st.selectbox(
                        "Código fuente (ruta autorizada, solo lectura)",
                        options,
                        format_func=lambda p: p or "Sin código: solo clasificar hallazgos",
                        key="ai_root",
                    )
                    or None
                )
            else:
                st.caption("No hay rutas de código autorizadas para este proyecto.")
        if code_root and not model.allow_source_code:
            st.warning(
                f"El modelo «{ui.md(model.name)}» no tiene permitido recibir código fuente.",
                icon=":material/lock:",
            )
        st.caption(_scope_note(mode, code_root))
        key = (model.id, mode.value, code_root or "")
        pending = st.session_state.get("ai_pending")
        if pending is not None and pending[0] != key:
            pending = st.session_state["ai_pending"] = None  # cambió la configuración
        if pending is None:
            if st.button(
                "Ejecutar",
                type="primary",
                icon=":material/play_arrow:",
                key="ai_run_btn",
                disabled=mode == ExperimentMode.AI_CODE_REVIEW and not code_root,
            ):
                try:
                    est = ctx.ai.estimate(
                        actor=current_user(),
                        project_id=project.id,
                        model_id=model.id,
                        mode=mode,
                        code_root=code_root,
                    )
                except (PipelineError, SourceAccessError) as exc:
                    st.error(ui.md(exc), icon=":material/block:")
                else:
                    if est.priced:
                        # Primero se muestra el coste; la ejecución exige confirmarlo.
                        st.session_state["ai_pending"] = (key, est)
                        st.rerun()
                    st.caption(cost_note(est))
                    _do_run(ctx, project.id, model.id, mode, code_root)
        else:
            est = pending[1]
            st.warning(cost_note(est), icon=":material/payments:")
            b1, b2 = st.columns([1, 4])
            if b1.button("Confirmar y ejecutar", type="primary", key="ai_confirm_btn"):
                st.session_state["ai_pending"] = None
                _do_run(ctx, project.id, model.id, mode, code_root)
            if b2.button("Cancelar", key="ai_cancel_btn"):
                st.session_state["ai_pending"] = None
                st.rerun()
    _sample_code(ctx, project)


def cost_note(est: CostEstimate) -> str:
    """Texto del aviso de coste previo a una ejecución."""
    tokens = f"≈{est.tokens_in:,} tokens de entrada, hasta {est.tokens_out_max:,} de salida"
    if not est.priced:
        return (
            f"{est.calls} llamadas · {tokens}. Coste desconocido: el modelo no tiene precios "
            "configurados."
        )
    return (
        f"Coste máximo estimado: {est.cost_usd_max:.4f} USD · {est.calls} llamadas · {tokens}. "
        "Es una cota superior (supone respuestas completas) y no incluye reintentos."
    )


def _do_run(
    ctx: AppContext,
    project_id: int,
    model_id: int,
    mode: ExperimentMode,
    code_root: str | None,
) -> None:
    with st.spinner("Consultando al modelo…"):
        try:
            run = ctx.ai.run(
                actor=current_user(),
                project_id=project_id,
                model_id=model_id,
                mode=mode,
                code_root=code_root,
            )
        except (PipelineError, SourceAccessError) as exc:
            st.error(ui.md(exc), icon=":material/block:")
            return
    msg = (
        f"Ejecución {run.id}: {run.suggestions} sugerencias, "
        f"{run.discarded} respuestas descartadas, {run.calls} llamadas, "
        f"{run.cost_usd:.4f} USD."
    )
    if run.failed_calls:
        st.warning(
            f"{msg} {run.failed_calls} llamadas sin respuesta válida.",
            icon=":material/warning:",
        )
    else:
        st.success(msg, icon=":material/check_circle:")


def _model_label(m: ModelConfigView) -> str:
    return f"{m.name} · {m.model_name} ({m.trust.value})"


def _scope_note(mode: ExperimentMode, code_root: str | None) -> str:
    parts = []
    if mode == ExperimentMode.TOOLS_PLUS_AI:
        parts.append("Clasifica y prioriza los hallazgos de herramientas")
    if code_root:
        parts.append(f"lee el código de {code_root} sin modificarlo")
    return " · ".join(parts) + "." if parts else ""


def _sample_code(ctx: AppContext, project: ProjectView) -> None:
    with st.expander("Código sintético de ejemplo"):
        st.caption(
            "Genera un pequeño proyecto con vulnerabilidades conocidas (y una que ninguna "
            "herramienta detecta) para probar la revisión con IA. Se guarda en tu carpeta de "
            "datos y se solicita su autorización: la aprobación la haces tú en "
            "**Proyectos y alcance**."
        )
        if st.button("Generar y solicitar autorización", key="ai_sample_btn"):
            root = ctx.settings.samples_dir / "juice-shop-sintetico"
            _write_sample(root)
            try:
                ctx.scope.request_change(
                    actor=current_user(),
                    actor_kind=ActorKind.HUMAN,
                    project_id=project.id,
                    kind=ScopeKind.PATH,
                    value=str(root),
                    test_types=[TestType.STATIC_CODE],
                    reason="Código sintético de ejemplo para la revisión con IA",
                )
            except ScopeError as exc:
                st.error(str(exc))
            else:
                st.success(
                    f"Código escrito en {root}. Aprueba la solicitud en Proyectos y alcance.",
                    icon=":material/pending_actions:",
                )


def _write_sample(root: Path) -> None:
    for rel, text in generate_source().items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        path.write_text(text, encoding="utf-8")


# --------------------------------------------------------------------------- ejecuciones
def _runs(ctx: AppContext, project_id: int) -> None:
    runs = ctx.ai.list_runs(project_id)
    st.subheader("Ejecuciones")
    if not runs:
        st.caption("Todavía no hay ejecuciones con IA en este proyecto.")
        return
    st.dataframe(
        [
            {
                "Id": r.id,
                "Fecha (UTC)": r.started_at[:16].replace("T", " "),
                "Modalidad": MODE_LABEL.get(r.mode, r.mode.value),
                "Modelo": r.model_name,
                "Estado": r.status.value,
                "Llamadas": r.calls,
                "Fallidas": r.failed_calls,
                "Sugerencias": r.suggestions,
                "Descartadas": r.discarded,
                "Secretos ocultados": r.secrets_redacted,
                "Tokens": r.tokens_in + r.tokens_out,
                "Coste (USD)": round(r.cost_usd, 4),
                "Tiempo (s)": round(r.latency_ms / 1000, 1),
                "Ficheros": r.code_files,
            }
            for r in runs
        ],
        hide_index=True,
        width="stretch",
        key="ai_runs_table",
    )


# --------------------------------------------------------------------------- sugerencias
def _suggestions(ctx: AppContext, project_id: int) -> None:
    st.subheader("Sugerencias")
    show_all = st.toggle("Mostrar también las ya revisadas", key="ai_show_all")
    sugs = ctx.ai.list_suggestions(project_id, statuses=None if show_all else OPEN)
    if not sugs:
        st.caption("No hay sugerencias pendientes.")
        return
    findings = {
        f.id: f
        for f in ctx.findings.list_findings_by_ids({s.finding_id for s in sugs if s.finding_id})
    }
    sugs.sort(key=lambda s: (s.kind != SuggestionKind.NEW_FINDING, s.status not in OPEN, s.id))
    new = sum(s.kind == SuggestionKind.NEW_FINDING for s in sugs)
    st.caption(f"{len(sugs)} sugerencias · {new} hallazgos propuestos primero")
    for s in sugs[:200]:
        if s.kind == SuggestionKind.TRIAGE:
            f = findings.get(s.finding_id or 0)
            title = f.title if f else f"Hallazgo {s.finding_id}"
            location = f.location if f else ""
        else:
            nf = s.payload.get("finding", {})
            title = str(nf.get("title", ""))
            location = f"{nf.get('file_path', '')}:{nf.get('line_start', '')}"
        _suggestion_card(s, title, location)


def _suggestion_card(s: SuggestionView, title: str, location: str) -> None:
    with ui.card(f"sug-{s.id}"):
        p = s.payload
        tags = [ui.badge(STATUS_LABEL[s.status], "blue" if s.status in OPEN else "neutral")]
        if s.kind == SuggestionKind.TRIAGE:
            tags.insert(0, ui.badge("Clasificación", "neutral"))
            if "verdict" in p:
                label, tone = VERDICT_LABEL.get(p["verdict"], (p["verdict"], "neutral"))
                tags.append(ui.badge(label, tone))
                tags.append(ui.severity_badge(str(p.get("severity", "info"))))
                tags.append(ui.badge(f"Prioridad {p.get('priority')}", "indigo"))
                if p.get("priority_clamped"):
                    tags.append(ui.badge("Prioridad ajustada a ±1", "amber"))
        else:
            tags.insert(0, ui.badge("Hallazgo propuesto", "indigo"))
            label, tone = ATTRIBUTION_LABEL.get(s.attribution, ("", "neutral"))
            tags.append(ui.badge(label, tone))
            sev = p.get("finding", {}).get("severity", "info")
            tags.append(ui.severity_badge(str(sev)))
        st.html(
            f'<div style="display:flex;gap:.4rem;flex-wrap:wrap">{"".join(tags)}</div>'
            f'<div class="sl-card-title" style="margin-top:.6rem">{ui.escape(title)}</div>'
            f"<div>{ui.mono(location)}</div>"
        )
        _payload_details(s)
        if s.status in OPEN:
            note = st.text_input("Nota (opcional)", key=f"sug_note_{s.id}")
            c1, c2, _ = st.columns([1, 1, 3])
            can_accept = s.status == SuggestionStatus.PENDING
            if c1.button(
                "Aceptar",
                key=f"sug_ok_{s.id}",
                icon=":material/check:",
                disabled=not can_accept,
                help=None if can_accept else "No hay propuesta válida: revisa el hallazgo a mano",
            ):
                _decide(s.id, True, note)
            if c2.button("Rechazar", key=f"sug_no_{s.id}", icon=":material/close:"):
                _decide(s.id, False, note)
        else:
            st.caption(
                f"{STATUS_LABEL[s.status]} por {ui.md(s.reviewed_by)} · {s.reviewed_at[:16]}"
                + (f" · {ui.md(s.review_note)}" if s.review_note else "")
            )


def _payload_details(s: SuggestionView) -> None:
    p = s.payload
    if "error" in p:
        st.caption(f"Sin respuesta válida del modelo: {ui.md(p['error'])}")
        return
    if s.kind == SuggestionKind.TRIAGE:
        body = p.get("rationale", "")
        fix = p.get("remediation", "")
    else:
        nf = p.get("finding", {})
        body = nf.get("description", "")
        fix = nf.get("remediation", "")
        if nf.get("evidence"):
            st.code(nf["evidence"], language=None, wrap_lines=True)
    if body:
        st.html(f'<div class="sl-pre">{ui.escape(str(body))}</div>')
    if fix:
        st.html(
            '<div class="sl-muted" style="margin-top:.4rem">Remediación propuesta</div>'
            f'<div class="sl-pre">{ui.escape(str(fix))}</div>'
        )
    st.caption("Texto generado por un modelo a partir de datos no confiables.")


def _decide(suggestion_id: int, accept: bool, note: str) -> None:
    try:
        get_context().ai.review(
            actor=current_user(),
            actor_kind=ActorKind.HUMAN,
            suggestion_id=suggestion_id,
            accept=accept,
            note=note,
        )
    except PipelineError as exc:
        st.error(str(exc))
        return
    st.rerun()
