"""Hallazgos e informes.

Todo el contenido de los hallazgos procede de informes externos (no confiables): se
muestra como texto escapado, las referencias no se convierten en enlaces y nada de lo
que contienen se interpreta.
"""

from __future__ import annotations

import streamlit as st

from security_lab.context import AppContext
from security_lab.domain.finding import LocationKind, Severity
from security_lab.importers import ReportImportError
from security_lab.services.findings import (
    DuplicateImportError,
    FindingFilter,
    FindingView,
)
from security_lab.services.projects import ProjectView
from security_lab.synthetic import generate
from views import ai_review, lab, ui
from views.common import current_user, get_context

KIND_LABEL = {
    LocationKind.CODE: "Código",
    LocationKind.DEPENDENCY: "Dependencia",
    LocationKind.URL: "URL",
}
ORIGIN_LABEL = {"tool": "Herramienta", "ai": "IA", "human": "Humano"}


def render() -> None:
    ctx = get_context()
    ui.page_header(
        "Resultados",
        "Hallazgos e informes",
        "Resultados normalizados de Semgrep, Trivy y OWASP ZAP, deduplicados y con su origen.",
    )
    projects = ctx.projects.list_projects()
    if not projects:
        with ui.card("no-projects"):
            st.html(
                '<div class="sl-card-title">Primero crea un proyecto</div>'
                '<div class="sl-muted">Los hallazgos se importan siempre dentro de un '
                "proyecto. Créalo en <b>Proyectos y alcance</b>.</div>"
            )
        return
    project = st.selectbox(
        "Proyecto", projects, format_func=lambda p: p.name, key="findings_project"
    )
    if project is None:
        return

    stats = ctx.findings.stats(project.id)
    scans = ctx.findings.list_scans(project.id)
    c1, c2, c3, c4 = st.columns(4)
    with c1:
        ui.stat("Hallazgos", stats.total, "de herramientas")
    with c2:
        ui.stat("Problemas únicos", stats.unique, "tras deduplicar")
    with c3:
        ui.stat(
            "Críticos y altos",
            stats.by_severity.get(Severity.CRITICAL, 0) + stats.by_severity.get(Severity.HIGH, 0),
            "hallazgos",
        )
    with c4:
        ui.stat("Importaciones", len(scans), "informes")
    st.write("")

    pending = ctx.ai.count_open(project.id)
    ai_label = f"Análisis con IA ({pending})" if pending else "Análisis con IA"
    tabs = st.tabs(
        ["Hallazgos", "Duplicados", ai_label, "Importar", "Laboratorio", "Informes", "Historial"]
    )
    with tabs[0]:
        _findings_tab(ctx, project.id)
    with tabs[1]:
        _groups_tab(ctx, project.id)
    with tabs[2]:
        ai_review.render(ctx, project)
    with tabs[3]:
        _import_tab(ctx, project)
    with tabs[4]:
        lab.render(ctx, project)
    with tabs[5]:
        _reports_tab(ctx, project)
    with tabs[6]:
        _history_tab(scans)


# --------------------------------------------------------------------------- hallazgos
def _filters(ctx: AppContext, project_id: int) -> FindingFilter:
    tools = sorted(ctx.findings.stats(project_id).by_tool)
    c1, c2 = st.columns([3, 2])
    with c1:
        sev = st.pills(
            "Severidad",
            list(reversed(Severity)),
            selection_mode="multi",
            format_func=lambda s: ui.SEVERITY_LABEL[s.value],
            key="flt_sev",
        )
    with c2:
        kinds = st.pills(
            "Tipo",
            list(LocationKind),
            selection_mode="multi",
            format_func=lambda k: KIND_LABEL[k],
            key="flt_kind",
        )
    c3, c4 = st.columns([3, 2])
    with c3:
        text = st.text_input(
            "Buscar", placeholder="Título, regla, fichero, paquete, CWE, CVE…", key="flt_text"
        )
    with c4:
        tool_sel = st.pills("Herramienta", tools, selection_mode="multi", key="flt_tool")
    return FindingFilter(
        project_id=project_id,
        severities=set(sev or []),
        kinds=set(kinds or []),
        tools=set(tool_sel or []),
        text=text,
    )


def _findings_tab(ctx: AppContext, project_id: int) -> None:
    flt = _filters(ctx, project_id)
    findings = ctx.findings.list_findings(flt)
    if not findings:
        st.caption("No hay hallazgos que coincidan. Importa informes en la pestaña **Importar**.")
        return
    group_size: dict[str, int] = {}
    for f in findings:
        group_size[f.dedup_key] = group_size.get(f.dedup_key, 0) + 1
    event = st.dataframe(
        [
            {
                "Severidad": ui.SEVERITY_LABEL[f.severity.value],
                "Título": f.title,
                "Ubicación": f.location,
                "Herramienta": f.source_tool,
                "Origen": ORIGIN_LABEL[f.origin.value],
                "CWE / CVE": ", ".join(f.cve or f.cwe),
                "Duplicados": group_size[f.dedup_key] - 1,
            }
            for f in findings
        ],
        hide_index=True,
        width="stretch",
        on_select="rerun",
        selection_mode="single-row",
        key="findings_table",
    )
    st.caption(f"{len(findings)} hallazgos · selecciona una fila para ver el detalle")
    rows = event.selection.rows if event and hasattr(event, "selection") else []
    if rows:
        _detail(findings[rows[0]])


def _detail(f: FindingView) -> None:
    with ui.card(f"detail-{f.id}"):
        tags = [
            ui.severity_badge(f.severity.value),
            ui.badge(KIND_LABEL[f.location_kind], "neutral"),
            ui.badge(f"Origen: {ORIGIN_LABEL[f.origin.value]}", "indigo"),
            ui.badge(f.source_tool, "neutral"),
        ]
        tags += [ui.badge(c, "neutral") for c in (*f.cve, *f.cwe)]
        st.html(
            f'<div style="display:flex;gap:.4rem;flex-wrap:wrap">{"".join(tags)}</div>'
            f'<div class="sl-card-title" style="margin-top:.7rem;font-size:1.1rem">'
            f"{ui.escape(f.title)}</div>"
            f'<div style="margin:.35rem 0 .2rem">{ui.mono(f.location)}</div>'
            f'<div class="sl-muted">Regla {ui.mono(f.rule_id)}'
            f"{' · ' + str(f.occurrences) + ' apariciones' if f.occurrences > 1 else ''}</div>"
        )
        if f.description:
            st.html(
                f'<div class="sl-muted" style="margin-top:.6rem">Descripción</div>'
                f'<div class="sl-pre">{ui.escape(f.description)}</div>'
            )
        if f.evidence:
            st.html('<div class="sl-muted" style="margin-top:.4rem">Evidencia</div>')
            st.code(f.evidence, language=None, wrap_lines=True)
        if f.remediation or f.fixed_version:
            fix = f.remediation or f"Actualizar a {f.fixed_version}"
            st.html(
                f'<div class="sl-muted">Remediación propuesta por la herramienta</div>'
                f'<div class="sl-pre">{ui.escape(fix)}</div>'
            )
        if f.references:
            st.html(
                '<div class="sl-muted" style="margin-top:.4rem">Referencias (no enlazadas: '
                "proceden del informe)</div>"
                + "".join(f"<div>{ui.mono(r)}</div>" for r in f.references)
            )
        st.caption("Contenido procedente de un informe externo: se trata como dato no confiable.")


# --------------------------------------------------------------------------- duplicados
def _groups_tab(ctx: AppContext, project_id: int) -> None:
    groups = [g for g in ctx.findings.groups(FindingFilter(project_id=project_id)) if g.size > 1]
    st.caption(
        "Agrupación determinista: mismo problema (CVE, CWE o regla) en la misma ubicación. "
        "La IA puede proponer agrupaciones (pestaña Análisis con IA), sin aplicarlas sola."
    )
    if not groups:
        st.info("No se encontraron duplicados.", icon=":material/check_circle:")
        return
    for g in groups:
        with ui.card(f"group-{g.dedup_key}"):
            left, right = st.columns([5, 1], vertical_alignment="center")
            left.html(
                f"{ui.severity_badge(g.severity.value)} "
                f"{' '.join(ui.badge(t, 'indigo') for t in g.tools)}"
                f'<div class="sl-card-title" style="margin-top:.5rem">{ui.escape(g.title)}</div>'
                f"<div>{ui.mono(g.location)}</div>"
            )
            right.html(
                f'<div style="text-align:right"><div class="sl-stat-value">{g.size}</div>'
                f'<div class="sl-muted">hallazgos</div></div>'
            )


# --------------------------------------------------------------------------- importar
def _import_tab(ctx: AppContext, project: ProjectView) -> None:
    left, right = st.columns([3, 2])
    with left, ui.card("upload"):
        st.html(
            '<div class="sl-card-title">Importar informe</div>'
            '<div class="sl-muted">Semgrep (JSON o SARIF), Trivy (JSON) y OWASP ZAP (JSON o '
            "XML). El formato se detecta automáticamente. Máximo 25 MB.</div>"
        )
        files = st.file_uploader(
            "Informes",
            type=["json", "sarif", "xml"],
            accept_multiple_files=True,
            label_visibility="collapsed",
            key="upload_files",
        )
        allow_dup = st.checkbox("Permitir reimportar un fichero ya importado", key="allow_dup")
        if st.button(
            "Importar",
            type="primary",
            icon=":material/upload:",
            disabled=not files,
            key="import_btn",
        ):
            for file in files or []:
                _do_import(ctx, project.id, file.name, file.getvalue(), "upload", allow_dup)
    with right, ui.card("synthetic"):
        st.html(
            '<div class="sl-card-title">Datos sintéticos de evaluación</div>'
            '<div class="sl-muted">Informes de ejemplo al estilo de OWASP Juice Shop, con '
            "verdaderos y falsos positivos etiquetados, duplicados entre herramientas, "
            "secretos falsos (para probar la redacción) y un intento de inyección de prompt "
            "(para las fases con IA).</div>"
        )
        if st.button("Cargar datos sintéticos", icon=":material/dataset:", key="synthetic_btn"):
            for name, data in generate(42).files.items():
                _do_import(ctx, project.id, name, data, "synthetic", False)


def _do_import(
    ctx: AppContext, project_id: int, name: str, data: bytes, source: str, allow_dup: bool
) -> None:
    try:
        res = ctx.findings.import_report(
            actor=current_user(),
            project_id=project_id,
            filename=name,
            data=data,
            source=source,
            allow_duplicate=allow_dup,
        )
    except DuplicateImportError:
        st.info(f"{ui.md(name)}: ya estaba importado.", icon=":material/info:")
    except ReportImportError as exc:
        st.error(f"{ui.md(name)}: {ui.md(exc)}", icon=":material/error:")
    else:
        extra = f" · {res.merged_in_file} repetidos fusionados" if res.merged_in_file else ""
        st.success(
            f"{ui.md(name)}: {res.imported} hallazgos de {res.tool} ({res.format}){extra}",
            icon=":material/check_circle:",
        )
        for w in res.warnings:
            st.warning(f"{ui.md(name)}: {ui.md(w)}")


# --------------------------------------------------------------------------- informes
def _reports_tab(ctx: AppContext, project: ProjectView) -> None:
    stats = ctx.findings.stats(project.id)
    if not stats.total:
        st.caption("Importa informes para generar un resumen.")
        return
    left, right = st.columns(2)
    with left, ui.card("by-sev"):
        st.html(
            '<div class="sl-card-title">Por severidad</div>'
            + ui.bars(
                [
                    (ui.SEVERITY_LABEL[s.value], n, ui.SEVERITY_COLOR[s.value])
                    for s, n in stats.by_severity.items()
                ]
            )
        )
    with right, ui.card("by-tool"):
        st.html(
            '<div class="sl-card-title">Por herramienta</div>'
            + ui.bars([(t, n, "#6366F1") for t, n in stats.by_tool.items()])
            + '<div class="sl-card-title" style="margin-top:.8rem">Por tipo</div>'
            + ui.bars([(KIND_LABEL[k], n, "#94A3B8") for k, n in stats.by_kind.items()])
        )

    st.write("")
    with ui.card("export"):
        st.html(
            '<div class="sl-card-title">Exportar</div><div class="sl-muted">Informe '
            "Markdown con problemas únicos, o todos los hallazgos en CSV o JSON. Cada "
            "exportación queda registrada.</div>"
        )
        fmt = st.segmented_control(
            "Formato",
            ["md", "csv", "json"],
            default="md",
            format_func={"md": "Informe (Markdown)", "csv": "CSV", "json": "JSON"}.get,
            key="export_fmt",
        )
        if st.button("Generar", icon=":material/description:", key="export_btn") and fmt:
            st.session_state["export_data"] = (
                fmt,
                ctx.findings.export(
                    FindingFilter(project_id=project.id), fmt, current_user(), project.name
                ),
            )
        exported = st.session_state.get("export_data")
        if exported:
            efmt, data = exported
            mime = {"md": "text/markdown", "csv": "text/csv", "json": "application/json"}[efmt]
            st.download_button(
                "Descargar",
                data,
                file_name=f"hallazgos.{efmt}",
                mime=mime,
                icon=":material/download:",
                type="primary",
                key="download_btn",
            )


# --------------------------------------------------------------------------- historial
def _history_tab(scans: list) -> None:  # type: ignore[type-arg]
    if not scans:
        st.caption("Todavía no se ha importado ningún informe.")
        return
    st.dataframe(
        [
            {
                "ID": s.id,
                "Fecha (UTC)": s.imported_at[:16].replace("T", " "),
                "Fichero": s.filename,
                "Herramienta": f"{s.tool} {s.tool_version}".strip(),
                "Formato": s.format,
                "Origen": s.source,
                "Hallazgos": s.finding_count,
                "Descartados": s.skipped,
                "Usuario": s.imported_by,
            }
            for s in scans
        ],
        hide_index=True,
        width="stretch",
    )
