from __future__ import annotations

import streamlit as st

from security_lab import __version__
from views import ui
from views.common import get_context

MODES = [
    (
        "Herramientas sin IA",
        "tools_only",
        "Semgrep, Trivy y OWASP ZAP. Es la línea base con la que se compara todo lo demás.",
    ),
    (
        "IA sobre código propio",
        "ai_code_review",
        "El modelo revisa el código en solo lectura, sin ver los resultados de las herramientas.",
    ),
    (
        "Herramientas + IA",
        "tools_plus_ai",
        "La IA clasifica, deduplica, prioriza y propone remediaciones sobre los hallazgos.",
    ),
]

PHASES = [
    "Base, auditoría e interfaz",
    "Proyectos y alcance autorizado",
    "Importación y hallazgos",
    "Pasarela de modelos y redacción de secretos",
    "Pipeline de IA y revisión humana",
    "Experimentos y métricas",
    "Laboratorio Docker (Juice Shop)",
    "Endurecimiento y documentación",
    "Servidor privado en la nube",
]
DONE_PHASES = 9  # fases completadas (todas)


def render() -> None:
    ctx = get_context()
    ui.page_header(
        "Resumen",
        "Dashboard",
        "Auditoría defensiva de aplicaciones propias y laboratorio para comparar modelos de IA.",
    )

    report = ctx.audit.verify()
    pending = ctx.scope.count_pending()
    stats = ctx.findings.stats()
    c1, c2, c3, c4 = st.columns(4)
    with c1:
        ui.stat("Proyectos", ctx.projects.count_projects(), "activos")
    with c2:
        ui.stat("Hallazgos", stats.total, f"{stats.unique} problemas únicos")
    with c3:
        ui.stat("Solicitudes pendientes", pending, "ampliaciones de alcance")
    with c4:
        ui.stat(
            "Integridad",
            "Correcta" if report.ok else "Alterada",
            f"{report.entries_checked} eventos auditados",
        )

    if not report.ok:
        st.error(
            "Se detectaron manipulaciones en el registro de auditoría. "
            "Revísalo en **Modelos y configuración → Auditoría**.",
            icon=":material/gpp_bad:",
        )
    if pending:
        with ui.card("pending"):
            left, right = st.columns([4, 1], vertical_alignment="center")
            left.html(
                f"{ui.badge('Acción requerida', 'amber')} "
                f'<span class="sl-muted">Hay {pending} solicitud(es) de ampliación de '
                f"alcance esperando una decisión humana.</span>"
            )
            page = st.session_state.get("_pages", {}).get("proyectos")
            if page is not None:
                right.page_link(page, label="Revisar", icon=":material/arrow_forward:")

    st.write("")
    st.subheader("Modalidades de experimentación")
    cols = st.columns(3)
    for col, (title, code, text) in zip(cols, MODES, strict=True):
        with col, ui.card(f"mode-{code}"):
            st.html(
                f'<div class="sl-card-title">{title}</div>'
                f'<div style="margin:.15rem 0 .55rem">{ui.mono(code)}</div>'
                f'<div class="sl-muted">{text}</div>'
            )

    st.write("")
    left, right = st.columns([3, 2])
    with left:
        st.subheader("Hoja de ruta")
        with ui.card("roadmap"):
            rows = []
            for i, name in enumerate(PHASES):
                if i < DONE_PHASES:
                    dot, tag = "sl-dot-done", ui.badge("Completada", "green")
                elif i == DONE_PHASES:
                    dot, tag = "sl-dot-next", ui.badge("Siguiente", "indigo")
                else:
                    dot, tag = "sl-dot-todo", ""
                rows.append(
                    f'<div class="sl-step"><span class="sl-dot {dot}">{i}</span>'
                    f'<span style="flex:1">{name}</span>{tag}</div>'
                )
            st.html("".join(rows))
    with right:
        st.subheader("Entorno")
        with ui.card("env"):
            st.html(
                f'<div class="sl-muted">Versión</div><div style="margin-bottom:.6rem">'
                f"{ui.mono(__version__)}</div>"
                f'<div class="sl-muted">Datos locales</div><div style="margin-bottom:.6rem">'
                f"{ui.mono(str(ctx.settings.home))}</div>"
                f'<div class="sl-muted">Acceso</div><div>{ui.badge("Solo esta máquina", "green")}'
                f" {ui.badge('127.0.0.1', 'neutral')}</div>"
            )
