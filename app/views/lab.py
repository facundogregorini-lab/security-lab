"""Laboratorio Docker: estado, ciclo de vida y escaneos con acciones cerradas.

Es el único punto de la interfaz que lanza acciones del laboratorio, siempre en nombre
de la persona que la usa (``ActorKind.HUMAN``).
"""

from __future__ import annotations

import streamlit as st

from security_lab.context import AppContext
from security_lab.domain.scope import ActorKind, EnvironmentKind, ScopeKind, TestType
from security_lab.lab.actions import LabAction
from security_lab.lab.images import LAB_SERVICES, TOOL_IMAGES
from security_lab.lab.runner import LabError, LabRunView
from security_lab.services.projects import ProjectView
from security_lab.services.scope import ScopeError
from views import ui
from views.common import current_user

LAB_URL = "http://juice-shop:3000/"
ACTION_LABEL = {
    LabAction.PREPARE: "Preparar",
    LabAction.START: "Arrancar",
    LabAction.STOP: "Detener",
    LabAction.ZAP_BASELINE: "ZAP pasivo",
    LabAction.ZAP_FULL: "ZAP activo",
    LabAction.SEMGREP: "Semgrep",
    LabAction.TRIVY: "Trivy",
}


def render(ctx: AppContext, project: ProjectView) -> None:
    _status(ctx)
    st.write("")
    _scope_setup(ctx, project)
    st.write("")
    _scans(ctx, project)
    st.write("")
    _history(ctx, project.id)


# --------------------------------------------------------------------------- estado
def _status(ctx: AppContext) -> None:
    with ui.card("lab-status"):
        st.html(
            '<div class="sl-card-title">Laboratorio aislado</div><div class="sl-muted">'
            "OWASP Juice Shop en una red Docker interna, sin salida a internet ni puertos "
            "publicados en el Mac. Las herramientas se lanzan con comandos fijos: ni el "
            "modelo ni la interfaz pueden pasar comandos libres.</div>"
        )
        if st.button("Comprobar Docker", key="lab_check", icon=":material/refresh:"):
            st.session_state["lab_status"] = ctx.lab.docker_status()
        status = st.session_state.get("lab_status")
        if status is not None:
            if not status.available:
                st.warning(
                    "Docker no responde. Abre Docker Desktop y vuelve a comprobarlo."
                    + (f" ({status.detail})" if status.detail else ""),
                    icon=":material/warning:",
                )
            else:
                state = status.juice_shop or "detenido"
                st.html(
                    f"{ui.badge('Docker ' + status.version, 'green')} "
                    f"{ui.badge('Juice Shop: ' + state, 'green' if status.juice_shop else 'neutral')}"
                )
        c1, c2, c3, _ = st.columns([1, 1, 1, 2])
        if c1.button("Preparar", key="lab_prepare", help="Descarga imágenes y la base de Trivy"):
            with st.spinner("Descargando imágenes (puede tardar varios minutos)…"):
                runs = ctx.lab.prepare_lab(actor=current_user(), actor_kind=ActorKind.HUMAN)
            _report(runs[-1] if runs else None)
        if c2.button("Arrancar", key="lab_start", type="primary", icon=":material/play_arrow:"):
            with st.spinner("Arrancando Juice Shop…"):
                _report(ctx.lab.start_lab(actor=current_user(), actor_kind=ActorKind.HUMAN))
            st.session_state.pop("lab_status", None)
        if c3.button("Detener", key="lab_stop", icon=":material/stop:"):
            _report(ctx.lab.stop_lab(actor=current_user(), actor_kind=ActorKind.HUMAN))
            st.session_state.pop("lab_status", None)
        st.caption(
            "«Preparar» es la única acción con internet: descarga "
            + ", ".join(sorted(TOOL_IMAGES))
            + " y Juice Shop. También desde la terminal: `make lab-prepare`."
        )


# --------------------------------------------------------------------------- alcance
def _scope_setup(ctx: AppContext, project: ProjectView) -> None:
    lab_envs = [
        e for e in ctx.projects.list_environments(project.id) if e.kind == EnvironmentKind.LAB
    ]
    urls = _lab_urls(ctx, project.id)
    if urls:
        return
    with ui.card("lab-scope"):
        st.html(
            '<div class="sl-card-title">Autorizar el laboratorio en este proyecto</div>'
            '<div class="sl-muted">Crea (si hace falta) un entorno de laboratorio y una '
            f"solicitud de alcance para {ui.mono(LAB_URL)}. La aprobación la haces tú en "
            "<b>Proyectos y alcance</b>.</div>"
        )
        active = st.checkbox(
            "Incluir escaneo activo (ZAP envía ataques al laboratorio)", key="lab_scope_active"
        )
        if st.button("Solicitar autorización", key="lab_scope_btn"):
            try:
                env_id = (
                    lab_envs[0].id
                    if lab_envs
                    else ctx.projects.create_environment(
                        current_user(), project.id, "Laboratorio Docker", EnvironmentKind.LAB
                    ).id
                )
                types = [TestType.DYNAMIC_PASSIVE] + ([TestType.DYNAMIC_ACTIVE] if active else [])
                ctx.scope.request_change(
                    actor=current_user(),
                    actor_kind=ActorKind.HUMAN,
                    project_id=project.id,
                    environment_id=env_id,
                    kind=ScopeKind.URL_PREFIX,
                    value=LAB_URL,
                    test_types=types,
                    reason="Juice Shop en el laboratorio Docker aislado",
                )
            except (ScopeError, ValueError) as exc:
                st.error(str(exc))
            else:
                st.success(
                    "Solicitud creada. Apruébala en Proyectos y alcance.",
                    icon=":material/pending_actions:",
                )


def _lab_urls(ctx: AppContext, project_id: int) -> list[tuple[str, tuple[TestType, ...]]]:
    out = []
    for e in ctx.scope.list_entries(project_id):
        if e.kind in (ScopeKind.URL_PREFIX, ScopeKind.HOST) and any(
            h in e.value for h in LAB_SERVICES
        ):
            out.append((e.value, e.test_types))
    return out


# --------------------------------------------------------------------------- escaneos
def _scans(ctx: AppContext, project: ProjectView) -> None:
    urls = _lab_urls(ctx, project.id)
    paths = [e for e in ctx.scope.list_entries(project.id) if e.kind == ScopeKind.PATH]
    left, right = st.columns(2)
    with left, ui.card("lab-dynamic"):
        st.html(
            '<div class="sl-card-title">Escaneo dinámico (ZAP)</div><div class="sl-muted">'
            "Contra Juice Shop, dentro de la red aislada. El informe se importa solo.</div>"
        )
        if not urls:
            st.caption("Autoriza primero el laboratorio en este proyecto.")
        else:
            url = st.selectbox("Destino autorizado", [u for u, _ in urls], key="lab_url")
            allowed = dict(urls).get(url or "", ())
            active = st.toggle(
                "Activo (envía ataques)",
                key="lab_active",
                disabled=TestType.DYNAMIC_ACTIVE not in allowed,
                help=None
                if TestType.DYNAMIC_ACTIVE in allowed
                else "El alcance aprobado no incluye pruebas activas",
            )
            if st.button("Escanear", key="lab_zap", icon=":material/radar:") and url:
                with st.spinner("ZAP en marcha (varios minutos)…"):
                    _guarded(
                        lambda: ctx.lab.scan_url(
                            actor=current_user(),
                            actor_kind=ActorKind.HUMAN,
                            project_id=project.id,
                            url=url,
                            active=active,
                        )
                    )
    with right, ui.card("lab-static"):
        st.html(
            '<div class="sl-card-title">Código (Semgrep y Trivy)</div><div class="sl-muted">'
            "Sobre una ruta autorizada, montada en solo lectura y sin red.</div>"
        )
        if not paths:
            st.caption("No hay rutas de código autorizadas en este proyecto.")
        else:
            entry = st.selectbox(
                "Ruta autorizada", paths, format_func=lambda e: e.value, key="lab_path"
            )
            c1, c2 = st.columns(2)
            for col, tool, need in (
                (c1, LabAction.SEMGREP, TestType.STATIC_CODE),
                (c2, LabAction.TRIVY, TestType.DEPENDENCY_SCAN),
            ):
                ok = entry is not None and need in entry.test_types
                if (
                    col.button(
                        ACTION_LABEL[tool],
                        key=f"lab_{tool.value}",
                        disabled=not ok,
                        help=None if ok else f"La ruta no está autorizada para {need.value}",
                    )
                    and entry
                ):
                    with st.spinner(f"{ACTION_LABEL[tool]} en marcha…"):
                        _guarded(
                            lambda tool=tool: ctx.lab.scan_code(
                                actor=current_user(),
                                actor_kind=ActorKind.HUMAN,
                                project_id=project.id,
                                path=entry.value,
                                tool=tool,
                            )
                        )


def _guarded(fn: object) -> None:
    try:
        run = fn()  # type: ignore[operator]
    except (LabError, PermissionError) as exc:
        st.error(str(exc), icon=":material/block:")
        return
    _report(run)


def _report(run: LabRunView | None) -> None:
    if run is None:
        return
    if run.status == "completed":
        extra = " Informe importado en Hallazgos." if run.scan_id else ""
        st.success(
            f"{ACTION_LABEL[run.action]}: terminado en {run.duration_s:.1f} s.{extra}",
            icon=":material/check_circle:",
        )
    else:
        st.error(
            f"{ACTION_LABEL[run.action]}: {ui.md(run.error or 'falló')}", icon=":material/error:"
        )


# --------------------------------------------------------------------------- historial
def _history(ctx: AppContext, project_id: int) -> None:
    runs = [r for r in ctx.lab.list_runs() if r.project_id in (None, project_id)]
    st.subheader("Historial del laboratorio")
    if not runs:
        st.caption("Todavía no se ha ejecutado ninguna acción.")
        return
    st.dataframe(
        [
            {
                "Fecha (UTC)": r.started_at[:16].replace("T", " "),
                "Acción": ACTION_LABEL[r.action],
                "Destino": r.target,
                "Estado": r.status,
                "Salida": r.exit_code,
                "Duración (s)": round(r.duration_s, 1),
                "Informe": r.scan_id,
                "Usuario": r.started_by,
                "Comando": " ".join(r.argv),
            }
            for r in runs
        ],
        hide_index=True,
        width="stretch",
        key="lab_history",
    )
    st.caption("El comando exacto de cada acción queda registrado y no se puede modificar.")
