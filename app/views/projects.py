"""Proyectos, entornos, alcance autorizado y aprobaciones.

Este es el único punto del código que puede aprobar ampliaciones de alcance
(lo comprueba ``tests/security/test_static_policies.py``), y solo como resultado
de que una persona pulse "Aprobar" tras confirmar las declaraciones.
"""

from __future__ import annotations

import streamlit as st

from security_lab.context import AppContext
from security_lab.domain.scope import (
    NETWORK_TEST_TYPES,
    PATH_TEST_TYPES,
    ActorKind,
    EnvironmentKind,
    RequestStatus,
    ScopeKind,
    TestType,
)
from security_lab.policies.scope_guard import ScopeValidationError
from security_lab.services.projects import EnvironmentView, ProjectError, ProjectView
from security_lab.services.scope import Attestation, RequestView, ScopeError
from views import ui
from views.common import current_user, get_context

ENV_LABELS = {
    EnvironmentKind.LAB: "Laboratorio aislado",
    EnvironmentKind.AUTHORIZED: "Entorno autorizado",
}
ENV_HELP = {
    EnvironmentKind.LAB: "Local y aislado. Solo admite direcciones locales o privadas.",
    EnvironmentKind.AUTHORIZED: "No productivo, con autorización expresa documentada.",
}
KIND_LABELS = {
    ScopeKind.HOST: "Host",
    ScopeKind.URL_PREFIX: "Prefijo de URL",
    ScopeKind.CIDR: "Rango de red (CIDR)",
    ScopeKind.PATH: "Directorio de código",
}
KIND_PLACEHOLDER = {
    ScopeKind.HOST: "juice-shop:3000",
    ScopeKind.URL_PREFIX: "http://127.0.0.1:3000/rest/",
    ScopeKind.CIDR: "172.30.0.0/24",
    ScopeKind.PATH: "/Users/tu-usuario/proyectos/mi-app",
}
TEST_LABELS = {
    TestType.STATIC_CODE: "Análisis estático de código",
    TestType.DEPENDENCY_SCAN: "Análisis de dependencias",
    TestType.DYNAMIC_PASSIVE: "Dinámico pasivo (ZAP baseline)",
    TestType.DYNAMIC_ACTIVE: "Dinámico activo",
}
STATUS_TONE: dict[RequestStatus, ui.Tone] = {
    RequestStatus.PENDING: "amber",
    RequestStatus.APPROVED: "green",
    RequestStatus.REJECTED: "red",
    RequestStatus.CANCELLED: "neutral",
}
STATUS_LABEL = {
    RequestStatus.PENDING: "Pendiente",
    RequestStatus.APPROVED: "Aprobada",
    RequestStatus.REJECTED: "Rechazada",
    RequestStatus.CANCELLED: "Cancelada",
}


def render() -> None:
    ctx = get_context()
    ui.page_header(
        "Proyectos",
        "Proyectos y alcance autorizado",
        "Todo destino está denegado salvo que una persona apruebe expresamente su inclusión.",
    )

    projects = ctx.projects.list_projects()
    if not projects:
        with ui.card("empty"):
            st.html(
                '<div class="sl-card-title">Crea tu primer proyecto</div>'
                '<div class="sl-muted">Un proyecto agrupa una aplicación propia, sus '
                "entornos y el alcance autorizado para auditarla.</div>"
            )
            _new_project_form(ctx, key="first")
        return

    top_left, top_right = st.columns([3, 1], vertical_alignment="bottom")
    with top_left:
        project = st.selectbox(
            "Proyecto", projects, format_func=lambda p: p.name, key="project_select"
        )
    with top_right, st.popover("Nuevo proyecto", icon=":material/add:", width="stretch"):
        _new_project_form(ctx, key="popover")
    if project is None:
        return
    if project.description:
        st.caption(project.description)

    envs = ctx.projects.list_environments(project.id)
    pending = [r for r in ctx.scope.list_requests(project.id) if r.status == RequestStatus.PENDING]
    tabs = st.tabs(
        [
            "Alcance autorizado",
            f"Solicitudes ({len(pending)})" if pending else "Solicitudes",
            "Entornos",
            "Comprobar destino",
            "Actividad",
        ]
    )
    with tabs[0]:
        _scope_tab(ctx, project, envs)
    with tabs[1]:
        _requests_tab(ctx, project, envs, pending)
    with tabs[2]:
        _environments_tab(ctx, project, envs)
    with tabs[3]:
        _check_tab(ctx, project)
    with tabs[4]:
        _activity_tab(ctx, project)


# --------------------------------------------------------------------------- proyectos
def _new_project_form(ctx: AppContext, key: str) -> None:
    with st.form(f"new_project_{key}", clear_on_submit=True, border=False):
        name = st.text_input("Nombre", placeholder="Juice Shop (laboratorio)")
        description = st.text_area(
            "Descripción", height=80, placeholder="Aplicación propia o laboratorio de evaluación"
        )
        if st.form_submit_button("Crear proyecto", type="primary", icon=":material/add:"):
            try:
                ctx.projects.create_project(current_user(), name, description)
            except ProjectError as exc:
                st.error(str(exc))
            else:
                st.toast("Proyecto creado", icon=":material/check_circle:")
                st.rerun()


# --------------------------------------------------------------------------- alcance
def _scope_tab(ctx: AppContext, project: ProjectView, envs: list[EnvironmentView]) -> None:
    entries = ctx.scope.list_entries(project.id)
    env_names = {e.id: e.name for e in envs}
    if not entries:
        with ui.card("scope-empty"):
            st.html(
                '<div class="sl-card-title">Sin alcance autorizado</div>'
                '<div class="sl-muted">Este proyecto no puede someterse a ninguna prueba '
                "todavía. Crea una solicitud en la pestaña <b>Solicitudes</b>.</div>"
            )
        return
    st.dataframe(
        [
            {
                "ID": e.id,
                "Tipo": KIND_LABELS[e.kind],
                "Destino": e.value,
                "Entorno": env_names.get(e.environment_id, "—") if e.environment_id else "—",
                "Pruebas permitidas": ", ".join(TEST_LABELS[t] for t in e.test_types),
                "Aprobado por": e.approved_by,
                "Fecha (UTC)": e.approved_at.replace("T", " ")[:16],
            }
            for e in entries
        ],
        hide_index=True,
        width="stretch",
    )
    with st.expander("Revocar una entrada", icon=":material/block:"):
        st.caption("Reducir el alcance no necesita aprobación, pero queda registrado.")
        entry = st.selectbox(
            "Entrada", entries, format_func=lambda e: f"#{e.id} · {e.value}", key="revoke_entry"
        )
        reason = st.text_input("Motivo", key="revoke_reason")
        if st.button("Revocar", icon=":material/block:", key="revoke_btn") and entry:
            ctx.scope.revoke_entry(entry.id, actor=current_user(), reason=reason)
            st.toast("Entrada revocada", icon=":material/check_circle:")
            st.rerun()


# --------------------------------------------------------------------------- solicitudes
def _requests_tab(
    ctx: AppContext,
    project: ProjectView,
    envs: list[EnvironmentView],
    pending: list[RequestView],
) -> None:
    env_by_id = {e.id: e for e in envs}
    if pending:
        st.subheader("Pendientes de decisión")
        for req in pending:
            _pending_card(ctx, req, env_by_id.get(req.environment_id or -1))
        st.write("")

    st.subheader("Nueva solicitud de ampliación")
    with ui.card("new-request"):
        _new_request_form(ctx, project, envs)

    decided = [r for r in ctx.scope.list_requests(project.id) if r.status != RequestStatus.PENDING]
    if decided:
        with st.expander(f"Historial ({len(decided)})", icon=":material/history:"):
            st.dataframe(
                [
                    {
                        "ID": r.id,
                        "Estado": STATUS_LABEL[r.status],
                        "Destino": r.value,
                        "Solicitado por": f"{r.requested_by} ({r.requested_by_kind.value})",
                        "Decidido por": r.decided_by or "—",
                        "Nota": r.decision_note,
                    }
                    for r in decided
                ],
                hide_index=True,
                width="stretch",
            )


def _pending_card(ctx: AppContext, req: RequestView, env: EnvironmentView | None) -> None:
    with ui.card(f"req-{req.id}"):
        origin_tone: ui.Tone = "red" if req.requested_by_kind == ActorKind.AI else "neutral"
        tests = " ".join(ui.badge(TEST_LABELS[t], "indigo") for t in req.test_types)
        env_badge = ui.badge(ENV_LABELS[env.kind], "neutral") if env else ""
        st.html(
            f'<div style="display:flex;gap:.4rem;align-items:center;flex-wrap:wrap">'
            f"{ui.badge(STATUS_LABEL[req.status], STATUS_TONE[req.status])}"
            f"{ui.badge(KIND_LABELS[req.kind], 'neutral')}{env_badge}"
            f"{ui.badge('Origen: ' + req.requested_by_kind.value, origin_tone)}</div>"
            f'<div style="margin:.7rem 0 .4rem">{ui.mono(req.value)}</div>'
            f'<div style="margin-bottom:.5rem">{tests}</div>'
            f'<div class="sl-muted">Motivo: {ui.escape(req.reason)} · Solicitado por '
            f"{ui.escape(req.requested_by)} el {ui.escape(req.requested_at[:16].replace('T', ' '))}"
            f" UTC</div>"
        )
        if req.requested_by_kind == ActorKind.AI:
            st.warning(
                "Esta solicitud la propuso un modelo de IA. Revísala con especial cuidado.",
                icon=":material/smart_toy:",
            )
        if TestType.DYNAMIC_ACTIVE in req.test_types:
            st.warning(
                "Incluye pruebas dinámicas activas, que envían ataques al destino.",
                icon=":material/warning:",
            )

        a1, a2, a3 = st.columns(3)
        has_auth = a1.checkbox("Tengo autorización expresa", key=f"auth_{req.id}")
        not_prod = a2.checkbox("No es producción", key=f"prod_{req.id}")
        no_creds = a3.checkbox("Sin credenciales reales", key=f"cred_{req.id}")
        ref_label = "Referencia de la autorización"
        if env and env.kind == EnvironmentKind.AUTHORIZED:
            ref_label += " (obligatoria)"
        reference = st.text_input(
            ref_label, key=f"ref_{req.id}", placeholder="Documento, correo o ticket"
        )
        note = st.text_input("Nota (opcional)", key=f"note_{req.id}")

        b1, b2, _ = st.columns([1, 1, 3])
        if b1.button(
            "Aprobar",
            type="primary",
            icon=":material/check:",
            key=f"approve_{req.id}",
            width="stretch",
        ):
            try:
                ctx.scope.approve_request(
                    req.id,
                    approver=current_user(),
                    approver_kind=ActorKind.HUMAN,
                    attestation=Attestation(has_auth, not_prod, no_creds, reference),
                    note=note,
                )
            except (ScopeError, ScopeValidationError) as exc:
                st.error(str(exc))
            else:
                st.toast("Alcance ampliado", icon=":material/check_circle:")
                st.rerun()
        if b2.button("Rechazar", icon=":material/close:", key=f"reject_{req.id}", width="stretch"):
            ctx.scope.reject_request(req.id, actor=current_user(), note=note)
            st.toast("Solicitud rechazada")
            st.rerun()


def _new_request_form(ctx: AppContext, project: ProjectView, envs: list[EnvironmentView]) -> None:
    kind = (
        st.segmented_control(
            "Tipo de destino",
            list(ScopeKind),
            format_func=lambda k: KIND_LABELS[k],
            default=ScopeKind.HOST,
            key="req_kind",
        )
        or ScopeKind.HOST
    )
    is_path = kind == ScopeKind.PATH
    env = None
    if not is_path:
        if not envs:
            st.info(
                "Para destinos de red, crea antes un entorno en la pestaña **Entornos**.",
                icon=":material/info:",
            )
            return
        env = st.selectbox(
            "Entorno", envs, key="req_env", format_func=lambda e: f"{e.name} · {ENV_LABELS[e.kind]}"
        )
    value = st.text_input("Destino", placeholder=KIND_PLACEHOLDER[kind], key="req_value")
    options = sorted(PATH_TEST_TYPES if is_path else NETWORK_TEST_TYPES)
    tests = st.pills(
        "Pruebas solicitadas",
        options,
        selection_mode="multi",
        format_func=lambda t: TEST_LABELS[t],
        default=[options[0]],
        key="req_tests",
    )
    reason = st.text_input(
        "Motivo", key="req_reason", placeholder="Evaluar el laboratorio local de Juice Shop"
    )
    if st.button("Enviar solicitud", type="primary", icon=":material/send:", key="req_send"):
        try:
            ctx.scope.request_change(
                actor=current_user(),
                actor_kind=ActorKind.HUMAN,
                project_id=project.id,
                environment_id=env.id if env else None,
                kind=kind,
                value=value,
                test_types=list(tests or []),
                reason=reason,
            )
        except (ScopeError, ScopeValidationError) as exc:
            st.error(str(exc))
        else:
            st.toast(
                "Solicitud creada: queda pendiente de aprobación", icon=":material/hourglass_top:"
            )
            st.rerun()


# --------------------------------------------------------------------------- entornos
def _environments_tab(ctx: AppContext, project: ProjectView, envs: list[EnvironmentView]) -> None:
    if envs:
        cols = st.columns(3)
        for i, env in enumerate(envs):
            with cols[i % 3], ui.card(f"env-{env.id}"):
                tone: ui.Tone = "green" if env.kind == EnvironmentKind.LAB else "amber"
                notes = (
                    f'<div class="sl-muted" style="margin-top:.4rem">{ui.escape(env.notes)}</div>'
                )
                st.html(
                    f"{ui.badge(ENV_LABELS[env.kind], tone)}"
                    f'<div class="sl-card-title" style="margin-top:.55rem">'
                    f"{ui.escape(env.name)}</div>"
                    f'<div class="sl-muted">{ENV_HELP[env.kind]}</div>'
                    f"{notes if env.notes else ''}"
                )
        st.write("")
    st.subheader("Nuevo entorno")
    with ui.card("new-env"), st.form("new_env", clear_on_submit=True, border=False):
        name = st.text_input("Nombre", placeholder="lab-local")
        kind = st.radio(
            "Tipo",
            list(EnvironmentKind),
            horizontal=True,
            format_func=lambda k: ENV_LABELS[k],
            captions=[ENV_HELP[k] for k in EnvironmentKind],
        )
        notes = st.text_input("Notas", placeholder="Docker Compose en esta máquina")
        if st.form_submit_button("Crear entorno", type="primary", icon=":material/add:"):
            try:
                ctx.projects.create_environment(
                    current_user(), project.id, name, EnvironmentKind(kind), notes
                )
            except ProjectError as exc:
                st.error(str(exc))
            else:
                st.toast("Entorno creado", icon=":material/check_circle:")
                st.rerun()


# --------------------------------------------------------------------------- comprobación
def _check_tab(ctx: AppContext, project: ProjectView) -> None:
    st.caption(
        "Simula la comprobación que hará el sistema antes de cualquier prueba. "
        "No se envía nada al destino: solo se resuelve su DNS. La comprobación queda "
        "registrada."
    )
    with ui.card("check"):
        target = st.text_input(
            "URL o ruta", placeholder="http://127.0.0.1:3000/rest/products", key="check_target"
        )
        test = st.selectbox(
            "Tipo de prueba", list(TestType), key="check_test", format_func=lambda t: TEST_LABELS[t]
        )
        if st.button("Comprobar", icon=":material/policy:", key="check_btn") and target and test:
            if test in PATH_TEST_TYPES:
                decision = ctx.guard.check_path(project.id, target, test, actor=current_user())
            else:
                decision = ctx.guard.check_url(project.id, target, test, actor=current_user())
            if decision.allowed:
                st.success(f"Permitido · {ui.md(decision.reason)}", icon=":material/verified_user:")
            else:
                st.error(f"Denegado · {ui.md(decision.reason)}", icon=":material/gpp_bad:")
            if decision.pinned_ips:
                st.html(
                    f'<div class="sl-muted">IP resueltas (la prueba usará solo estas): '
                    f"{' '.join(ui.mono(ip) for ip in decision.pinned_ips)}</div>"
                )


# --------------------------------------------------------------------------- actividad
def _activity_tab(ctx: AppContext, project: ProjectView) -> None:
    rows = [
        r
        for r in ctx.audit.recent(limit=500)
        if r.target == f"project:{project.id}" or r.details.get("project_id") == project.id
    ]
    if not rows:
        st.caption("Sin actividad registrada para este proyecto.")
        return
    st.dataframe(
        [
            {
                "Fecha (UTC)": r.ts[:19].replace("T", " "),
                "Usuario": r.actor,
                "Acción": r.action,
                "Objetivo": r.target,
                "Resultado": ("permitido" if r.details.get("allowed") else "denegado")
                if "allowed" in r.details
                else "",
            }
            for r in rows[:200]
        ],
        hide_index=True,
        width="stretch",
    )
