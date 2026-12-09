from __future__ import annotations

import streamlit as st

from security_lab.context import AppContext
from security_lab.domain.enums import ProviderKind, ProviderTrust
from security_lab.policies.audit import Checkpoint
from views import ui
from views.common import current_user, get_context

TRUST_TEXT = {
    ProviderTrust.LOCAL: "En esta máquina",
    ProviderTrust.PRIVATE: "Servidor propio",
    ProviderTrust.EXTERNAL: "Tercero",
}


def render() -> None:
    ctx = get_context()
    ui.page_header(
        "Ajustes",
        "Modelos y configuración",
        "Proveedores de IA, rutas locales y registro de auditoría.",
    )
    tab_models, tab_config, tab_audit = st.tabs(["Modelos", "Configuración", "Auditoría"])

    with tab_models:
        ui.coming_soon(3, "Alta y prueba de modelos desde la interfaz, sin tocar el código.")
        st.write("")
        c1, c2 = st.columns(2)
        with c1, ui.card("kinds"):
            st.html(
                '<div class="sl-card-title">Tipos de proveedor</div>'
                f'<div style="margin-top:.5rem">'
                f"{' '.join(ui.badge(k.value, 'indigo') for k in ProviderKind)}</div>"
            )
        with c2, ui.card("trust"):
            st.html(
                '<div class="sl-card-title">Dónde se procesan los datos</div>'
                '<div style="margin-top:.5rem">'
                + " ".join(
                    ui.badge(f"{t.value} · {TRUST_TEXT[t]}", "neutral") for t in ProviderTrust
                )
                + "</div>"
            )
        st.caption(
            "Las claves de API se leen solo de variables de entorno; nunca se guardan en "
            "la base de datos ni en el registro de auditoría."
        )

    with tab_config, ui.card("paths"):
        s = ctx.settings
        st.html(
            "".join(
                f'<div class="sl-muted">{label}</div><div style="margin:.15rem 0 .7rem">'
                f"{ui.mono(str(value))}</div>"
                for label, value in [
                    ("Directorio de datos", s.home),
                    ("Base de datos", s.db_path),
                    ("Clave de auditoría (permisos 0600)", s.audit_key_path),
                    ("Anclas de auditoría", s.audit_anchor_path),
                ]
            )
        )

    with tab_audit:
        _render_audit(ctx)


def _render_audit(ctx: AppContext) -> None:
    left, right = st.columns([3, 2])
    with left, ui.card("verify"):
        st.html(
            '<div class="sl-card-title">Verificar integridad</div>'
            '<div class="sl-muted">Comprueba firmas, encadenamiento y anclas. Opcionalmente, '
            "contrasta un checkpoint guardado fuera de este equipo.</div>"
        )
        external = st.text_input("Checkpoint externo (opcional)", placeholder="<seq>:<hash>")
        if st.button("Verificar registro", type="primary", icon=":material/verified:"):
            checkpoint = None
            if external.strip():
                try:
                    checkpoint = Checkpoint.parse(external)
                except ValueError as exc:
                    st.error(str(exc))
                    return
            report = ctx.audit.verify(checkpoint)
            ctx.audit.record(
                current_user(),
                "audit.verify",
                details={"ok": report.ok, "errors": len(report.errors)},
            )
            if report.ok:
                st.success(
                    f"Integridad correcta · {report.entries_checked} entradas",
                    icon=":material/verified_user:",
                )
            else:
                st.error("Se detectaron manipulaciones", icon=":material/gpp_bad:")
            for issue in report.issues:
                where = f" (seq {issue.seq})" if issue.seq is not None else ""
                (st.error if issue.severity == "error" else st.warning)(f"{issue.message}{where}")
    with right, ui.card("checkpoint"):
        head = ctx.audit.checkpoint()
        st.html(
            '<div class="sl-card-title">Checkpoint actual</div>'
            '<div class="sl-muted">Guárdalo fuera del equipo (gestor de contraseñas, nota en '
            "el móvil…) para poder detectar una reescritura completa del registro.</div>"
        )
        if head:
            st.code(head.to_string(), language=None, wrap_lines=True)

    st.subheader("Entradas recientes")
    rows = ctx.audit.recent(limit=200)
    st.dataframe(
        [
            {
                "#": r.seq,
                "Fecha (UTC)": r.ts[:19].replace("T", " "),
                "Usuario": r.actor,
                "Acción": r.action,
                "Objetivo": r.target,
                "Detalles": r.details,
            }
            for r in rows
        ],
        width="stretch",
        hide_index=True,
    )
