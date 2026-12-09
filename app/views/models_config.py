from __future__ import annotations

import getpass

import streamlit as st

from security_lab.domain.enums import ProviderKind, ProviderTrust
from security_lab.policies.audit import Checkpoint
from views.common import get_context, phase_notice


def render() -> None:
    ctx = get_context()
    st.title("⚙️ Modelos y configuración")
    tab_models, tab_config, tab_audit = st.tabs(["Modelos", "Configuración", "Auditoría"])

    with tab_models:
        phase_notice(3, "Alta de modelos y selección desde la interfaz, sin tocar el código.")
        st.markdown(
            "**Tipos de proveedor previstos:** " + ", ".join(f"`{k.value}`" for k in ProviderKind)
        )
        st.markdown("**Niveles de confianza:** " + ", ".join(f"`{t.value}`" for t in ProviderTrust))
        st.caption(
            "Las claves de API se leen solo de variables de entorno; nunca se guardan "
            "en la base de datos ni en el registro de auditoría."
        )

    with tab_config:
        st.markdown(f"- Directorio de datos: `{ctx.settings.home}`")
        st.markdown(f"- Base de datos: `{ctx.settings.db_path}`")
        st.markdown(f"- Clave de auditoría: `{ctx.settings.audit_key_path}` (permisos 0600)")
        st.markdown(f"- Anclas de auditoría: `{ctx.settings.audit_anchor_path}`")

    with tab_audit:
        _render_audit(ctx)


def _render_audit(ctx) -> None:  # type: ignore[no-untyped-def]
    st.subheader("Verificación de integridad")
    external = st.text_input(
        "Checkpoint externo (opcional)",
        placeholder="<seq>:<hash>",
        help="Pega un checkpoint guardado fuera de esta máquina para contrastarlo.",
    )
    if st.button("Verificar registro"):
        checkpoint = None
        if external.strip():
            try:
                checkpoint = Checkpoint.parse(external)
            except ValueError as exc:
                st.error(str(exc))
                return
        report = ctx.audit.verify(checkpoint)
        ctx.audit.record(
            getpass.getuser(),
            "audit.verify",
            details={"ok": report.ok, "errors": len(report.errors)},
        )
        if report.ok:
            st.success(f"Integridad OK · {report.entries_checked} entradas verificadas")
        else:
            st.error("Se detectaron manipulaciones")
        for issue in report.issues:
            where = f" (seq {issue.seq})" if issue.seq is not None else ""
            (st.error if issue.severity == "error" else st.warning)(f"{issue.message}{where}")

    head = ctx.audit.checkpoint()
    if head:
        st.markdown(
            "**Checkpoint actual** — guárdalo fuera de este equipo (gestor de "
            "contraseñas, nota en el móvil…) para poder detectar una reescritura completa."
        )
        st.code(head.to_string(), language=None)

    st.subheader("Entradas recientes")
    rows = ctx.audit.recent(limit=200)
    st.dataframe(
        [
            {
                "seq": r.seq,
                "fecha (UTC)": r.ts,
                "actor": r.actor,
                "acción": r.action,
                "objetivo": r.target,
                "detalles": r.details,
            }
            for r in rows
        ],
        use_container_width=True,
        hide_index=True,
    )
