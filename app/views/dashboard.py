from __future__ import annotations

import streamlit as st

from security_lab import __version__
from security_lab.domain.enums import ExperimentMode
from views.common import get_context

MODE_LABELS = {
    ExperimentMode.TOOLS_ONLY: "Herramientas sin IA",
    ExperimentMode.AI_CODE_REVIEW: "IA sobre código propio (solo lectura)",
    ExperimentMode.TOOLS_PLUS_AI: "Herramientas + análisis de IA",
}


def render() -> None:
    ctx = get_context()
    st.title("📊 Dashboard")
    st.caption(f"Security Lab {__version__} · MVP local · datos en `{ctx.settings.home}`")

    report = ctx.audit.verify()
    c1, c2, c3 = st.columns(3)
    c1.metric("Entradas de auditoría", report.entries_checked)
    c2.metric("Integridad del registro", "OK" if report.ok else "ALTERADO")
    c3.metric("Avisos de integridad", len(report.warnings))
    if not report.ok:
        st.error(
            "Se detectaron manipulaciones en el registro de auditoría. "
            "Revisa **Modelos y configuración → Auditoría**."
        )

    st.subheader("Modalidades de experimentación")
    for mode, label in MODE_LABELS.items():
        st.markdown(f"- **{label}** (`{mode.value}`)")

    st.subheader("Estado del desarrollo")
    st.table(
        {
            "Fase": ["0", "1", "2", "3", "4", "5", "6", "7"],
            "Contenido": [
                "Base, auditoría, interfaz",
                "Proyectos y alcance autorizado",
                "Importación y hallazgos",
                "Pasarela de modelos y redacción de secretos",
                "Pipeline de IA y revisión humana",
                "Experimentos y métricas",
                "Laboratorio Docker (Juice Shop)",
                "Endurecimiento y documentación final",
            ],
            "Estado": ["✅", "⏳", "⏳", "⏳", "⏳", "⏳", "⏳", "⏳"],
        }
    )
