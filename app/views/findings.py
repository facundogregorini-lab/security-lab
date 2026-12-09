from __future__ import annotations

import streamlit as st

from views.common import phase_notice


def render() -> None:
    st.title("🔎 Hallazgos e informes")
    phase_notice(
        2,
        "Importación de resultados de Semgrep, Trivy y OWASP ZAP, hallazgos normalizados, "
        "agrupación de duplicados y generación de informes.",
    )
    st.markdown(
        """
Cada hallazgo mostrará su **origen** (herramienta, IA o humano), que no cambia nunca.
Las clasificaciones, prioridades y recomendaciones de la IA sobre hallazgos de
herramientas se muestran como *enriquecimientos* separados.

Los informes y el código importados se tratan siempre como **datos no confiables**.
"""
    )
