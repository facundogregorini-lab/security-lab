from __future__ import annotations

import streamlit as st

from views import ui


def render() -> None:
    ui.page_header(
        "Resultados",
        "Hallazgos e informes",
        "Resultados normalizados de Semgrep, Trivy y OWASP ZAP, con su origen.",
    )
    ui.coming_soon(
        2,
        "Importación de resultados, hallazgos normalizados, agrupación de "
        "duplicados y generación de informes.",
    )
    st.write("")
    c1, c2 = st.columns(2)
    with c1, ui.card("origin"):
        st.html(
            '<div class="sl-card-title">El origen no cambia nunca</div>'
            f'<div style="margin:.4rem 0">{ui.badge("tool", "neutral")} '
            f"{ui.badge('ai', 'indigo')} {ui.badge('human', 'green')}</div>"
            '<div class="sl-muted">Lo que aporte la IA sobre un hallazgo de herramienta se '
            "muestra como enriquecimiento aparte y no cuenta como detección del modelo.</div>"
        )
    with c2, ui.card("untrusted"):
        st.html(
            '<div class="sl-card-title">Datos no confiables</div>'
            '<div class="sl-muted" style="margin-top:.4rem">Los informes y el código '
            "importados se tratan siempre como datos y nunca como instrucciones para el "
            "modelo.</div>"
        )
