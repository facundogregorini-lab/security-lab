from __future__ import annotations

import streamlit as st

from views import ui

MODES = [
    ("Herramientas sin IA", "tools_only", "Herramienta", "Semgrep, Trivy y ZAP. Es la línea base."),
    (
        "IA sobre código propio",
        "ai_code_review",
        "Modelo",
        "El modelo lee el código en solo lectura, sin ver resultados de herramientas.",
    ),
    (
        "Herramientas + IA",
        "tools_plus_ai",
        "Herramienta; modelo solo si el hallazgo es nuevo",
        "La IA clasifica, deduplica, prioriza y remedia, y puede proponer hallazgos nuevos.",
    ),
]
RECORDED = [
    "Modelo y versión exacta",
    "Proveedor de inferencia",
    "Versión del código evaluado",
    "Versiones de herramientas",
    "Versión de los prompts",
    "Parámetros de inferencia",
    "Tokens",
    "Tiempo y coste",
    "Confirmados y falsos positivos",
    "Intervenciones humanas",
]


def render() -> None:
    ui.page_header(
        "Laboratorio",
        "Experimentos",
        "Compara modelos abiertos y cerrados en condiciones equivalentes y repetibles.",
    )
    ui.coming_soon(5, "Crear, ejecutar, repetir y comparar experimentos entre modelos.")
    st.write("")
    st.subheader("Modalidades")
    cols = st.columns(3)
    for col, (title, code, credit, text) in zip(cols, MODES, strict=True):
        with col, ui.card(f"exp-{code}"):
            st.html(
                f'<div class="sl-card-title">{title}</div>'
                f'<div style="margin:.15rem 0 .55rem">{ui.mono(code)}</div>'
                f'<div class="sl-muted" style="margin-bottom:.6rem">{text}</div>'
                f'<div class="sl-muted">Crédito de detección</div>'
                f"{ui.badge(credit, 'indigo')}"
            )
    st.write("")
    st.subheader("Qué se registra en cada ejecución")
    with ui.card("recorded"):
        st.html(" ".join(ui.badge(item, "neutral") for item in RECORDED))
