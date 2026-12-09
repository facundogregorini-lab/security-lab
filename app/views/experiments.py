from __future__ import annotations

import streamlit as st

from views.common import phase_notice


def render() -> None:
    st.title("🧪 Experimentos")
    phase_notice(
        5,
        "Creación, ejecución, repetición y comparación de experimentos entre modelos.",
    )
    st.markdown(
        """
| Modalidad | Qué hace | Crédito de detección |
|---|---|---|
| Herramientas sin IA | Semgrep, Trivy y ZAP | Herramienta |
| IA sobre código propio | El modelo lee el código en solo lectura, sin ver resultados de herramientas | Modelo |
| Herramientas + IA | La IA clasifica, deduplica, prioriza y propone remediaciones, y puede proponer hallazgos nuevos | Herramienta para lo que ya detectó; modelo solo para hallazgos nuevos no detectados antes |

Cada ejecución guardará un manifiesto de reproducibilidad: modelo y versión exacta,
proveedor, versión del código evaluado, versiones de herramientas y prompts,
parámetros de inferencia, tokens, tiempo, coste, hallazgos confirmados, falsos
positivos e intervenciones humanas.
"""
    )
