from __future__ import annotations

import streamlit as st

from views.common import phase_notice


def render() -> None:
    st.title("📁 Proyectos y alcance autorizado")
    phase_notice(
        1,
        "Registro de proyectos propios, entornos (laboratorio o autorizado), lista de "
        "destinos permitidos y solicitudes de ampliación de alcance con aprobación humana.",
    )
    st.markdown(
        """
**Reglas que aplicará esta sección**

- Todo destino no registrado se deniega por defecto.
- Las pruebas dinámicas solo se permiten contra laboratorios locales aislados o
  entornos marcados como autorizados.
- Cualquier ampliación del alcance crea una solicitud *pendiente*; solo una persona
  puede aprobarla y la decisión queda en el registro de auditoría.
"""
    )
