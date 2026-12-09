"""Punto de entrada de la interfaz: ``make start`` o ``uv run streamlit run app/main.py``."""

from __future__ import annotations

import getpass

import streamlit as st

from views import common, dashboard, experiments, findings, models_config, projects

st.set_page_config(page_title="Security Lab", page_icon="🛡️", layout="wide")

ctx = common.get_context()
if not st.session_state.get("_session_logged"):
    ctx.audit.record(getpass.getuser(), "ui.session_start")
    st.session_state["_session_logged"] = True

pages = [
    st.Page(dashboard.render, title="Dashboard", icon="📊", default=True),
    st.Page(projects.render, title="Proyectos y alcance", icon="📁", url_path="proyectos"),
    st.Page(experiments.render, title="Experimentos", icon="🧪", url_path="experimentos"),
    st.Page(findings.render, title="Hallazgos e informes", icon="🔎", url_path="hallazgos"),
    st.Page(
        models_config.render, title="Modelos y configuración", icon="⚙️", url_path="configuracion"
    ),
]
st.navigation(pages).run()
