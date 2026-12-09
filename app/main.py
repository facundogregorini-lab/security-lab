"""Punto de entrada de la interfaz: ``make start`` o ``uv run streamlit run app/main.py``."""

from __future__ import annotations

from pathlib import Path

import streamlit as st

from views import common, dashboard, experiments, findings, models_config, projects, ui

st.set_page_config(page_title="Security Lab", page_icon=":material/shield:", layout="wide")
st.logo(str(Path(__file__).parent / "static" / "logo.svg"), size="large")
ui.inject_css()

ctx = common.get_context()
if not st.session_state.get("_session_logged"):
    ctx.audit.record(common.current_user(), "ui.session_start")
    st.session_state["_session_logged"] = True

pages = [
    st.Page(dashboard.render, title="Dashboard", icon=":material/space_dashboard:", default=True),
    st.Page(
        projects.render,
        title="Proyectos y alcance",
        icon=":material/folder_shared:",
        url_path="proyectos",
    ),
    st.Page(
        experiments.render, title="Experimentos", icon=":material/science:", url_path="experimentos"
    ),
    st.Page(
        findings.render,
        title="Hallazgos e informes",
        icon=":material/plagiarism:",
        url_path="hallazgos",
    ),
    st.Page(
        models_config.render,
        title="Modelos y configuración",
        icon=":material/tune:",
        url_path="configuracion",
    ),
]
st.session_state["_pages"] = {p.url_path or "dashboard": p for p in pages}
st.navigation(pages).run()
