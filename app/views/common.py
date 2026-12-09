from __future__ import annotations

import streamlit as st

from security_lab.context import AppContext, build_context


@st.cache_resource
def get_context() -> AppContext:
    return build_context()


def phase_notice(phase: int, what: str) -> None:
    st.info(f"**Disponible en la fase {phase}.** {what}", icon="🚧")
