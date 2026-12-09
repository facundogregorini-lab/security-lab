from __future__ import annotations

import getpass

import streamlit as st

from security_lab.context import AppContext, build_context


@st.cache_resource
def get_context() -> AppContext:
    return build_context()


def current_user() -> str:
    return getpass.getuser()
