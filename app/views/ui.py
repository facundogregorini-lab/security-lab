"""Componentes visuales compartidos.

Todo dato variable que se inserta en HTML pasa por ``html.escape``, y todo dato variable
que se muestra con un componente que interpreta Markdown (``st.caption``, ``st.error``…)
pasa por :func:`md`: los nombres de proyectos, destinos y motivos los escribe el usuario
o vienen de informes externos, de herramientas o del modelo.
"""

from __future__ import annotations

from html import escape
from typing import Literal

import streamlit as st

Tone = Literal["neutral", "indigo", "green", "amber", "orange", "red", "blue"]

_CSS = """
<style>
.block-container {padding-top: 2.4rem; padding-bottom: 4rem; max-width: 1180px;}
[data-testid="stSidebarNav"] a {border-radius: .55rem;}
/* Tarjetas: st.container(border=True, key="card-...") */
[class*="st-key-card"] {
  background: #FFFFFF; border: 1px solid #E4E7EE !important; border-radius: 14px;
  box-shadow: 0 1px 2px rgba(16,24,40,.04), 0 1px 3px rgba(16,24,40,.06);
}
.sl-header {margin-bottom: 1.4rem;}
.sl-eyebrow {font-size: .74rem; font-weight: 650; letter-spacing: .08em;
  text-transform: uppercase; color: #6366F1; margin-bottom: .25rem;}
.sl-title {font-size: 1.9rem; font-weight: 700; color: #111827; margin: 0; line-height: 1.2;}
.sl-subtitle {color: #6B7280; font-size: .98rem; margin-top: .35rem; max-width: 760px;}
.sl-stat {background: #FFFFFF; border: 1px solid #E4E7EE; border-radius: 14px;
  padding: 1rem 1.15rem; box-shadow: 0 1px 2px rgba(16,24,40,.04);}
.sl-stat-label {font-size: .8rem; color: #6B7280; font-weight: 550;}
.sl-stat-value {font-size: 1.75rem; font-weight: 700; color: #111827; margin-top: .15rem;
  font-variant-numeric: tabular-nums;}
.sl-stat-hint {font-size: .78rem; color: #9CA3AF; margin-top: .1rem;}
.sl-badge {display: inline-block; padding: .14rem .55rem; border-radius: 999px;
  font-size: .74rem; font-weight: 600; line-height: 1.4; border: 1px solid transparent;
  white-space: nowrap;}
.sl-neutral {background: #F3F4F6; color: #374151; border-color: #E5E7EB;}
.sl-indigo {background: #EEF2FF; color: #4338CA; border-color: #E0E7FF;}
.sl-green {background: #ECFDF5; color: #047857; border-color: #D1FAE5;}
.sl-amber {background: #FFFBEB; color: #B45309; border-color: #FEF3C7;}
.sl-red {background: #FEF2F2; color: #B91C1C; border-color: #FEE2E2;}
.sl-orange {background: #FFF7ED; color: #C2410C; border-color: #FFEDD5;}
.sl-blue {background: #EFF6FF; color: #1D4ED8; border-color: #DBEAFE;}
.sl-bar-row {display: flex; align-items: center; gap: .7rem; margin: .35rem 0; font-size: .88rem;}
.sl-bar-label {width: 6.5rem; color: #374151;}
.sl-bar-track {flex: 1; background: #F3F4F8; border-radius: 999px; height: .55rem; overflow: hidden;}
.sl-bar-fill {height: 100%; border-radius: 999px;}
.sl-bar-value {width: 2.5rem; text-align: right; font-variant-numeric: tabular-nums; color: #111827;
  font-weight: 600;}
.sl-pre {white-space: pre-wrap; word-break: break-word; font-size: .9rem; color: #374151;}
.sl-muted {color: #6B7280; font-size: .88rem;}
.sl-card-title {font-weight: 650; font-size: 1rem; color: #111827; margin-bottom: .2rem;}
.sl-mono {font-family: 'SF Mono', Menlo, Consolas, monospace; font-size: .86rem;
  background: #F3F4F8; padding: .1rem .4rem; border-radius: 6px; word-break: break-all;}
.sl-step {display: flex; align-items: center; gap: .7rem; padding: .45rem 0;
  border-bottom: 1px dashed #EEF0F4; font-size: .92rem;}
.sl-step:last-child {border-bottom: none;}
.sl-dot {width: 1.55rem; height: 1.55rem; border-radius: 999px; display: inline-flex;
  align-items: center; justify-content: center; font-size: .75rem; font-weight: 700;
  flex-shrink: 0;}
.sl-dot-done {background: #4F46E5; color: #fff;}
.sl-dot-next {background: #EEF2FF; color: #4338CA; border: 1px solid #C7D2FE;}
.sl-dot-todo {background: #F3F4F6; color: #9CA3AF;}
</style>
"""


def inject_css() -> None:
    st.html(_CSS)


def page_header(eyebrow: str, title: str, subtitle: str = "") -> None:
    sub = f'<div class="sl-subtitle">{escape(subtitle)}</div>' if subtitle else ""
    st.html(
        f'<div class="sl-header"><div class="sl-eyebrow">{escape(eyebrow)}</div>'
        f'<h1 class="sl-title">{escape(title)}</h1>{sub}</div>'
    )


def stat(label: str, value: object, hint: str = "") -> None:
    hint_html = f'<div class="sl-stat-hint">{escape(hint)}</div>' if hint else ""
    st.html(
        f'<div class="sl-stat"><div class="sl-stat-label">{escape(label)}</div>'
        f'<div class="sl-stat-value">{escape(str(value))}</div>{hint_html}</div>'
    )


_MD_SPECIAL = frozenset("\\`*_{}[]()#+-.!|<>~$:")


def md(text: object) -> str:
    """Texto literal para Markdown: sin enlaces, imágenes, fórmulas ni formato."""
    return "".join("\\" + c if c in _MD_SPECIAL else c for c in str(text)).replace("\n", " ")


def badge(text: str, tone: Tone = "neutral") -> str:
    """Devuelve HTML de una etiqueta (para combinar en ``st.html``)."""
    return f'<span class="sl-badge sl-{tone}">{escape(text)}</span>'


def mono(text: str) -> str:
    return f'<span class="sl-mono">{escape(text)}</span>'


def card(key: str) -> st.delta_generator.DeltaGenerator:
    return st.container(border=True, key=f"card-{key}")


def coming_soon(phase: int, text: str) -> None:
    with card(f"soon-{phase}"):
        st.html(
            f"{badge(f'Fase {phase}', 'indigo')}"
            f'<div class="sl-card-title" style="margin-top:.6rem">Próximamente</div>'
            f'<div class="sl-muted">{escape(text)}</div>'
        )


SEVERITY_LABEL = {
    "critical": "Crítica",
    "high": "Alta",
    "medium": "Media",
    "low": "Baja",
    "info": "Informativa",
}
SEVERITY_TONE: dict[str, Tone] = {
    "critical": "red",
    "high": "orange",
    "medium": "amber",
    "low": "blue",
    "info": "neutral",
}
SEVERITY_COLOR = {
    "critical": "#DC2626",
    "high": "#EA580C",
    "medium": "#D97706",
    "low": "#2563EB",
    "info": "#9CA3AF",
}


def severity_badge(severity: str) -> str:
    return badge(SEVERITY_LABEL.get(severity, severity), SEVERITY_TONE.get(severity, "neutral"))


def bars(rows: list[tuple[str, int, str]], suffix: str = "", top: int | None = None) -> str:
    """Barras horizontales simples: (etiqueta, valor, color)."""
    top = top or max((v for _, v, _ in rows), default=0) or 1
    return "".join(
        f'<div class="sl-bar-row"><span class="sl-bar-label">{escape(label)}</span>'
        f'<span class="sl-bar-track"><span class="sl-bar-fill" style="display:block;'
        f'width:{100 * value / top:.1f}%;background:{escape(color)}"></span></span>'
        f'<span class="sl-bar-value">{value}{escape(suffix)}</span></div>'
        for label, value, color in rows
    )
