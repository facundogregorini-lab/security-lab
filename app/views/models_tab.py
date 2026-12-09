"""Pestaña «Modelos»: alta, prueba, activación y consumo, sin tocar el código."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import streamlit as st

from security_lab.context import AppContext
from security_lab.domain.enums import ProviderKind, ProviderTrust, WeightsAvailability
from security_lab.llm.core import ModelConfigView
from security_lab.llm.endpoints import DEFAULT_BASE_URLS, FORCED_EXTERNAL
from security_lab.llm.gateway import recent_calls
from security_lab.services.models import ModelConfigError, ModelInput, default_trust
from views import ui
from views.common import current_user

TRUST_TEXT = {
    ProviderTrust.LOCAL: "En esta máquina",
    ProviderTrust.PRIVATE: "Servidor propio",
    ProviderTrust.EXTERNAL: "Tercero",
}
TRUST_TONE: dict[ProviderTrust, ui.Tone] = {
    ProviderTrust.LOCAL: "green",
    ProviderTrust.PRIVATE: "blue",
    ProviderTrust.EXTERNAL: "amber",
}
KIND_TEXT = {
    ProviderKind.OLLAMA: "Ollama",
    ProviderKind.OPENAI_COMPATIBLE: "Compatible con OpenAI",
    ProviderKind.OPENAI: "OpenAI",
    ProviderKind.ANTHROPIC: "Anthropic",
}
STRUCTURED_TEXT = {
    "json_schema": "Esquema JSON (recomendado)",
    "json_object": "Solo JSON",
    "prompt": "Por instrucciones",
}


@dataclass(frozen=True)
class Preset:
    label: str
    kind: ProviderKind
    model_name: str
    api_key_env: str
    weights: WeightsAvailability
    hint: str


PRESETS = [
    Preset(
        "Ollama en este Mac",
        ProviderKind.OLLAMA,
        "qwen2.5-coder:7b",
        "",
        WeightsAvailability.OPEN,
        "Con 16 GB de RAM, modelos de 7–8 B cuantizados funcionan; los mayores conviene "
        "ejecutarlos en un servidor propio o un proveedor remoto.",
    ),
    Preset(
        "Servidor o proveedor compatible con OpenAI",
        ProviderKind.OPENAI_COMPATIBLE,
        "",
        "",
        WeightsAvailability.OPEN,
        "vLLM, LM Studio, llama.cpp, un servidor de inferencia propio o un proveedor remoto "
        "de modelos abiertos. Indica la URL base terminada en /v1.",
    ),
    Preset(
        "OpenAI",
        ProviderKind.OPENAI,
        "",
        "OPENAI_API_KEY",
        WeightsAvailability.CLOSED,
        "API comercial. Escribe el identificador exacto del modelo que quieras evaluar.",
    ),
    Preset(
        "Anthropic",
        ProviderKind.ANTHROPIC,
        "",
        "ANTHROPIC_API_KEY",
        WeightsAvailability.CLOSED,
        "API comercial. Escribe el identificador exacto del modelo. Esta versión de la API "
        "no admite temperatura ni top_p; la "
        "profundidad se ajusta con «esfuerzo».",
    ),
]


def render(ctx: AppContext) -> None:
    models = ctx.models.list()
    usage = ctx.models.usage()
    enabled = [m for m in models if m.enabled]
    c1, c2, c3, c4 = st.columns(4)
    with c1:
        ui.stat("Modelos activos", len(enabled), f"{len(models)} configurados")
    with c2:
        ui.stat("Llamadas", sum(u.calls for u in usage.values()))
    with c3:
        total_tok = sum(u.tokens_in + u.tokens_out for u in usage.values())
        ui.stat("Tokens", f"{total_tok:,}".replace(",", "."))
    with c4:
        ui.stat("Coste acumulado", f"{sum(u.cost_usd for u in usage.values()):.4f} $")

    st.write("")
    left, right = st.columns([3, 2], gap="large")
    with left:
        st.subheader("Modelos configurados")
        if not models:
            with ui.card("m-empty"):
                st.html(
                    '<div class="sl-card-title">Aún no hay modelos</div>'
                    '<div class="sl-muted">Añade uno con el formulario. Puedes registrar modelos '
                    "locales, servidores propios y APIs comerciales y cambiar entre ellos sin "
                    "tocar el código.</div>"
                )
        for m in models:
            _model_card(ctx, m, usage.get(m.id))
    with right:
        st.subheader("Añadir modelo")
        with ui.card("m-new"):
            _new_model_form(ctx)
        st.caption(
            "Las claves nunca se guardan: indica el nombre de la variable de entorno "
            "(o de una línea de ~/.security-lab/secrets.env con permisos 600). Antes de cada "
            "llamada se ocultan los secretos del contenido, también para modelos locales."
        )

    st.subheader("Llamadas recientes")
    calls = recent_calls(ctx.sessions, 50)
    names = {m.id: m.name for m in models}
    if not calls:
        st.caption("Todavía no se ha llamado a ningún modelo.")
    else:
        st.dataframe(
            [
                {
                    "#": c.id,
                    "Fecha (UTC)": c.created_at[:19].replace("T", " "),
                    "Modelo": names.get(c.model_config_id, c.model_name),
                    "Tarea": c.task,
                    "Prompt": f"{c.prompt_id}@{c.prompt_version}",
                    "Válida": "sí" if c.valid else "no",
                    "Caché": "sí" if c.cache_hit else "",
                    "Intentos": c.attempts,
                    "Tokens entrada": c.tokens_in,
                    "Tokens salida": c.tokens_out,
                    "Latencia (ms)": c.latency_ms,
                    "Coste ($)": round(c.cost_usd, 6),
                    "Secretos ocultados": c.secrets_redacted,
                    "Error": c.error,
                }
                for c in calls
            ],
            width="stretch",
            hide_index=True,
        )


def _model_card(ctx: AppContext, m: ModelConfigView, usage: Any) -> None:
    key_state = ctx.models.key_status(m)
    with ui.card(f"model-{m.id}"):
        badges = [
            ui.badge(KIND_TEXT[m.provider_kind], "indigo"),
            ui.badge(TRUST_TEXT[m.trust], TRUST_TONE[m.trust]),
            ui.badge("pesos abiertos" if m.weights == WeightsAvailability.OPEN else "cerrado"),
        ]
        if not m.enabled:
            badges.append(ui.badge("desactivado", "red"))
        if m.allow_source_code:
            badges.append(ui.badge("puede recibir código", "neutral"))
        if key_state is True:
            key_html = f"{ui.mono(m.api_key_env or '')} {ui.badge('definida', 'green')}"
        elif key_state is False:
            key_html = f"{ui.mono(m.api_key_env or '')} {ui.badge('sin valor', 'red')}"
        else:
            key_html = '<span class="sl-muted">sin clave</span>'
        calls = f"{usage.calls} llamadas · {usage.cost_usd:.4f} $" if usage else "sin llamadas"
        st.html(
            f'<div class="sl-card-title">{ui.escape(m.name)}</div>'
            f'<div style="margin:.35rem 0 .55rem">{" ".join(badges)}</div>'
            f'<div class="sl-muted">Modelo</div><div>{ui.mono(m.model_name)}</div>'
            f'<div class="sl-muted" style="margin-top:.4rem">Destino</div>'
            f"<div>{ui.mono(m.base_url)}</div>"
            f'<div class="sl-muted" style="margin-top:.4rem">Clave</div><div>{key_html}</div>'
            f'<div class="sl-muted" style="margin-top:.4rem">Precio por millón de tokens · uso</div>'
            f"<div>{m.price_in_per_mtok:g} $ entrada · {m.price_out_per_mtok:g} $ salida · "
            f"{ui.escape(calls)}</div>"
        )
        b1, b2, _ = st.columns([1, 1, 2])
        if b1.button("Probar", key=f"test-{m.id}", icon=":material/bolt:", disabled=not m.enabled):
            with st.spinner("Consultando al modelo…"):
                result = ctx.models.test_connection(current_user(), m.id)
            if result.ok:
                st.success(
                    f"Responde correctamente · {result.latency_ms} ms · "
                    f"{result.tokens_in + result.tokens_out} tokens · "
                    f"modelo informado: {ui.md(result.model_reported)}",
                    icon=":material/check_circle:",
                )
            else:
                st.error(f"Sin respuesta válida: {ui.md(result.error)}", icon=":material/error:")
        label = "Desactivar" if m.enabled else "Activar"
        if b2.button(label, key=f"toggle-{m.id}"):
            ctx.models.set_enabled(current_user(), m.id, not m.enabled)
            st.rerun()
        with st.expander("Editar"):
            _model_form(ctx, existing=m, preset=None)


def _new_model_form(ctx: AppContext) -> None:
    labels = [p.label for p in PRESETS]
    choice = st.selectbox("Plantilla", labels, key="model-preset")
    preset = PRESETS[labels.index(choice)]
    st.caption(preset.hint)
    _model_form(ctx, existing=None, preset=preset)


def _model_form(
    ctx: AppContext, *, existing: ModelConfigView | None, preset: Preset | None
) -> None:
    key = f"edit-{existing.id}" if existing else f"new-{preset.kind.value if preset else ''}"
    kind = existing.provider_kind if existing else (preset.kind if preset else ProviderKind.OLLAMA)
    params = existing.params.model_dump() if existing else {}
    trust_options = list(ProviderTrust)
    current_trust = existing.trust if existing else default_trust(kind)

    with st.form(key, clear_on_submit=existing is None, border=False):
        name = st.text_input("Nombre", value=existing.name if existing else "", max_chars=80)
        model_name = st.text_input(
            "Identificador del modelo",
            value=existing.model_name if existing else (preset.model_name if preset else ""),
        )
        base_url = st.text_input(
            "URL base",
            value=existing.base_url if existing else DEFAULT_BASE_URLS[kind],
            placeholder="https://servidor:8000/v1",
        )
        c1, c2 = st.columns(2)
        trust = c1.selectbox(
            "Dónde se procesan los datos",
            trust_options,
            index=trust_options.index(current_trust),
            format_func=lambda t: TRUST_TEXT[t],
            disabled=kind in FORCED_EXTERNAL,
        )
        weights_options = list(WeightsAvailability)
        weights = c2.selectbox(
            "Pesos",
            weights_options,
            index=weights_options.index(
                existing.weights if existing else (preset.weights if preset else weights_options[0])
            ),
            format_func=lambda w: "abiertos" if w == WeightsAvailability.OPEN else "cerrados",
            disabled=kind in FORCED_EXTERNAL,
        )
        api_key_env = st.text_input(
            "Variable de entorno con la clave",
            value=(existing.api_key_env or "")
            if existing
            else (preset.api_key_env if preset else ""),
            placeholder="NOMBRE_DE_VARIABLE (opcional en Ollama y servidores propios)",
        )
        c3, c4 = st.columns(2)
        price_in = c3.number_input(
            "Precio entrada ($/M tokens)",
            min_value=0.0,
            max_value=1000.0,
            value=float(existing.price_in_per_mtok) if existing else 0.0,
            step=0.1,
        )
        price_out = c4.number_input(
            "Precio salida ($/M tokens)",
            min_value=0.0,
            max_value=1000.0,
            value=float(existing.price_out_per_mtok) if existing else 0.0,
            step=0.1,
        )
        with st.expander("Parámetros de inferencia"):
            p1, p2 = st.columns(2)
            temperature = p1.text_input(
                "Temperatura", value=_opt(params.get("temperature")), placeholder="por defecto"
            )
            top_p = p2.text_input(
                "top_p", value=_opt(params.get("top_p")), placeholder="por defecto"
            )
            p3, p4 = st.columns(2)
            max_tokens = p3.number_input(
                "Máximo de tokens de salida",
                min_value=16,
                max_value=64_000,
                value=int(params.get("max_output_tokens", 4096)),
            )
            seed = p4.text_input("Semilla", value=_opt(params.get("seed")), placeholder="ninguna")
            p5, p6 = st.columns(2)
            effort_options = ["", "low", "medium", "high", "xhigh", "max"]
            effort = p5.selectbox(
                "Esfuerzo (Anthropic)",
                effort_options,
                index=effort_options.index(params.get("effort") or ""),
                format_func=lambda e: e or "por defecto",
            )
            structured_options = list(STRUCTURED_TEXT)
            structured = p6.selectbox(
                "Salida estructurada",
                structured_options,
                index=structured_options.index(params.get("structured_output", "json_schema")),
                format_func=lambda v: STRUCTURED_TEXT[v],
            )
            timeout = st.number_input(
                "Tiempo máximo por llamada (s)",
                min_value=5.0,
                max_value=900.0,
                value=float(params.get("timeout_s", 120.0)),
            )
        allow_code = st.checkbox(
            "Permitir enviarle código fuente propio",
            value=existing.allow_source_code
            if existing
            else current_trust != ProviderTrust.EXTERNAL,
            help="Por defecto solo los modelos locales y propios reciben código. Los secretos se "
            "ocultan siempre antes del envío.",
        )
        notes = st.text_area("Notas", value=existing.notes if existing else "", height=68)
        submitted = st.form_submit_button(
            "Guardar cambios" if existing else "Añadir modelo",
            type="primary",
            icon=":material/save:" if existing else ":material/add:",
        )
    if not submitted:
        return
    try:
        data = ModelInput(
            name=name,
            provider_kind=kind,
            model_name=model_name,
            base_url=base_url,
            trust=trust,
            weights=weights,
            api_key_env=api_key_env.strip() or None,
            params={
                "temperature": _num(temperature, float),
                "top_p": _num(top_p, float),
                "max_output_tokens": int(max_tokens),
                "seed": _num(seed, int),
                "effort": effort or None,
                "structured_output": structured,
                "timeout_s": float(timeout),
            },
            price_in_per_mtok=float(price_in),
            price_out_per_mtok=float(price_out),
            allow_source_code=allow_code,
            notes=notes,
        )
        if existing:
            ctx.models.update(current_user(), existing.id, data)
            st.toast("Modelo actualizado", icon=":material/check:")
        else:
            ctx.models.create(current_user(), data)
            st.toast("Modelo añadido", icon=":material/check:")
    except (ModelConfigError, ValueError) as exc:
        st.error(str(exc))
        return
    st.rerun()


def _opt(value: object) -> str:
    return "" if value is None else str(value)


def _num(text: str, cast: type) -> Any:
    text = text.strip().replace(",", ".")
    if not text:
        return None
    try:
        return cast(text)
    except ValueError as exc:
        raise ValueError(f"Valor numérico no válido: {text}") from exc
