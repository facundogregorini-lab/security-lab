"""Ocultación de secretos.

Dos usos:

* ``redact_text`` / ``redact_data``: sustituyen secretos por ``[REDACTED]``. Se usan
  en todo lo que se escribe en el registro de auditoría.
* ``Redactor``: obligatorio antes de enviar cualquier texto a un proveedor de IA,
  sea local o externo. Sustituye cada secreto por un marcador estable
  (``[[SECRETO_1]]``) para que el modelo siga viendo que *hay* un secreto en esa
  posición (útil para detectar credenciales incrustadas) sin conocer su valor. El
  mapa marcador→valor no se guarda en ningún sitio: solo se cuentan los secretos.

La detección combina patrones de formatos conocidos, asignaciones a nombres
sensibles (``password = "..."``, ``API_KEY=...``) y una heurística de entropía para
cadenas aleatorias largas. Es una defensa por patrones: puede dejar pasar secretos
con formatos desconocidos y baja entropía, y puede ocultar cadenas inocuas.
"""

from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass, field
from typing import Any

REDACTED = "[REDACTED]"
PLACEHOLDER_RE = re.compile(r"\[\[SECRETO_\d+\]\]")

SENSITIVE_KEY_RE = re.compile(
    r"(pass(word|wd)?|secret|token|api[_-]?key|authorization|auth|cookie|session|"
    r"private[_-]?key|credential|bearer)",
    re.IGNORECASE,
)

# (tipo, patrón). El grupo con nombre ``v``, si existe, es la parte que se oculta.
_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "private_key",
        re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----"),
    ),
    ("llm_api_key", re.compile(r"\bsk-(?:ant-|proj-|svcacct-)?[A-Za-z0-9_\-]{16,}")),
    (
        "github_token",
        re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,})\b"),
    ),
    ("gitlab_token", re.compile(r"\bglpat-[A-Za-z0-9_\-]{20,}\b")),
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("stripe_key", re.compile(r"\b(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{16,}\b")),
    ("slack_token", re.compile(r"\bxox[abposr]-[A-Za-z0-9-]{10,}\b")),
    ("hf_token", re.compile(r"\bhf_[A-Za-z0-9]{30,}\b")),
    ("npm_token", re.compile(r"\bnpm_[A-Za-z0-9]{36}\b")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b")),
    ("bearer", re.compile(r"(?i)\bbearer\s+(?P<v>[A-Za-z0-9._~+/\-]{16,}=*)")),
    ("url_credentials", re.compile(r"(?i)(?<=://)(?P<v>[^/\s:@]+:[^/\s@]+)(?=@)")),
    (
        "connection_string_password",
        re.compile(r"(?i)\b(?:password|pwd)\s*=\s*(?P<v>[^;\s'\"]{4,})(?=;|\s|$)"),
    ),
    (
        # password = "x", "apiKey": "x", secret: 'x' (valor literal entre comillas)
        "assigned_secret",
        re.compile(
            r"(?i)[\"']?[A-Za-z0-9_\-]*(?:pass(?:word|wd)?|secret|token|api[_\-]?key|"
            r"access[_\-]?key|private[_\-]?key|client[_\-]?secret|credentials?)[A-Za-z0-9_\-]*"
            r"[\"']?\s*(?:=|:|=>)\s*(?P<q>[\"'])(?P<v>[^\"'\n]{4,})(?P=q)"
        ),
    ),
    (
        # Ficheros .env: API_TOKEN=valor (sin comillas, al inicio de línea)
        "env_secret",
        re.compile(
            r"(?m)^\s*(?:export\s+)?[A-Z0-9_]*(?:PASS(?:WORD|WD)?|SECRET|TOKEN|API_?KEY|"
            r"ACCESS_?KEY|PRIVATE_?KEY|CREDENTIALS?)[A-Z0-9_]*\s*=\s*(?P<v>[^\s\"'#]{4,})\s*$"
        ),
    ),
)

# Compatibilidad con la fase 0: lista de patrones de valores.
SECRET_VALUE_PATTERNS: tuple[re.Pattern[str], ...] = tuple(p for _, p in _SECRET_PATTERNS)

_TOKEN_RE = re.compile(r"[A-Za-z0-9+/=_\-]{24,}")
_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
_LOWER_RUN_RE = re.compile(r"[a-z]+")
# Marcadores de ``fence_untrusted``: aleatorios por diseño, pero no son secretos.
_FENCE_MARKER_RE = re.compile(r"UNTRUSTED_[0-9a-f]{32}$")
MAX_LOWER_RUN = 7  # los identificadores camelCase tienen palabras largas en minúsculas
ENTROPY_MIN_LEN = 24
ENTROPY_THRESHOLD = 4.0  # bits por carácter


def shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts = Counter(value)
    n = len(value)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


def looks_random(token: str) -> bool:
    """Heurística: cadena larga, mayúsculas, minúsculas y dígitos mezclados, alta entropía.

    Se excluyen los hexadecimales puros (hashes, identificadores de commit), habituales
    en código y en informes, y los identificadores con palabras largas
    (``getUserAuthenticationToken``). Con estos umbrales se detecta ~88 % de las
    cadenas aleatorias de 24 caracteres y ~98 % de las de 40 (medido con base64
    aleatorio); los formatos conocidos se detectan siempre por patrón.
    """
    core = token.strip("=")
    if len(core) < ENTROPY_MIN_LEN or _HEX_RE.match(core):
        return False
    if PLACEHOLDER_RE.fullmatch(core) or _FENCE_MARKER_RE.search(core):
        return False
    digits = sum(c.isdigit() for c in core)
    has_upper = any(c.isupper() for c in core)
    has_lower = any(c.islower() for c in core)
    if digits < 2 or not (has_upper and has_lower):
        return False
    if max((len(r) for r in _LOWER_RUN_RE.findall(core)), default=0) > MAX_LOWER_RUN:
        return False
    return shannon_entropy(core) >= ENTROPY_THRESHOLD


def _span(match: re.Match[str]) -> tuple[int, int]:
    if "v" in match.re.groupindex and match.group("v") is not None:
        return match.span("v")
    return match.span()


def find_secrets(text: str, *, entropy: bool = True) -> list[tuple[int, int, str]]:
    """Devuelve ``(inicio, fin, tipo)`` de cada secreto, sin solapamientos."""
    spans: list[tuple[int, int, str]] = []
    for kind, pattern in _SECRET_PATTERNS:
        for m in pattern.finditer(text):
            start, end = _span(m)
            if end > start and not PLACEHOLDER_RE.fullmatch(text[start:end]):
                spans.append((start, end, kind))
    if entropy:
        for m in _TOKEN_RE.finditer(text):
            if looks_random(m.group()):
                spans.append((m.start(), m.end(), "high_entropy"))
    spans.sort(key=lambda s: (s[0], -(s[1] - s[0])))
    merged: list[tuple[int, int, str]] = []
    for start, end, kind in spans:
        if merged and start < merged[-1][1]:
            prev = merged[-1]
            merged[-1] = (prev[0], max(prev[1], end), prev[2])
        else:
            merged.append((start, end, kind))
    return merged


def _replace(text: str, spans: list[tuple[int, int, str]], repl: Any) -> str:
    out: list[str] = []
    last = 0
    for start, end, kind in spans:
        out.append(text[last:start])
        out.append(repl(text[start:end], kind))
        last = end
    out.append(text[last:])
    return "".join(out)


def redact_text(text: str) -> str:
    """Sustituye secretos por ``[REDACTED]`` (registro de auditoría)."""
    spans = find_secrets(text)
    return _replace(text, spans, lambda _v, _k: REDACTED) if spans else text


def redact_data(value: Any) -> Any:
    """Redacta recursivamente claves sensibles y valores con forma de secreto."""
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for k, v in value.items():
            key = str(k)
            out[key] = REDACTED if SENSITIVE_KEY_RE.search(key) else redact_data(v)
        return out
    if isinstance(value, list | tuple):
        return [redact_data(v) for v in value]
    if isinstance(value, str):
        return redact_text(value)
    return value


@dataclass
class Redactor:
    """Oculta secretos con marcadores estables dentro de una misma llamada.

    El mismo valor recibe siempre el mismo marcador, de modo que el modelo puede
    razonar sobre "el mismo secreto aparece en dos ficheros". El mapa es privado y
    vive solo en memoria mientras dura la llamada.
    """

    _values: dict[str, str] = field(default_factory=dict, repr=False)
    kinds: Counter[str] = field(default_factory=Counter)

    @property
    def count(self) -> int:
        return len(self._values)

    def redact(self, text: str) -> str:
        spans = find_secrets(text)
        if not spans:
            return text

        def repl(value: str, kind: str) -> str:
            if value not in self._values:
                self._values[value] = f"[[SECRETO_{len(self._values) + 1}]]"
                self.kinds[kind] += 1
            return self._values[value]

        text = _replace(text, spans, repl)
        # Otras apariciones del mismo valor fuera de un patrón (p. ej. sin comillas).
        for value in sorted(self._values, key=len, reverse=True):
            if len(value) >= 6 and value in text:
                text = text.replace(value, self._values[value])
        return text

    def summary(self) -> dict[str, Any]:
        return {"secrets_redacted": self.count, "kinds": dict(sorted(self.kinds.items()))}


def contains_secret(text: str) -> bool:
    """Última comprobación antes de que un texto salga de la máquina."""
    return bool(find_secrets(text))
