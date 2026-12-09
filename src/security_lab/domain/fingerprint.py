"""Huellas deterministas.

* ``fingerprint``: identidad exacta de un hallazgo dentro de una misma herramienta.
* ``dedup_key``: clave de agrupación **entre herramientas e importaciones**. Dos
  hallazgos con la misma ``dedup_key`` describen el mismo problema en el mismo sitio.

La deduplicación semántica (p. ej. un SQLi de Semgrep y el mismo SQLi visto por ZAP en la
URL) no es determinista: la propondrá la IA en la fase 4, sin aplicarla sola.
"""

from __future__ import annotations

import hashlib
import posixpath
from urllib.parse import parse_qsl, urlsplit

from security_lab.domain.finding import LocationKind, NormalizedFinding

LINE_BUCKET = 3  # líneas cercanas (±) se consideran la misma ubicación


def _h(*parts: object) -> str:
    joined = "\x1f".join("" if p is None else str(p) for p in parts)
    return hashlib.sha256(joined.encode("utf-8")).hexdigest()[:32]


def normalize_code_path(path: str) -> str:
    p = path.replace("\\", "/").strip()
    while p.startswith("./"):
        p = p[2:]
    if p.startswith("file://"):
        p = p[7:]
    p = posixpath.normpath(p) if p else ""
    return "" if p == "." else p


def normalize_url(url: str) -> str:
    """Esquema, host y puerto en minúsculas; ruta; solo los *nombres* de parámetros, ordenados."""
    try:
        parts = urlsplit(url.strip())
        port = parts.port
    except ValueError:
        return url.strip().lower()
    scheme = parts.scheme.lower()
    host = (parts.hostname or "").lower()
    default = {"http": 80, "https": 443}.get(scheme)
    netloc = host if port in (None, default) else f"{host}:{port}"
    path = parts.path or "/"
    if len(path) > 1:
        path = path.rstrip("/")
    names = sorted({k for k, _ in parse_qsl(parts.query, keep_blank_values=True)})
    query = "&".join(names)
    return f"{scheme}://{netloc}{path}" + (f"?{query}" if query else "")


def _problem_id(f: NormalizedFinding) -> str:
    """Qué problema es, de la forma más independiente posible de la herramienta."""
    if f.cve:
        return f.cve[0]
    if f.cwe:
        return f.cwe[0]
    return f"{f.source_tool}:{f.rule_id}".lower()


def compute_fingerprint(f: NormalizedFinding) -> str:
    return _h(
        f.source_tool,
        f.rule_id,
        f.location_kind,
        normalize_code_path(f.file_path),
        f.line_start,
        f.package,
        f.installed_version,
        f.target,
        normalize_url(f.url) if f.url else "",
        f.method.upper(),
        f.param,
    )


def compute_dedup_key(f: NormalizedFinding) -> str:
    if f.location_kind == LocationKind.DEPENDENCY:
        # El mismo CVE en el mismo paquete y versión es el mismo problema, aunque aparezca
        # en varios artefactos (lockfile e imagen, por ejemplo).
        return _h("dep", _problem_id(f), f.package.lower(), f.installed_version)
    if f.location_kind == LocationKind.URL:
        return _h("url", _problem_id(f), normalize_url(f.url), f.method.upper(), f.param)
    bucket = (f.line_start or 0) // LINE_BUCKET
    return _h("code", _problem_id(f), normalize_code_path(f.file_path), bucket)
