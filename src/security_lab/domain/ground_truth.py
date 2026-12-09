"""Verdad de referencia: qué vulnerabilidades conocidas tiene un objetivo y dónde están.

La verdad de referencia nunca se envía a un modelo: solo se usa, después de cada
ejecución, para medir qué se detectó. Un hallazgo (de herramienta o de IA) se cuenta
como detección de una vulnerabilidad conocida si coincide con alguna de sus ubicaciones:

* código: misma ruta normalizada, línea dentro del rango (± ``LINE_TOLERANCE``) y, si el
  hallazgo indica CWE, el mismo CWE;
* dependencia: mismo paquete y, si se indica, misma versión instalada;
* URL: misma ruta (sin esquema ni host), mismo parámetro si se indica y mismo método si
  se indica.

Un hallazgo que no coincide con ninguna vulnerabilidad conocida es un falso positivo.
"""

from __future__ import annotations

import hashlib
import json
from typing import Literal
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, model_validator

from security_lab.domain.fingerprint import normalize_code_path

LINE_TOLERANCE = 3
MAX_GT_BYTES = 2 * 1024 * 1024

Kind = Literal["code", "dependency", "url"]


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class GTLocation(_Strict):
    kind: Kind
    file: str = Field(default="", max_length=500)
    line_start: int | None = Field(default=None, ge=1)
    line_end: int | None = Field(default=None, ge=1)
    package: str = Field(default="", max_length=200)
    version: str = Field(default="", max_length=100)
    url_path: str = Field(default="", max_length=1000)
    method: str = Field(default="", max_length=10)
    param: str = Field(default="", max_length=200)

    @model_validator(mode="after")
    def _complete(self) -> GTLocation:
        if self.kind == "code" and not (self.file and self.line_start):
            raise ValueError("una ubicación de código necesita fichero y línea")
        if self.kind == "dependency" and not self.package:
            raise ValueError("una ubicación de dependencia necesita paquete")
        if self.kind == "url" and not self.url_path:
            raise ValueError("una ubicación URL necesita ruta")
        return self


class KnownVuln(_Strict):
    id: str = Field(min_length=1, max_length=100)
    cwe: str = Field(default="", pattern=r"^(CWE-[0-9]{1,5})?$")
    title: str = Field(default="", max_length=300)
    locations: tuple[GTLocation, ...] = Field(min_length=1, max_length=200)


class GroundTruth(_Strict):
    name: str = Field(min_length=1, max_length=200)
    version: str = Field(default="1", max_length=50)
    vulns: tuple[KnownVuln, ...] = Field(max_length=5000)

    @model_validator(mode="after")
    def _unique(self) -> GroundTruth:
        ids = [v.id for v in self.vulns]
        if len(ids) != len(set(ids)):
            raise ValueError("hay identificadores de vulnerabilidad repetidos")
        return self

    @property
    def sha256(self) -> str:
        canonical = json.dumps(self.model_dump(mode="json"), sort_keys=True, ensure_ascii=False)
        return hashlib.sha256(canonical.encode()).hexdigest()

    @classmethod
    def parse(cls, data: bytes) -> GroundTruth:
        if len(data) > MAX_GT_BYTES:
            raise ValueError("El fichero de verdad de referencia es demasiado grande")
        return cls.model_validate_json(data)


class Observed(BaseModel):
    """Lo mínimo de un hallazgo (o de una propuesta) que hace falta para cotejarlo."""

    model_config = ConfigDict(frozen=True)

    kind: Kind
    file: str = ""
    line_start: int | None = None
    line_end: int | None = None
    cwe: tuple[str, ...] = ()
    package: str = ""
    version: str = ""
    url: str = ""
    method: str = ""
    param: str = ""


def _url_path(url: str) -> str:
    path = urlsplit(url).path if "://" in url else url.split("?", 1)[0]
    return "/" + path.strip("/").lower()


def _matches(obs: Observed, loc: GTLocation, cwe: str) -> bool:
    if obs.kind != loc.kind:
        return False
    if loc.kind == "code":
        if normalize_code_path(obs.file) != normalize_code_path(loc.file):
            return False
        if obs.line_start is None or loc.line_start is None:
            return False
        lo = loc.line_start - LINE_TOLERANCE
        hi = (loc.line_end or loc.line_start) + LINE_TOLERANCE
        obs_end = obs.line_end or obs.line_start
        if obs_end < lo or obs.line_start > hi:
            return False
        return not (cwe and obs.cwe and cwe not in obs.cwe)
    if loc.kind == "dependency":
        if obs.package.lower() != loc.package.lower():
            return False
        return not (loc.version and obs.version and obs.version != loc.version)
    if _url_path(obs.url) != _url_path(loc.url_path):
        return False
    if loc.param and obs.param != loc.param:
        return False
    return not (loc.method and obs.method and obs.method.upper() != loc.method.upper())


def match(obs: Observed, gt: GroundTruth) -> str | None:
    """Id de la vulnerabilidad conocida con la que coincide, o ``None`` (falso positivo)."""
    for v in gt.vulns:
        if any(_matches(obs, loc, v.cwe) for loc in v.locations):
            return v.id
    return None
