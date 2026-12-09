"""Lectura de claves de API.

Las claves nunca se guardan en SQLite ni en la configuración: la base de datos solo
guarda el *nombre* de la variable de entorno (``ANTHROPIC_API_KEY``…). El valor se
lee en el momento de la llamada, de:

1. el entorno del proceso, o
2. ``<SECURITY_LAB_HOME>/secrets.env`` (formato ``NOMBRE=valor``), solo si sus permisos
   son 0600 o más restrictivos.

Este es el único módulo, junto con ``config.py``, que puede leer variables de entorno.
"""

from __future__ import annotations

import os
import re
import stat
from pathlib import Path

from security_lab.llm.core import PolicyError
from security_lab.policies.redaction import find_secrets

ENV_NAME_RE = re.compile(r"^[A-Z][A-Z0-9_]{1,63}$")
# Variables que nunca se aceptan como origen de una clave de proveedor.
RESERVED_ENV = {"PATH", "HOME", "USER", "SHELL", "PWD", "SECURITY_LAB_HOME"}


def validate_env_name(name: str) -> str:
    name = name.strip()
    if not ENV_NAME_RE.match(name) or name in RESERVED_ENV:
        raise PolicyError(
            "Indica el NOMBRE de una variable de entorno (p. ej. ANTHROPIC_API_KEY), "
            "en mayúsculas, no la clave."
        )
    if find_secrets(name):
        raise PolicyError("Eso parece una clave. Guarda solo el nombre de la variable.")
    return name


def _read_secrets_file(path: Path) -> dict[str, str]:
    if not path.is_file():
        return {}
    mode = stat.S_IMODE(path.stat().st_mode)
    if mode & 0o077:
        raise PolicyError(f"{path} debe tener permisos 0600 (chmod 600 {path})")
    values: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.removeprefix("export ").partition("=")
        key = key.strip()
        if ENV_NAME_RE.match(key):
            values[key] = value.strip().strip("'\"")
    return values


class KeySource:
    def __init__(self, secrets_file: Path | None = None) -> None:
        self._secrets_file = secrets_file

    def get(self, env_name: str) -> str | None:
        name = validate_env_name(env_name)
        value = os.environ.get(name)
        if not value and self._secrets_file is not None:
            value = _read_secrets_file(self._secrets_file).get(name)
        return value or None

    def is_set(self, env_name: str) -> bool:
        try:
            return self.get(env_name) is not None
        except PolicyError:
            return False
