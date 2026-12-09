"""Configuración de la aplicación.

Los valores no secretos se leen de ``config/settings.yaml``; las rutas de datos
se derivan de ``SECURITY_LAB_HOME`` (por defecto ``~/.security-lab``).
Las credenciales nunca forman parte de esta configuración.
"""

from __future__ import annotations

import os
import stat
from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, ConfigDict, Field

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_SETTINGS_FILE = REPO_ROOT / "config" / "settings.yaml"


class AuditSettings(BaseModel):
    model_config = ConfigDict(extra="forbid")
    max_details_chars: int = Field(default=20_000, gt=0)


class AppSettings(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = "Security Lab"


class Settings(BaseModel):
    model_config = ConfigDict(extra="forbid")

    home: Path
    app: AppSettings = AppSettings()
    audit: AuditSettings = AuditSettings()

    @property
    def db_path(self) -> Path:
        return self.home / "security_lab.db"

    @property
    def audit_key_path(self) -> Path:
        return self.home / "audit.key"

    @property
    def audit_anchor_path(self) -> Path:
        return self.home / "audit_anchors.jsonl"

    @property
    def secrets_env_path(self) -> Path:
        """Fichero opcional ``NOMBRE=valor`` con claves de API (permisos 0600)."""
        return self.home / "secrets.env"

    @property
    def samples_dir(self) -> Path:
        """Código sintético de ejemplo para probar la revisión con IA."""
        return self.home / "samples"

    @property
    def lab_dir(self) -> Path:
        """Informes generados por el laboratorio (uno por acción)."""
        return self.home / "lab"

    @property
    def db_url(self) -> str:
        return f"sqlite:///{self.db_path}"


def ensure_private_dir(path: Path) -> Path:
    """Crea el directorio de datos con permisos 0700 y rechaza uno accesible por otros."""
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    mode = stat.S_IMODE(path.stat().st_mode)
    if mode & 0o077:
        path.chmod(0o700)
    return path


def load_settings(home: Path | None = None, settings_file: Path | None = None) -> Settings:
    settings_file = settings_file or DEFAULT_SETTINGS_FILE
    raw: dict[str, Any] = {}
    if settings_file.exists():
        loaded = yaml.safe_load(settings_file.read_text(encoding="utf-8")) or {}
        if not isinstance(loaded, dict):
            raise ValueError(f"{settings_file} debe contener un mapa YAML")
        raw = loaded
    if home is None:
        env_home = os.environ.get("SECURITY_LAB_HOME")
        home = Path(env_home).expanduser() if env_home else Path.home() / ".security-lab"
    settings = Settings(home=home.resolve(), **raw)
    ensure_private_dir(settings.home)
    return settings


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return load_settings()
