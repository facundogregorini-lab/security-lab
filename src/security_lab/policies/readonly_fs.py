"""Lectura de código propio en modo de solo lectura.

* Solo se lee bajo una ruta aprobada en el alcance del proyecto para ``static_code``
  (``ScopeGuard.check_path``); la decisión queda auditada.
* No se siguen enlaces simbólicos (ni directorios ni ficheros) y cada fichero se abre
  con ``O_NOFOLLOW``; tras abrirlo se comprueba que sigue dentro de la raíz.
* Solo extensiones de código y configuración conocidas; se omiten dependencias,
  artefactos de compilación y binarios. Límites de tamaño por fichero, total y número.
* Este módulo nunca abre ficheros para escritura (test estático).
"""

from __future__ import annotations

import hashlib
import os
import stat
from dataclasses import dataclass, field
from pathlib import Path

from security_lab.domain.scope import TestType
from security_lab.policies.scope_guard import ScopeGuard

SOURCE_EXTENSIONS = frozenset(
    {
        ".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".java", ".kt", ".go", ".rb",
        ".php", ".cs", ".rs", ".c", ".h", ".cpp", ".hpp", ".swift", ".scala", ".sql", ".sh",
        ".html", ".htm", ".vue", ".svelte", ".yml", ".yaml", ".json", ".toml", ".xml",
        ".ini", ".cfg", ".conf", ".properties", ".gradle", ".tf", ".dockerfile", ".env",
    }
)  # fmt: skip
SOURCE_FILENAMES = frozenset({"Dockerfile", "Makefile", "Gemfile", "Procfile"})
SKIP_DIRS = frozenset(
    {
        ".git", ".hg", ".svn", "node_modules", "bower_components", "vendor", "dist", "build",
        "out", "target", ".venv", "venv", "env", "__pycache__", ".mypy_cache", ".pytest_cache",
        ".ruff_cache", ".next", ".nuxt", "coverage", ".idea", ".vscode", ".gradle",
    }
)  # fmt: skip


class SourceAccessError(PermissionError):
    """La ruta no está autorizada o no se puede leer de forma segura."""


@dataclass(frozen=True)
class ReaderLimits:
    max_file_bytes: int = 256 * 1024
    max_total_bytes: int = 3 * 1024 * 1024
    max_files: int = 400


@dataclass(frozen=True)
class SourceFile:
    path: str  # relativa a la raíz, con "/"
    content: str
    sha256: str

    @property
    def line_count(self) -> int:
        return self.content.count("\n") + (0 if self.content.endswith("\n") else 1)


@dataclass
class SourceSnapshot:
    root: str
    files: list[SourceFile] = field(default_factory=list)
    skipped: list[tuple[str, str]] = field(default_factory=list)

    @property
    def tree_sha256(self) -> str:
        """Huella del conjunto leído: identifica la versión del código analizado."""
        h = hashlib.sha256()
        for f in sorted(self.files, key=lambda f: f.path):
            h.update(f"{f.path}\0{f.sha256}\n".encode())
        return h.hexdigest()

    def get(self, path: str) -> SourceFile | None:
        return next((f for f in self.files if f.path == path), None)


def _is_source(name: str) -> bool:
    if name in SOURCE_FILENAMES:
        return True
    suffix = os.path.splitext(name)[1].lower()
    return suffix in SOURCE_EXTENSIONS or name.lower().endswith(".dockerfile")


def _read_nofollow(path: Path, limit: int) -> bytes:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(path, flags)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise SourceAccessError("no es un fichero regular")
        if info.st_size > limit:
            raise SourceAccessError("supera el tamaño máximo")
        with os.fdopen(fd, "rb", closefd=False) as fh:
            data = fh.read(limit + 1)
    finally:
        os.close(fd)
    if len(data) > limit:
        raise SourceAccessError("supera el tamaño máximo")
    return data


class ReadOnlySourceReader:
    def __init__(self, guard: ScopeGuard, limits: ReaderLimits | None = None) -> None:
        self._guard = guard
        self._limits = limits or ReaderLimits()

    def collect(self, project_id: int, root: str | Path, actor: str) -> SourceSnapshot:
        decision = self._guard.check_path(project_id, root, TestType.STATIC_CODE, actor=actor)
        if not decision.allowed:
            raise SourceAccessError(f"Ruta no autorizada: {decision.reason}")
        root_path = Path(root).expanduser()
        if root_path.is_symlink():
            raise SourceAccessError("La raíz no puede ser un enlace simbólico")
        base = root_path.resolve(strict=True)
        if not base.is_dir():
            raise SourceAccessError("La raíz debe ser un directorio")

        snap = SourceSnapshot(root=str(base))
        total = 0
        for dirpath, dirnames, filenames in os.walk(base, followlinks=False):
            current = Path(dirpath)
            keep = []
            for d in sorted(dirnames):
                full = current / d
                if d in SKIP_DIRS:
                    continue
                if full.is_symlink():
                    snap.skipped.append((self._rel(base, full), "enlace simbólico"))
                    continue
                keep.append(d)
            dirnames[:] = keep
            for name in sorted(filenames):
                full = current / name
                rel = self._rel(base, full)
                if full.is_symlink():
                    snap.skipped.append((rel, "enlace simbólico"))
                    continue
                if not _is_source(name):
                    continue
                if len(snap.files) >= self._limits.max_files:
                    snap.skipped.append((rel, "límite de ficheros"))
                    continue
                try:
                    data = _read_nofollow(full, self._limits.max_file_bytes)
                except (OSError, SourceAccessError) as exc:
                    snap.skipped.append(
                        (rel, str(exc) if isinstance(exc, SourceAccessError) else "no legible")
                    )
                    continue
                if not full.resolve(strict=True).is_relative_to(base):
                    snap.skipped.append((rel, "fuera de la raíz"))
                    continue
                if b"\x00" in data[:8192]:
                    snap.skipped.append((rel, "binario"))
                    continue
                if total + len(data) > self._limits.max_total_bytes:
                    snap.skipped.append((rel, "límite total"))
                    continue
                try:
                    text = data.decode("utf-8")
                except UnicodeDecodeError:
                    text = data.decode("latin-1")
                total += len(data)
                snap.files.append(SourceFile(rel, text, hashlib.sha256(data).hexdigest()))
        return snap

    @staticmethod
    def _rel(base: Path, full: Path) -> str:
        return full.relative_to(base).as_posix()
