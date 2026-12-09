"""Único punto de la aplicación que ejecuta procesos.

* Solo ejecuta ``docker`` (resuelto en el PATH), con una lista de argumentos y sin shell.
* Sin entrada estándar, con tiempo máximo y con la salida truncada.
* Recibe argumentos ya construidos por ``lab.actions``; no conoce ni acepta texto libre.
"""

from __future__ import annotations

import shutil
import subprocess
import time
from dataclasses import dataclass
from typing import Protocol

from security_lab.lab.actions import CommandSpec

MAX_OUTPUT_CHARS = 4000


class ExecutorError(RuntimeError):
    pass


@dataclass(frozen=True)
class ExecResult:
    exit_code: int
    stdout: str
    stderr: str
    duration_s: float
    timed_out: bool = False


class Executor(Protocol):
    def run(self, spec: CommandSpec) -> ExecResult: ...


def check_spec(spec: CommandSpec) -> None:
    argv = spec.argv
    if not argv or argv[0] != "docker":
        raise ExecutorError("Solo se permite ejecutar docker")
    if not all(isinstance(a, str) and "\x00" not in a for a in argv):
        raise ExecutorError("Argumentos no válidos")
    if not 0 < spec.timeout_s <= 7200:
        raise ExecutorError("Tiempo máximo no válido")


def _tail(data: bytes | str | None) -> str:
    if data is None:
        return ""
    text = data.decode("utf-8", "replace") if isinstance(data, bytes) else data
    return text[-MAX_OUTPUT_CHARS:]


class SubprocessExecutor:
    def run(self, spec: CommandSpec) -> ExecResult:
        check_spec(spec)
        docker = shutil.which("docker")
        if docker is None:
            return ExecResult(127, "", "No se encontró docker en el PATH", 0.0)
        started = time.monotonic()
        try:
            proc = subprocess.run(  # noqa: S603  (argv fijo de lab.actions, sin shell)
                [docker, *spec.argv[1:]],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                timeout=spec.timeout_s,
                shell=False,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            return ExecResult(
                -1,
                _tail(exc.stdout),
                _tail(exc.stderr) + "\nTiempo máximo agotado",
                round(time.monotonic() - started, 3),
                timed_out=True,
            )
        except OSError as exc:
            return ExecResult(126, "", f"No se pudo ejecutar docker: {exc}", 0.0)
        return ExecResult(
            proc.returncode,
            _tail(proc.stdout),
            _tail(proc.stderr),
            round(time.monotonic() - started, 3),
        )
