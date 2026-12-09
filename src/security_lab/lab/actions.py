"""Acciones cerradas del laboratorio: cada una produce una lista de argumentos fija.

No existe ninguna forma de pasar un comando arbitrario: solo estas funciones construyen
argumentos, y solo aceptan valores ya validados (un destino del laboratorio con su IP
fijada, o una ruta autorizada). Ninguna acepta texto libre del modelo ni de la persona.

Endurecimiento común de los contenedores de herramientas:
``--rm``, ``--cap-drop ALL``, ``no-new-privileges``, límites de memoria, CPU y procesos,
sistema de archivos en solo lectura (``--read-only`` con ``/tmp`` en memoria),
el código montado en solo lectura y red ``none`` (Semgrep, Trivy) o la red interna del
laboratorio (ZAP), con el destino resuelto a la IP fijada (``--add-host``).
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path

from security_lab.lab.images import (
    COMPOSE_FILE,
    COMPOSE_PROJECT,
    JUICE_SHOP_IMAGE,
    LAB_NETWORK,
    LAB_SERVICES,
    LAB_SUBNET,
    SEMGREP_IMAGE,
    SEMGREP_RULES_DIR,
    TOOL_IMAGES,
    TRIVY_CACHE_VOLUME,
    TRIVY_IMAGE,
    ZAP_IMAGE,
)


class LabAction(StrEnum):
    PREPARE = "prepare"  # descarga imágenes y la base de datos de Trivy (con internet)
    START = "start"
    STOP = "stop"
    ZAP_BASELINE = "zap_baseline"  # pasivo
    ZAP_FULL = "zap_full"  # activo: requiere autorización dynamic_active
    SEMGREP = "semgrep"
    TRIVY = "trivy"


class LabCommandError(ValueError):
    """Un parámetro no es válido para construir el comando."""


@dataclass(frozen=True)
class CommandSpec:
    argv: tuple[str, ...]
    timeout_s: int
    ok_codes: frozenset[int] = frozenset({0})
    output_file: str = ""  # fichero de informe dentro del directorio de salida
    tool: str = ""


@dataclass(frozen=True)
class LabTarget:
    """Destino web del laboratorio, ya autorizado por ScopeGuard."""

    url: str
    host: str
    ip: str
    port: int


HARDENING = (
    "--rm",
    "--cap-drop",
    "ALL",
    "--security-opt",
    "no-new-privileges:true",
    "--pids-limit",
    "512",
    "--cpus",
    "2",
    # Sistema de archivos del contenedor en solo lectura: solo se escribe en /tmp (tmpfs
    # en memoria, sin setuid ni dispositivos) y en los montajes explícitos de salida.
    "--read-only",
    "--tmpfs",
    "/tmp:rw,nosuid,nodev,size=512m",  # noqa: S108 (ruta dentro del contenedor)
)

_BAD_PATH_CHARS = (",", ":", "\n", "\r", "\x00", "=")


def safe_host_path(path: Path) -> str:
    """Ruta del Mac apta para ``--mount``: absoluta y sin separadores de opciones."""
    text = str(path)
    if not path.is_absolute():
        raise LabCommandError("La ruta debe ser absoluta")
    if any(c in text for c in _BAD_PATH_CHARS):
        raise LabCommandError("La ruta contiene caracteres no admitidos (, : = o saltos de línea)")
    return text


def _mount(source: Path, target: str, readonly: bool) -> tuple[str, str]:
    spec = f"type=bind,source={safe_host_path(source)},target={target}"
    return ("--mount", spec + (",readonly" if readonly else ""))


def validate_lab_target(url: str, host: str, port: int, pinned_ips: tuple[str, ...]) -> LabTarget:
    if host not in LAB_SERVICES:
        raise LabCommandError(f"{host} no es un servicio del laboratorio")
    ip, expected_port = LAB_SERVICES[host]
    if port != expected_port:
        raise LabCommandError(f"Puerto {port} no válido para {host}")
    if pinned_ips != (ip,):
        raise LabCommandError("El destino no resuelve a la IP fija del laboratorio")
    if ipaddress.ip_address(ip) not in LAB_SUBNET:
        raise LabCommandError("IP fuera de la red del laboratorio")
    if url.startswith("-") or any(c.isspace() for c in url):
        raise LabCommandError("URL no válida")
    return LabTarget(url=url, host=host, ip=ip, port=port)


# ---------------------------------------------------------------------- ciclo de vida
def _compose(*args: str) -> tuple[str, ...]:
    return ("docker", "compose", "-f", str(COMPOSE_FILE), "-p", COMPOSE_PROJECT, *args)


def prepare_commands() -> list[CommandSpec]:
    specs = [CommandSpec(_compose("pull"), 1800, tool="compose")]
    specs += [CommandSpec(("docker", "pull", img), 1800, tool=n) for n, img in TOOL_IMAGES.items()]
    specs.append(
        CommandSpec(
            (
                "docker",
                "run",
                "--rm",
                "--mount",
                f"type=volume,source={TRIVY_CACHE_VOLUME},target=/root/.cache/trivy",
                TRIVY_IMAGE,
                "image",
                "--download-db-only",
            ),
            1800,
            tool="trivy-db",
        )
    )
    return specs


def image_digest_command(image: str) -> CommandSpec:
    if image not in {JUICE_SHOP_IMAGE, *TOOL_IMAGES.values()}:
        raise LabCommandError("Imagen desconocida")
    return CommandSpec(
        ("docker", "image", "inspect", "--format", "{{index .RepoDigests 0}}", image), 30
    )


def start_command() -> CommandSpec:
    return CommandSpec(_compose("up", "-d", "--wait", "juice-shop"), 600, tool="compose")


def stop_command() -> CommandSpec:
    return CommandSpec(_compose("down", "--remove-orphans"), 300, tool="compose")


def status_command() -> CommandSpec:
    return CommandSpec(_compose("ps", "--format", "json"), 30)


def docker_version_command() -> CommandSpec:
    return CommandSpec(("docker", "version", "--format", "{{.Server.Version}}"), 15)


# ---------------------------------------------------------------------- herramientas
def zap_command(target: LabTarget, out_dir: Path, *, active: bool) -> CommandSpec:
    script = "zap-full-scan.py" if active else "zap-baseline.py"
    return CommandSpec(
        (
            "docker",
            "run",
            *HARDENING,
            "--memory",
            "2g",
            "--network",
            LAB_NETWORK,
            "--add-host",
            f"{target.host}:{target.ip}",
            # ZAP guarda su configuración en el HOME del usuario zap (UID 1000).
            "--tmpfs",
            "/home/zap:rw,nosuid,nodev,size=512m,uid=1000,gid=1000",
            *_mount(out_dir, "/zap/wrk", readonly=False),
            ZAP_IMAGE,
            script,
            "-t",
            target.url,
            "-J",
            "zap.json",
            "-I",
        ),
        timeout_s=3600 if active else 900,
        # 0: sin avisos · 1: fallos · 2: avisos (con -I no hay fallos por avisos)
        ok_codes=frozenset({0, 1, 2}),
        output_file="zap.json",
        tool="zap",
    )


def semgrep_command(src: Path, out_dir: Path) -> CommandSpec:
    return CommandSpec(
        (
            "docker",
            "run",
            *HARDENING,
            "--memory",
            "2g",
            "--network",
            "none",
            "--env",
            "HOME=/tmp",  # Semgrep crea ~/.semgrep: va al tmpfs
            *_mount(src, "/src", readonly=True),
            *_mount(SEMGREP_RULES_DIR, "/rules", readonly=True),
            *_mount(out_dir, "/out", readonly=False),
            SEMGREP_IMAGE,
            "semgrep",
            "scan",
            "--config",
            "/rules/rules.yml",
            "--metrics",
            "off",
            "--disable-version-check",
            "--json",
            "--output",
            "/out/semgrep.json",
            "/src",
        ),
        timeout_s=900,
        ok_codes=frozenset({0, 1}),
        output_file="semgrep.json",
        tool="semgrep",
    )


def trivy_command(src: Path, out_dir: Path) -> CommandSpec:
    return CommandSpec(
        (
            "docker",
            "run",
            *HARDENING,
            "--memory",
            "2g",
            "--network",
            "none",
            "--mount",
            f"type=volume,source={TRIVY_CACHE_VOLUME},target=/root/.cache/trivy",
            *_mount(src, "/src", readonly=True),
            *_mount(out_dir, "/out", readonly=False),
            TRIVY_IMAGE,
            "fs",
            "--skip-db-update",
            "--skip-java-db-update",
            "--offline-scan",
            "--scanners",
            "vuln,secret",
            "--format",
            "json",
            "--output",
            "/out/trivy.json",
            "/src",
        ),
        timeout_s=900,
        output_file="trivy.json",
        tool="trivy",
    )
