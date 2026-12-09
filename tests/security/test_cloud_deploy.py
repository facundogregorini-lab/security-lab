"""Despliegue en un servidor privado: nada puede quedar expuesto a internet por error."""

from __future__ import annotations

import re

import pytest

from tests.conftest import REPO_ROOT

pytestmark = pytest.mark.security

DEPLOY = REPO_ROOT / "deploy" / "cloud"
SCRIPT = (DEPLOY / "setup.sh").read_text(encoding="utf-8")
UNIT = (DEPLOY / "security-lab.service").read_text(encoding="utf-8")


def _code_lines(text: str) -> list[str]:
    return [ln.strip() for ln in text.splitlines() if ln.strip() and not ln.strip().startswith("#")]


def test_service_listens_only_on_loopback_and_not_as_root() -> None:
    directives = dict(
        ln.split("=", 1) for ln in _code_lines(UNIT) if "=" in ln and not ln.startswith("[")
    )
    exec_start = directives["ExecStart"]
    assert "--server.address 127.0.0.1" in exec_start
    assert "0.0.0.0" not in UNIT and "::" not in exec_start  # noqa: S104
    assert directives["User"] == "securitylab"
    assert directives["NoNewPrivileges"] == "yes"
    assert directives["UMask"] == "0077"


def test_interface_is_published_only_inside_the_tailnet() -> None:
    code = _code_lines(SCRIPT)
    serve = [ln for ln in code if ln.startswith("tailscale serve --bg")]
    assert serve == ['tailscale serve --bg "http://127.0.0.1:$PORT"']
    # Funnel (internet) nunca se activa: solo se consulta su estado o se indica cómo apagarlo.
    for ln in code:
        if "tailscale funnel" in ln:
            assert "funnel status" in ln or "--https=443 off" in ln, ln
    assert "0.0.0.0" not in "\n".join(ln for ln in code if "ss -ltnH" not in ln)  # noqa: S104


def test_firewall_denies_all_incoming_except_tailscale() -> None:
    code = _code_lines(SCRIPT)
    assert "ufw default deny incoming" in code
    allows = [ln for ln in code if ln.startswith("ufw allow")]
    assert allows == [
        "ufw allow in on tailscale0",
        "ufw allow 41641/udp comment 'Tailscale: conexiones directas cifradas'",
    ]
    # No se cierra el acceso de quien está conectado por la IP pública sin avisar.
    assert "in_tailnet" in SCRIPT and "--forzar" in SCRIPT


def test_downloads_are_pinned_and_nothing_is_piped_to_a_shell() -> None:
    assert re.search(r"\| *(sudo +)?(ba)?sh\b", SCRIPT) is None
    shas = re.findall(r"\]=([0-9a-f]{64})$", SCRIPT, flags=re.MULTILINE)
    assert len(shas) == 2
    assert "sha256sum -c" in SCRIPT
    assert "signed-by=/etc/apt/keyrings/docker.asc" in SCRIPT


def test_api_keys_are_read_without_echo_and_stored_private() -> None:
    assert 'read -rsp "Pega el valor' in SCRIPT
    assert 'chmod 0600 "$SECRETS"' in SCRIPT and 'chmod 0600 "$tmp"' in SCRIPT
    # El valor nunca se pasa como argumento (quedaría en el historial y en `ps`).
    assert re.search(r"cmd_clave \"\$\{1:-\}\" \"\$\{2", SCRIPT) is None
    assert "set -euo pipefail" in SCRIPT
