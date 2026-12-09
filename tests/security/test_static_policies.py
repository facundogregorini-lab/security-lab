"""Invariantes estáticos: el código no puede ejecutar comandos ni abrir red salvo excepciones
explícitas y revisadas. Las listas de excepciones crecen solo con revisión humana."""

from __future__ import annotations

import ast
import tomllib
from pathlib import Path

import pytest

from tests.conftest import REPO_ROOT

pytestmark = pytest.mark.security

CODE_DIRS = [REPO_ROOT / "src", REPO_ROOT / "app"]

# Módulo (ruta relativa al repo) -> imports peligrosos permitidos, con su justificación.
ALLOWED_DANGEROUS_IMPORTS: dict[str, set[str]] = {
    # Solo resolución DNS para validar destinos (getaddrinfo); no abre conexiones.
    "src/security_lab/policies/scope_guard.py": {"socket"},
    # Único cliente HTTP: sin redirecciones, sin proxies del entorno, respuestas acotadas.
    "src/security_lab/llm/http.py": {"httpx"},
    # Único ejecutor de procesos: solo docker, argv fijo de lab.actions, sin shell.
    "src/security_lab/lab/executor.py": {"subprocess"},
}

# Únicos módulos que pueden leer variables de entorno.
ENV_READERS = {"src/security_lab/config.py", "src/security_lab/llm/credentials.py"}

# Únicos ficheros que pueden aprobar ampliaciones de alcance: acciones explícitas de una
# persona en la interfaz. El pipeline, los proveedores de IA y el laboratorio nunca.
APPROVAL_CALLERS = {"app/views/projects.py"}

DANGEROUS_MODULES = {
    "subprocess",
    "pty",
    "pexpect",
    "pickle",
    "marshal",
    "shelve",
    "socket",
    "urllib.request",
    "http.client",
    "requests",
    "httpx",
    "aiohttp",
    "ftplib",
    "telnetlib",
    "smtplib",
    "paramiko",
    "docker",
}
DANGEROUS_CALLS = {"eval", "exec", "compile", "__import__"}
DANGEROUS_OS_CALLS = {"system", "popen", "execv", "execve", "execvp", "spawnv", "spawnl", "fork"}


def _python_files() -> list[Path]:
    return [p for d in CODE_DIRS for p in d.rglob("*.py")]


def _imports(tree: ast.AST) -> set[str]:
    found: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            found.update(a.name for a in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            found.add(node.module)
            found.update(f"{node.module}.{a.name}" for a in node.names)
    return found


def test_no_command_execution_or_network_outside_allowlist() -> None:
    violations = []
    for path in _python_files():
        rel = str(path.relative_to(REPO_ROOT))
        tree = ast.parse(path.read_text(encoding="utf-8"))
        allowed = ALLOWED_DANGEROUS_IMPORTS.get(rel, set())
        for imp in _imports(tree):
            root_hits = {m for m in DANGEROUS_MODULES if imp == m or imp.startswith(m + ".")}
            if root_hits - allowed:
                violations.append(f"{rel}: import {imp}")
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            fn = node.func
            if isinstance(fn, ast.Name) and fn.id in DANGEROUS_CALLS:
                violations.append(f"{rel}:{node.lineno}: {fn.id}()")
            if (
                isinstance(fn, ast.Attribute)
                and isinstance(fn.value, ast.Name)
                and fn.value.id == "os"
                and fn.attr in DANGEROUS_OS_CALLS
            ):
                violations.append(f"{rel}:{node.lineno}: os.{fn.attr}()")
            for kw in node.keywords:
                if kw.arg == "shell" and not (
                    isinstance(kw.value, ast.Constant) and kw.value.value is False
                ):
                    violations.append(f"{rel}:{node.lineno}: shell=...")
    assert not violations, "\n".join(violations)


def test_streamlit_only_listens_locally() -> None:
    cfg = tomllib.loads((REPO_ROOT / ".streamlit" / "config.toml").read_text())
    assert cfg["server"]["address"] == "127.0.0.1"
    assert cfg["server"]["enableXsrfProtection"] is True
    assert cfg["browser"]["gatherUsageStats"] is False


def test_secret_files_are_gitignored() -> None:
    ignored = (REPO_ROOT / ".gitignore").read_text().splitlines()
    for pattern in (".env", "*.key", "*.db", "var/", "artifacts/"):
        assert pattern in ignored, pattern


def test_example_env_has_no_values() -> None:
    for line in (REPO_ROOT / ".env.example").read_text().splitlines():
        stripped = line.strip()
        if stripped and not stripped.startswith("#"):
            key, _, value = stripped.partition("=")
            assert value == "", f"{key} no debe tener valor en .env.example"


def test_socket_only_used_for_dns_resolution() -> None:
    tree = ast.parse((REPO_ROOT / "src/security_lab/policies/scope_guard.py").read_text())
    used = {
        node.attr
        for node in ast.walk(tree)
        if isinstance(node, ast.Attribute)
        and isinstance(node.value, ast.Name)
        and node.value.id == "socket"
    }
    assert used <= {"getaddrinfo", "IPPROTO_TCP"}, used


def test_scope_approval_only_from_human_ui() -> None:
    callers = set()
    for path in _python_files():
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Attribute) and node.attr == "approve_request":
                callers.add(str(path.relative_to(REPO_ROOT)))
    callers.discard("src/security_lab/services/scope.py")  # definición
    assert callers <= APPROVAL_CALLERS, callers - APPROVAL_CALLERS


def test_environment_read_only_in_config_and_credentials() -> None:
    readers = set()
    for path in _python_files():
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            is_environ = isinstance(node, ast.Attribute) and node.attr in {"environ", "getenv"}
            is_import = (
                isinstance(node, ast.ImportFrom)
                and node.module == "os"
                and any(a.name in {"environ", "getenv"} for a in node.names)
            )
            if is_environ or is_import:
                readers.add(str(path.relative_to(REPO_ROOT)))
    assert readers <= ENV_READERS, readers - ENV_READERS


def test_http_client_hardening() -> None:
    source = (REPO_ROOT / "src/security_lab/llm/http.py").read_text()
    assert "follow_redirects=False" in source
    assert "trust_env=False" in source
    assert "verify=True" in source
    assert "MAX_RESPONSE_BYTES" in source


def test_no_tool_definitions_in_providers() -> None:
    """Ningún proveedor construye campos de herramientas en el cuerpo de la petición."""
    forbidden = {"tools", "tool_choice", "functions", "function_call", "mcp_servers"}
    for path in (REPO_ROOT / "src/security_lab/llm/providers").glob("*.py"):
        if path.name == "base.py":
            continue
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Dict):
                keys = {k.value for k in node.keys if isinstance(k, ast.Constant)}
                assert not keys & forbidden, f"{path.name}: {keys & forbidden}"
            if isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Constant):
                assert node.slice.value not in forbidden or not isinstance(node.ctx, ast.Store), (
                    f"{path.name}: asigna {node.slice.value}"
                )


def test_ai_review_only_from_human_ui() -> None:
    """Aceptar o rechazar sugerencias de la IA solo se hace desde la interfaz (persona)."""
    callers = set()
    for path in _python_files():
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Attribute) and node.attr == "review":
                callers.add(str(path.relative_to(REPO_ROOT)))
    assert callers <= {"app/views/ai_review.py"}, callers


def test_pipeline_cannot_touch_scope_or_network() -> None:
    """El pipeline de IA no puede ampliar el alcance ni hablar directamente con la red."""
    forbidden = (
        "security_lab.services.scope",
        "security_lab.llm.http",
        "security_lab.llm.providers",
        "security_lab.llm.registry",
        "httpx",
        "subprocess",
        "socket",
    )
    pipeline = REPO_ROOT / "src/security_lab/pipeline"
    for path in pipeline.rglob("*.py"):
        text = path.read_text(encoding="utf-8")
        tree = ast.parse(text)
        bad = {m for m in _imports(tree) if m.startswith(forbidden)}
        assert not bad, f"{path.name}: {bad}"
        assert "ScopeEntry" not in text and "ScopeChangeRequest" not in text, path.name


def test_source_reader_never_writes() -> None:
    text = (REPO_ROOT / "src/security_lab/policies/readonly_fs.py").read_text(encoding="utf-8")
    for token in (
        "O_WRONLY",
        "O_RDWR",
        "O_CREAT",
        "O_TRUNC",
        "O_APPEND",
        "write_",
        "unlink",
        "rmdir",
        "rename",
        "chmod",
        "mkdir",
        '"w',
        "'w",
        '"a',
        "'a",
    ):
        assert token not in text, token
    assert "O_NOFOLLOW" in text and "followlinks=False" in text


def test_rating_only_from_human_ui() -> None:
    callers = set()
    for path in _python_files():
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Attribute) and node.attr == "rate":
                callers.add(str(path.relative_to(REPO_ROOT)))
    assert callers <= {"app/views/experiments.py"}, callers


def test_ground_truth_unreachable_from_model_side() -> None:
    """Ni el pipeline ni la pasarela pueden leer la verdad de referencia."""
    forbidden = ("security_lab.experiments", "security_lab.domain.ground_truth")
    for sub in ("pipeline", "llm"):
        for path in (REPO_ROOT / "src/security_lab" / sub).rglob("*.py"):
            text = path.read_text(encoding="utf-8")
            bad = {m for m in _imports(ast.parse(text)) if m.startswith(forbidden)}
            assert not bad, f"{path.name}: {bad}"
            assert "GroundTruthRow" not in text and "ground_truths" not in text, path.name


LAB_ACTIONS = {"scan_url", "scan_code", "start_lab", "stop_lab", "prepare_lab"}


def test_lab_actions_only_from_human_ui() -> None:
    callers = set()
    for path in _python_files():
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Attribute) and node.attr in LAB_ACTIONS:
                callers.add(str(path.relative_to(REPO_ROOT)))
    callers.discard("src/security_lab/lab/runner.py")  # definición
    assert callers <= {"app/views/lab.py", "src/security_lab/cli.py"}, callers


def test_model_side_cannot_reach_lab() -> None:
    for sub in ("pipeline", "llm"):
        for path in (REPO_ROOT / "src/security_lab" / sub).rglob("*.py"):
            bad = {
                m
                for m in _imports(ast.parse(path.read_text(encoding="utf-8")))
                if m.startswith("security_lab.lab")
            }
            assert not bad, f"{path.name}: {bad}"


def test_lab_commands_only_built_from_fixed_actions() -> None:
    """Ningún módulo fuera de lab/ construye CommandSpec ni llama al ejecutor."""
    for path in _python_files():
        rel = str(path.relative_to(REPO_ROOT))
        if rel.startswith("src/security_lab/lab/"):
            continue
        text = path.read_text(encoding="utf-8")
        assert "CommandSpec(" not in text, rel
        assert "SubprocessExecutor(" not in text or rel == "src/security_lab/context.py", rel
