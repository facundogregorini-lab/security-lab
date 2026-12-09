"""Laboratorio: comandos cerrados, alcance obligatorio, aislamiento y registro."""

from __future__ import annotations

import json
import re
import sqlite3
from dataclasses import dataclass, field
from pathlib import Path

import pytest
import yaml

from security_lab.config import Settings
from security_lab.context import AppContext, build_context
from security_lab.domain.scope import ActorKind, EnvironmentKind, ScopeKind, TestType
from security_lab.lab.actions import (
    HARDENING,
    CommandSpec,
    LabAction,
    LabCommandError,
    LabTarget,
    safe_host_path,
    semgrep_command,
    trivy_command,
    validate_lab_target,
    zap_command,
)
from security_lab.lab.executor import ExecResult, ExecutorError, SubprocessExecutor, check_spec
from security_lab.lab.images import (
    COMPOSE_FILE,
    JUICE_SHOP_IMAGE,
    LAB_NETWORK,
    LAB_SUBNET,
    SEMGREP_RULES_DIR,
    TOOL_IMAGES,
    image_version,
)
from security_lab.lab.runner import LabError, lab_resolver
from security_lab.services.scope import Attestation
from security_lab.synthetic import generate
from tests.conftest import FakeDNS

pytestmark = pytest.mark.security

ATTEST = Attestation(True, True, True, reference="laboratorio local")
URL = "http://juice-shop:3000/"


@dataclass
class FakeExecutor:
    """Registra cada comando y simula la herramienta escribiendo su informe."""

    reports: dict[str, bytes] = field(default_factory=dict)
    exit_code: int = 0
    calls: list[CommandSpec] = field(default_factory=list)

    def run(self, spec: CommandSpec) -> ExecResult:
        check_spec(spec)
        self.calls.append(spec)
        if spec.output_file and spec.output_file in self.reports:
            out = next(
                Path(a.split("source=")[1].split(",")[0])
                for a in spec.argv
                if a.startswith("type=bind") and ("/out" in a or "/zap/wrk" in a)
            )
            (out / spec.output_file).write_bytes(self.reports[spec.output_file])
        return ExecResult(self.exit_code, "salida", "", 1.5)


@pytest.fixture
def fake() -> FakeExecutor:
    bundle = generate(42).files
    return FakeExecutor(
        reports={
            "zap.json": bundle["synthetic-zap.json"],
            "semgrep.json": bundle["synthetic-semgrep.json"],
            "trivy.json": bundle["synthetic-trivy.json"],
        }
    )


@pytest.fixture
def lab_ctx(settings: Settings, dns: FakeDNS, fake: FakeExecutor) -> AppContext:
    return build_context(settings, resolver=dns, lab_executor=fake)


def _project(ctx: AppContext, env_kind: EnvironmentKind = EnvironmentKind.LAB) -> tuple[int, int]:
    pid = ctx.projects.create_project("ana", "Juice Shop").id
    env = ctx.projects.create_environment("ana", pid, "lab", env_kind)
    return pid, env.id


def _grant(
    ctx: AppContext, pid: int, kind: ScopeKind, value: str, types: list[TestType], env: int | None
) -> None:
    req = ctx.scope.request_change(
        actor="ana",
        actor_kind=ActorKind.HUMAN,
        project_id=pid,
        environment_id=env,
        kind=kind,
        value=value,
        test_types=types,
        reason="laboratorio local",
    )
    ctx.scope.approve_request(
        req.id, approver="ana", approver_kind=ActorKind.HUMAN, attestation=ATTEST
    )


# ===================================================================== comandos cerrados
def test_command_shapes(tmp_path: Path) -> None:
    target = LabTarget(URL, "juice-shop", "172.30.0.10", 3000)
    zap = zap_command(target, tmp_path, active=False).argv
    assert zap[:2] == ("docker", "run") and set(HARDENING) <= set(zap)
    assert zap[zap.index("--network") + 1] == LAB_NETWORK
    assert zap[zap.index("--add-host") + 1] == "juice-shop:172.30.0.10"
    assert "zap-baseline.py" in zap and "zap-full-scan.py" not in zap
    assert "zap-full-scan.py" in zap_command(target, tmp_path, active=True).argv
    for build in (semgrep_command, trivy_command):
        argv = build(tmp_path / "src", tmp_path).argv
        assert argv[argv.index("--network") + 1] == "none"
        mounts = [argv[i + 1] for i, a in enumerate(argv) if a == "--mount"]
        assert any("target=/src,readonly" in m for m in mounts)
        assert not any(a in ("--privileged", "-v", "--volume") for a in argv)
    assert "--metrics" in semgrep_command(tmp_path, tmp_path).argv
    assert "--offline-scan" in trivy_command(tmp_path, tmp_path).argv


def test_tool_containers_are_read_only(tmp_path: Path) -> None:
    target = LabTarget(URL, "juice-shop", "172.30.0.10", 3000)
    specs = [
        zap_command(target, tmp_path, active=False),
        zap_command(target, tmp_path, active=True),
        semgrep_command(tmp_path, tmp_path),
        trivy_command(tmp_path, tmp_path),
    ]
    for spec in specs:
        argv = spec.argv
        # El endurecimiento va completo y en orden, justo después de "docker run".
        assert argv[2 : 2 + len(HARDENING)] == HARDENING
        assert "--read-only" in argv
        tmpfs = [argv[i + 1] for i, a in enumerate(argv) if a == "--tmpfs"]
        assert tmpfs and all("nosuid" in t and "nodev" in t for t in tmpfs)
        # Solo el directorio de salida (y la caché de Trivy) se monta con escritura.
        writable = [
            argv[i + 1]
            for i, a in enumerate(argv)
            if a == "--mount" and "type=bind" in argv[i + 1] and "readonly" not in argv[i + 1]
        ]
        assert writable == [f"type=bind,source={tmp_path},target={writable[0].rsplit('=', 1)[1]}"]


def test_images_are_pinned_by_digest() -> None:
    pinned = re.compile(r"^[a-z0-9./-]+:[A-Za-z0-9._-]+@sha256:[0-9a-f]{64}$")
    for image in (JUICE_SHOP_IMAGE, *TOOL_IMAGES.values()):
        assert pinned.match(image), image
        assert image_version(image)
    assert image_version(TOOL_IMAGES["trivy"]) == "0.56.2"


@pytest.mark.parametrize("bad", ["/a,b", "/a:b", "/a=b", "/a\nb", "relativo/x"])
def test_unsafe_host_paths_rejected(bad: str) -> None:
    with pytest.raises(LabCommandError):
        safe_host_path(Path(bad))


@pytest.mark.parametrize(
    ("host", "port", "ips"),
    [
        ("evil.example", 3000, ("172.30.0.10",)),  # no es un servicio del laboratorio
        ("juice-shop", 22, ("172.30.0.10",)),  # otro puerto
        ("juice-shop", 3000, ("10.0.0.5",)),  # IP no fijada
        ("juice-shop", 3000, ("172.30.0.10", "8.8.8.8")),
    ],
)
def test_lab_target_validation(host: str, port: int, ips: tuple[str, ...]) -> None:
    with pytest.raises(LabCommandError):
        validate_lab_target(f"http://{host}:{port}/", host, port, ips)


def test_lab_resolver_never_uses_dns() -> None:
    assert lab_resolver("juice-shop") == ["172.30.0.10"]
    with pytest.raises(OSError):
        lab_resolver("example.com")


def test_executor_only_runs_docker() -> None:
    for argv in (("sh", "-c", "id"), ("/usr/bin/docker", "ps"), (), ("docker", "a\x00b")):
        with pytest.raises(ExecutorError):
            check_spec(CommandSpec(argv, 10))
    with pytest.raises(ExecutorError):
        check_spec(CommandSpec(("docker", "ps"), 0))
    with pytest.raises(ExecutorError):
        SubprocessExecutor().run(CommandSpec(("bash", "-c", "echo hola"), 5))


def test_compose_is_isolated() -> None:
    compose = yaml.safe_load(COMPOSE_FILE.read_text(encoding="utf-8"))
    net = compose["networks"]["lab"]
    assert net["internal"] is True and net["name"] == LAB_NETWORK
    assert net["ipam"]["config"][0]["subnet"] == str(LAB_SUBNET)
    for name, svc in compose["services"].items():
        assert "ports" not in svc, f"{name} publica puertos"
        assert svc.get("cap_drop") == ["ALL"]
        assert "no-new-privileges:true" in svc.get("security_opt", [])
        assert not svc.get("privileged") and "volumes" not in svc
        assert set(svc["networks"]) == {"lab"}
    assert compose["services"]["juice-shop"]["image"] == JUICE_SHOP_IMAGE


def test_semgrep_rules_are_valid_local_rules() -> None:
    """Un YAML mal formado hace fallar Semgrep (código 7) recién en Docker."""
    rules = yaml.safe_load((SEMGREP_RULES_DIR / "rules.yml").read_text(encoding="utf-8"))["rules"]
    assert rules
    for rule in rules:
        patterns = [rule.get("pattern")] if "pattern" in rule else rule["pattern-either"]
        patterns = [p["pattern"] if isinstance(p, dict) else p for p in patterns]
        assert patterns and all(isinstance(p, str) for p in patterns), rule["id"]
        assert rule["metadata"]["cwe"] and rule["severity"] in {"INFO", "WARNING", "ERROR"}


# ===================================================================== alcance
def test_dynamic_scan_requires_lab_scope(lab_ctx: AppContext, fake: FakeExecutor) -> None:
    pid, env = _project(lab_ctx)
    with pytest.raises(LabError, match="no autorizado"):
        lab_ctx.lab.scan_url(actor="ana", actor_kind=ActorKind.HUMAN, project_id=pid, url=URL)
    _grant(lab_ctx, pid, ScopeKind.URL_PREFIX, URL, [TestType.DYNAMIC_PASSIVE], env)
    # Pasivo autorizado no implica activo.
    with pytest.raises(LabError, match="dynamic_active"):
        lab_ctx.lab.scan_url(
            actor="ana", actor_kind=ActorKind.HUMAN, project_id=pid, url=URL, active=True
        )
    # Otro host u otro puerto: no hay DNS para nada fuera del laboratorio.
    for url in ("http://juice-shop:3001/", "http://example.com/", "http://172.30.0.10:3000/"):
        with pytest.raises(LabError):
            lab_ctx.lab.scan_url(actor="ana", actor_kind=ActorKind.HUMAN, project_id=pid, url=url)
    assert fake.calls == []

    run = lab_ctx.lab.scan_url(actor="ana", actor_kind=ActorKind.HUMAN, project_id=pid, url=URL)
    assert run.status == "completed" and run.scan_id
    assert run.action == LabAction.ZAP_BASELINE and run.duration_s == 1.5
    scan = next(s for s in lab_ctx.findings.list_scans(pid) if s.id == run.scan_id)
    assert scan.tool == "zap" and scan.source == "lab" and scan.finding_count > 0
    assert lab_ctx.lab.tool_time([run.scan_id]) == 1.5


def test_authorized_environment_is_not_a_lab(lab_ctx: AppContext, fake: FakeExecutor) -> None:
    pid, env = _project(lab_ctx, EnvironmentKind.AUTHORIZED)
    _grant(lab_ctx, pid, ScopeKind.URL_PREFIX, URL, [TestType.DYNAMIC_PASSIVE], env)
    with pytest.raises(LabError, match="laboratorio"):
        lab_ctx.lab.scan_url(actor="ana", actor_kind=ActorKind.HUMAN, project_id=pid, url=URL)
    assert fake.calls == []


def test_code_scans_require_path_scope(
    lab_ctx: AppContext, fake: FakeExecutor, tmp_path: Path
) -> None:
    pid, _ = _project(lab_ctx)
    src = tmp_path / "src"
    src.mkdir()
    with pytest.raises(LabError):
        lab_ctx.lab.scan_code(
            actor="ana",
            actor_kind=ActorKind.HUMAN,
            project_id=pid,
            path=str(src),
            tool=LabAction.SEMGREP,
        )
    _grant(lab_ctx, pid, ScopeKind.PATH, str(src), [TestType.STATIC_CODE], None)
    run = lab_ctx.lab.scan_code(
        actor="ana",
        actor_kind=ActorKind.HUMAN,
        project_id=pid,
        path=str(src),
        tool=LabAction.SEMGREP,
    )
    assert run.status == "completed" and run.scan_id
    # static_code no autoriza dependency_scan.
    with pytest.raises(LabError):
        lab_ctx.lab.scan_code(
            actor="ana",
            actor_kind=ActorKind.HUMAN,
            project_id=pid,
            path=str(src),
            tool=LabAction.TRIVY,
        )
    # Una ruta fuera del directorio autorizado, aunque sea por un enlace, tampoco.
    (src / "fuera").symlink_to(tmp_path)
    with pytest.raises(LabError):
        lab_ctx.lab.scan_code(
            actor="ana",
            actor_kind=ActorKind.HUMAN,
            project_id=pid,
            path=str(src / "fuera"),
            tool=LabAction.SEMGREP,
        )
    assert len(fake.calls) == 1


def test_lab_scans_record_tool_version_from_pinned_image(
    lab_ctx: AppContext, fake: FakeExecutor, tmp_path: Path
) -> None:
    """Trivy 0.56 no declara su versión en el informe: se toma de la imagen fijada."""
    report = json.loads(fake.reports["trivy.json"])
    report.pop("Trivy", None)
    fake.reports["trivy.json"] = json.dumps(report).encode()
    pid, _ = _project(lab_ctx)
    src = tmp_path / "src"
    src.mkdir()
    _grant(lab_ctx, pid, ScopeKind.PATH, str(src), [TestType.DEPENDENCY_SCAN], None)
    run = lab_ctx.lab.scan_code(
        actor="ana", actor_kind=ActorKind.HUMAN, project_id=pid, path=str(src), tool=LabAction.TRIVY
    )
    scan = next(s for s in lab_ctx.findings.list_scans(pid) if s.id == run.scan_id)
    assert scan.tool == "trivy" and scan.tool_version == image_version(TOOL_IMAGES["trivy"])


def test_only_humans_launch_actions(lab_ctx: AppContext, fake: FakeExecutor) -> None:
    pid, env = _project(lab_ctx)
    _grant(lab_ctx, pid, ScopeKind.URL_PREFIX, URL, [TestType.DYNAMIC_PASSIVE], env)
    for kind in (ActorKind.AI, ActorKind.SYSTEM):
        with pytest.raises(PermissionError):
            lab_ctx.lab.scan_url(actor="x", actor_kind=kind, project_id=pid, url=URL)
        with pytest.raises(PermissionError):
            lab_ctx.lab.start_lab(actor="x", actor_kind=kind)
        with pytest.raises(PermissionError):
            lab_ctx.lab.prepare_lab(actor="x", actor_kind=kind)
    assert fake.calls == []


# ===================================================================== registro
def test_failures_and_history_are_recorded(lab_ctx: AppContext, fake: FakeExecutor) -> None:
    pid, env = _project(lab_ctx)
    _grant(lab_ctx, pid, ScopeKind.URL_PREFIX, URL, [TestType.DYNAMIC_PASSIVE], env)
    fake.exit_code = 3
    run = lab_ctx.lab.scan_url(actor="ana", actor_kind=ActorKind.HUMAN, project_id=pid, url=URL)
    assert run.status == "failed" and run.scan_id is None
    fake.exit_code = 0
    fake.reports.clear()  # la herramienta no deja informe
    run2 = lab_ctx.lab.scan_url(actor="ana", actor_kind=ActorKind.HUMAN, project_id=pid, url=URL)
    assert run2.status == "failed" and "informe" in run2.error
    started = lab_ctx.lab.start_lab(actor="ana", actor_kind=ActorKind.HUMAN)
    assert started.argv[:3] == ("docker", "compose", "-f")
    runs = lab_ctx.lab.list_runs()
    assert [r.id for r in runs] == [started.id, run2.id, run.id]
    actions = [e.action for e in lab_ctx.audit.recent(100, action_prefix="lab.")]
    assert actions.count("lab.start_action") == 3 and actions.count("lab.finish_action") == 3

    con = sqlite3.connect(lab_ctx.settings.db_path)
    try:
        for sql in (
            'UPDATE lab_runs SET argv = \'["docker","ps"]\' WHERE id = ?',
            "UPDATE lab_runs SET duration_s = 0 WHERE id = ?",
            "DELETE FROM lab_runs WHERE id = ?",
        ):
            with pytest.raises(sqlite3.DatabaseError):
                con.execute(sql, (run.id,))
    finally:
        con.rollback()
        con.close()


def test_docker_unavailable_is_reported(lab_ctx: AppContext, fake: FakeExecutor) -> None:
    fake.exit_code = 1
    status = lab_ctx.lab.docker_status()
    assert not status.available
