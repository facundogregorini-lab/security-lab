"""Orquestación del laboratorio: alcance → comando cerrado → ejecución → importación.

* Solo una persona (``ActorKind.HUMAN``) puede lanzar acciones; la IA no tiene acceso a
  este módulo (lo comprueban los tests de política estática).
* Destinos web: solo servicios del laboratorio (``LAB_SERVICES``), autorizados por
  ``ScopeGuard`` en un entorno de tipo ``lab``, y fijados a su IP. La resolución de
  nombres para el laboratorio es estática: nunca se consulta el DNS del sistema.
* Rutas de código: autorizadas por ``ScopeGuard`` para ``static_code`` (Semgrep) o
  ``dependency_scan`` (Trivy), y montadas en solo lectura.
* Cada acción queda en ``lab_runs`` con el comando exacto, la duración y el resultado,
  y en el registro de auditoría. El informe generado se importa como un informe más.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

from sqlalchemy import func, select
from sqlalchemy.orm import Session, sessionmaker

from security_lab.config import ensure_private_dir
from security_lab.db.models import Environment, LabRun, ScopeEntry
from security_lab.domain.scope import ActorKind, EnvironmentKind, TestType
from security_lab.importers import ReportImportError
from security_lab.lab.actions import (
    CommandSpec,
    LabAction,
    LabCommandError,
    docker_version_command,
    image_digest_command,
    prepare_commands,
    semgrep_command,
    start_command,
    status_command,
    stop_command,
    trivy_command,
    validate_lab_target,
    zap_command,
)
from security_lab.lab.executor import ExecResult, Executor
from security_lab.lab.images import JUICE_SHOP_IMAGE, LAB_SERVICES, TOOL_IMAGES, image_version
from security_lab.policies.audit import AuditLog
from security_lab.policies.redaction import redact_text
from security_lab.policies.scope_guard import ScopeGuard, parse_target_url
from security_lab.services._time import now_iso
from security_lab.services.findings import FindingService

MAX_REPORT_BYTES = 50 * 1024 * 1024


class LabError(RuntimeError):
    pass


def lab_resolver(host: str) -> list[str]:
    """Resolución estática: solo los servicios del laboratorio, sin DNS."""
    if host in LAB_SERVICES:
        return [LAB_SERVICES[host][0]]
    raise OSError(f"{host} no es un servicio del laboratorio")


@dataclass(frozen=True)
class LabRunView:
    id: int
    project_id: int | None
    action: LabAction
    target: str
    argv: tuple[str, ...]
    status: str
    exit_code: int | None
    duration_s: float
    scan_id: int | None
    output: str
    error: str
    started_by: str
    started_at: str
    finished_at: str


@dataclass(frozen=True)
class DockerStatus:
    available: bool
    version: str
    juice_shop: str  # "" si no está en marcha; si no, su estado (running, healthy…)
    detail: str = ""


def _view(r: LabRun) -> LabRunView:
    return LabRunView(
        id=r.id,
        project_id=r.project_id,
        action=LabAction(r.action),
        target=r.target,
        argv=tuple(r.argv),
        status=r.status,
        exit_code=r.exit_code,
        duration_s=r.duration_s,
        scan_id=r.scan_id,
        output=r.output,
        error=r.error,
        started_by=r.started_by,
        started_at=r.started_at,
        finished_at=r.finished_at,
    )


class LabRunner:
    def __init__(
        self,
        sessions: sessionmaker[Session],
        audit: AuditLog,
        findings: FindingService,
        lab_dir: Path,
        executor: Executor,
    ) -> None:
        self._sessions = sessions
        self._audit = audit
        self._findings = findings
        self._lab_dir = lab_dir
        self._executor = executor
        # Guardia propia con resolución estática: el laboratorio nunca usa el DNS.
        self._guard = ScopeGuard(sessions, audit, lab_resolver)

    # ================================================================== estado
    def docker_status(self) -> DockerStatus:
        v = self._executor.run(docker_version_command())
        if v.exit_code != 0:
            return DockerStatus(False, "", "", (v.stderr or v.stdout).strip()[:300])
        ps = self._executor.run(status_command())
        state = ""
        if ps.exit_code == 0:
            for line in ps.stdout.splitlines():
                try:
                    item = json.loads(line)
                except ValueError:
                    continue
                if isinstance(item, dict) and item.get("Service") == "juice-shop":
                    state = str(item.get("Health") or item.get("State") or "")
        return DockerStatus(True, v.stdout.strip()[:40], state)

    # ================================================================== ciclo de vida
    def prepare_lab(self, *, actor: str, actor_kind: ActorKind) -> list[LabRunView]:
        """Descarga imágenes y la base de datos de Trivy. Es la única acción con internet."""
        _human(actor_kind)
        out = []
        for spec in prepare_commands():
            run = self._execute(actor, LabAction.PREPARE, spec, target=spec.tool)
            out.append(run)
            if run.status != "completed":
                break
        else:
            digests = {}
            for image in (JUICE_SHOP_IMAGE, *TOOL_IMAGES.values()):
                r = self._executor.run(image_digest_command(image))
                digests[image] = r.stdout.strip()[:200] if r.exit_code == 0 else ""
            self._audit.record(actor, "lab.images", "lab", {"digests": digests})
        return out

    def start_lab(self, *, actor: str, actor_kind: ActorKind) -> LabRunView:
        _human(actor_kind)
        return self._execute(actor, LabAction.START, start_command(), target="juice-shop")

    def stop_lab(self, *, actor: str, actor_kind: ActorKind) -> LabRunView:
        _human(actor_kind)
        return self._execute(actor, LabAction.STOP, stop_command(), target="juice-shop")

    # ================================================================== escaneos
    def scan_url(
        self,
        *,
        actor: str,
        actor_kind: ActorKind,
        project_id: int,
        url: str,
        active: bool = False,
    ) -> LabRunView:
        _human(actor_kind)
        test_type = TestType.DYNAMIC_ACTIVE if active else TestType.DYNAMIC_PASSIVE
        decision = self._guard.check_url(project_id, url, test_type, actor=actor)
        if not decision.allowed or decision.entry_id is None:
            raise LabError(f"Destino no autorizado: {decision.reason}")
        if self._entry_env_kind(decision.entry_id) != EnvironmentKind.LAB:
            raise LabError("Los escaneos dinámicos solo se lanzan contra el laboratorio aislado")
        parsed = parse_target_url(url)
        try:
            target = validate_lab_target(url, parsed.host, parsed.port, decision.pinned_ips)
        except LabCommandError as exc:
            raise LabError(str(exc)) from exc
        action = LabAction.ZAP_FULL if active else LabAction.ZAP_BASELINE
        out_dir = self._out_dir()
        return self._execute(
            actor,
            action,
            zap_command(target, out_dir, active=active),
            target=url,
            project_id=project_id,
            entry_id=decision.entry_id,
            out_dir=out_dir,
        )

    def scan_code(
        self,
        *,
        actor: str,
        actor_kind: ActorKind,
        project_id: int,
        path: str,
        tool: LabAction,
    ) -> LabRunView:
        _human(actor_kind)
        if tool not in (LabAction.SEMGREP, LabAction.TRIVY):
            raise LabError("Herramienta no válida para código")
        test_type = TestType.STATIC_CODE if tool == LabAction.SEMGREP else TestType.DEPENDENCY_SCAN
        decision = self._guard.check_path(project_id, path, test_type, actor=actor)
        if not decision.allowed:
            raise LabError(f"Ruta no autorizada: {decision.reason}")
        src = Path(path).expanduser()
        if src.is_symlink():
            raise LabError("La raíz no puede ser un enlace simbólico")
        src = src.resolve(strict=True)
        out_dir = self._out_dir()
        try:
            spec = (
                semgrep_command(src, out_dir)
                if tool == LabAction.SEMGREP
                else trivy_command(src, out_dir)
            )
        except LabCommandError as exc:
            raise LabError(str(exc)) from exc
        return self._execute(
            actor,
            tool,
            spec,
            target=str(src),
            project_id=project_id,
            entry_id=decision.entry_id,
            out_dir=out_dir,
        )

    # ================================================================== consultas
    def list_runs(self, project_id: int | None = None, limit: int = 100) -> list[LabRunView]:
        with self._sessions() as s:
            stmt = select(LabRun)
            if project_id is not None:
                stmt = stmt.where(LabRun.project_id == project_id)
            return [_view(r) for r in s.scalars(stmt.order_by(LabRun.id.desc()).limit(limit))]

    def tool_time(self, scan_ids: list[int] | tuple[int, ...]) -> float:
        """Segundos que tardaron las herramientas que generaron estos informes."""
        if not scan_ids:
            return 0.0
        with self._sessions() as s:
            total = s.scalar(
                select(func.sum(LabRun.duration_s)).where(LabRun.scan_id.in_(scan_ids))
            )
        return round(float(total or 0.0), 3)

    # ================================================================== interno
    def _entry_env_kind(self, entry_id: int) -> EnvironmentKind | None:
        with self._sessions() as s:
            entry = s.get(ScopeEntry, entry_id)
            if entry is None or entry.environment_id is None:
                return None
            env = s.get(Environment, entry.environment_id)
            return EnvironmentKind(env.kind) if env else None

    def _out_dir(self) -> Path:
        base = ensure_private_dir(self._lab_dir)
        with self._sessions() as s:
            n = (s.scalar(select(func.max(LabRun.id))) or 0) + 1
        out = base / f"run-{n:05d}"
        suffix = 0
        while out.exists():
            suffix += 1
            out = base / f"run-{n:05d}-{suffix}"
        out.mkdir(mode=0o700)
        # El contenedor de ZAP escribe con su propio usuario.
        out.chmod(0o777)
        return out

    def _execute(
        self,
        actor: str,
        action: LabAction,
        spec: CommandSpec,
        *,
        target: str,
        project_id: int | None = None,
        entry_id: int | None = None,
        out_dir: Path | None = None,
    ) -> LabRunView:
        with self._sessions.begin() as s:
            row = LabRun(
                project_id=project_id,
                action=action.value,
                target=target[:1000],
                scope_entry_id=entry_id,
                argv=list(spec.argv),
                status="running",
                started_by=actor[:100],
                started_at=now_iso(),
            )
            s.add(row)
            s.flush()
            run_id = row.id
        self._audit.record(
            actor,
            "lab.start_action",
            f"lab_run:{run_id}",
            {
                "action": action.value,
                "target": target,
                "project_id": project_id,
                "scope_entry_id": entry_id,
                "argv": list(spec.argv),
            },
        )

        result = self._executor.run(spec)
        status = "completed" if result.exit_code in spec.ok_codes else "failed"
        error = "" if status == "completed" else _error_text(result)
        scan_id = None
        if status == "completed" and spec.output_file and out_dir is not None and project_id:
            scan_id, error = self._import(actor, project_id, out_dir / spec.output_file, spec.tool)
            if scan_id is None:
                status = "failed"

        with self._sessions.begin() as s:
            row = s.get_one(LabRun, run_id)
            row.status = status
            row.exit_code = result.exit_code
            row.duration_s = result.duration_s
            row.scan_id = scan_id
            row.output = redact_text((result.stdout + "\n" + result.stderr).strip())[-4000:]
            row.error = redact_text(error)[:2000]
            row.finished_at = now_iso()
            s.flush()
            view = _view(row)
        self._audit.record(
            actor,
            "lab.finish_action",
            f"lab_run:{run_id}",
            {
                "action": action.value,
                "status": status,
                "exit_code": result.exit_code,
                "duration_s": result.duration_s,
                "scan_id": scan_id,
            },
        )
        return view

    def _import(
        self, actor: str, project_id: int, report: Path, tool: str
    ) -> tuple[int | None, str]:
        if report.is_symlink() or not report.is_file():
            return None, "La herramienta no generó el informe esperado"
        if report.stat().st_size > MAX_REPORT_BYTES:
            return None, "El informe generado es demasiado grande"
        try:
            res = self._findings.import_report(
                actor=actor,
                project_id=project_id,
                filename=report.name,
                data=report.read_bytes(),
                source="lab",
                allow_duplicate=True,
                fallback_tool_version=image_version(TOOL_IMAGES.get(tool, "")),
            )
        except ReportImportError as exc:
            return None, f"No se pudo importar el informe: {exc}"
        return res.scan_id, ""


def _human(kind: ActorKind) -> None:
    if kind != ActorKind.HUMAN:
        raise PermissionError("Solo una persona puede lanzar acciones del laboratorio")


def _error_text(r: ExecResult) -> str:
    if r.timed_out:
        return "Se agotó el tiempo máximo"
    lines = [ln for ln in (r.stderr or r.stdout).strip().splitlines() if ln.strip()]
    return (lines[-1] if lines else f"Código de salida {r.exit_code}")[:500]
