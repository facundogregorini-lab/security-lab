"""Proyectos y entornos."""

from __future__ import annotations

from dataclasses import dataclass

from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, sessionmaker

from security_lab.db.models import Environment, Project
from security_lab.domain.scope import EnvironmentKind
from security_lab.policies.audit import AuditLog
from security_lab.services._time import now_iso


class ProjectError(ValueError):
    pass


@dataclass(frozen=True)
class ProjectView:
    id: int
    name: str
    description: str
    owner: str
    created_at: str


@dataclass(frozen=True)
class EnvironmentView:
    id: int
    project_id: int
    name: str
    kind: EnvironmentKind
    notes: str


class ProjectService:
    def __init__(self, sessions: sessionmaker[Session], audit: AuditLog) -> None:
        self._sessions = sessions
        self._audit = audit

    def create_project(self, actor: str, name: str, description: str = "") -> ProjectView:
        name = name.strip()
        if not 2 <= len(name) <= 120:
            raise ProjectError("El nombre debe tener entre 2 y 120 caracteres")
        try:
            with self._sessions.begin() as s:
                p = Project(
                    name=name,
                    description=description.strip(),
                    owner=actor,
                    archived=False,
                    created_at=now_iso(),
                )
                s.add(p)
                s.flush()
                view = _project_view(p)
        except IntegrityError as exc:
            raise ProjectError(f"Ya existe un proyecto llamado '{name}'") from exc
        self._audit.record(actor, "project.create", f"project:{view.id}", {"name": name})
        return view

    def list_projects(self) -> list[ProjectView]:
        with self._sessions() as s:
            rows = s.scalars(
                select(Project).where(Project.archived.is_(False)).order_by(Project.name)
            )
            return [_project_view(p) for p in rows]

    def count_projects(self) -> int:
        with self._sessions() as s:
            return int(
                s.scalar(
                    select(func.count()).select_from(Project).where(Project.archived.is_(False))
                )
                or 0
            )

    def create_environment(
        self, actor: str, project_id: int, name: str, kind: EnvironmentKind, notes: str = ""
    ) -> EnvironmentView:
        name = name.strip()
        if not 2 <= len(name) <= 120:
            raise ProjectError("El nombre debe tener entre 2 y 120 caracteres")
        try:
            with self._sessions.begin() as s:
                if s.get(Project, project_id) is None:
                    raise ProjectError("El proyecto no existe")
                env = Environment(
                    project_id=project_id,
                    name=name,
                    kind=kind.value,
                    notes=notes.strip(),
                    created_at=now_iso(),
                )
                s.add(env)
                s.flush()
                view = _env_view(env)
        except IntegrityError as exc:
            raise ProjectError(f"Ya existe un entorno '{name}' en este proyecto") from exc
        self._audit.record(
            actor,
            "environment.create",
            f"environment:{view.id}",
            {"project_id": project_id, "name": name, "kind": kind.value},
        )
        return view

    def list_environments(self, project_id: int) -> list[EnvironmentView]:
        with self._sessions() as s:
            rows = s.scalars(
                select(Environment)
                .where(Environment.project_id == project_id)
                .order_by(Environment.name)
            )
            return [_env_view(e) for e in rows]


def _project_view(p: Project) -> ProjectView:
    return ProjectView(
        id=p.id, name=p.name, description=p.description, owner=p.owner, created_at=p.created_at
    )


def _env_view(e: Environment) -> EnvironmentView:
    return EnvironmentView(
        id=e.id, project_id=e.project_id, name=e.name, kind=EnvironmentKind(e.kind), notes=e.notes
    )
