"""Composición de la aplicación: un único punto que crea motor, sesiones y auditoría."""

from __future__ import annotations

from dataclasses import dataclass

from sqlalchemy import Engine
from sqlalchemy.orm import Session, sessionmaker

from security_lab.config import Settings, get_settings
from security_lab.db.session import get_engine, make_session_factory, run_migrations
from security_lab.policies.audit import AuditLog
from security_lab.policies.scope_guard import Resolver, ScopeGuard, system_resolver
from security_lab.services.findings import FindingService
from security_lab.services.projects import ProjectService
from security_lab.services.scope import ScopeService


@dataclass(frozen=True)
class AppContext:
    settings: Settings
    engine: Engine
    sessions: sessionmaker[Session]
    audit: AuditLog
    projects: ProjectService
    scope: ScopeService
    guard: ScopeGuard
    findings: FindingService


def build_context(
    settings: Settings | None = None, resolver: Resolver = system_resolver
) -> AppContext:
    settings = settings or get_settings()
    engine = get_engine(settings.db_url)
    run_migrations(engine)
    if settings.db_path.exists():
        settings.db_path.chmod(0o600)
    sessions = make_session_factory(engine)
    audit = AuditLog(
        sessions,
        key_path=settings.audit_key_path,
        anchor_path=settings.audit_anchor_path,
        max_details_chars=settings.audit.max_details_chars,
    )
    return AppContext(
        settings=settings,
        engine=engine,
        sessions=sessions,
        audit=audit,
        projects=ProjectService(sessions, audit),
        scope=ScopeService(sessions, audit),
        guard=ScopeGuard(sessions, audit, resolver),
        findings=FindingService(sessions, audit),
    )
