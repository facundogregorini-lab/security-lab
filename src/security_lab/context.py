"""Composición de la aplicación: un único punto que crea motor, sesiones y auditoría."""

from __future__ import annotations

from dataclasses import dataclass

from sqlalchemy import Engine
from sqlalchemy.orm import Session, sessionmaker

from security_lab.config import Settings, get_settings
from security_lab.db.session import get_engine, make_session_factory, run_migrations
from security_lab.policies.audit import AuditLog


@dataclass(frozen=True)
class AppContext:
    settings: Settings
    engine: Engine
    sessions: sessionmaker[Session]
    audit: AuditLog


def build_context(settings: Settings | None = None) -> AppContext:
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
    return AppContext(settings=settings, engine=engine, sessions=sessions, audit=audit)
