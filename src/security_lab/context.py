"""Composición de la aplicación: un único punto que crea motor, sesiones y auditoría."""

from __future__ import annotations

from dataclasses import dataclass

from sqlalchemy import Engine
from sqlalchemy.orm import Session, sessionmaker

from security_lab.config import Settings, get_settings
from security_lab.db.session import get_engine, make_session_factory, run_migrations
from security_lab.experiments.service import ExperimentService
from security_lab.lab.executor import Executor, SubprocessExecutor
from security_lab.lab.runner import LabRunner
from security_lab.llm.credentials import KeySource
from security_lab.llm.gateway import LLMGateway
from security_lab.llm.http import HttpClient
from security_lab.llm.registry import ProviderFactory, build_provider
from security_lab.pipeline.service import AIPipeline
from security_lab.policies.audit import AuditLog
from security_lab.policies.readonly_fs import ReadOnlySourceReader
from security_lab.policies.scope_guard import Resolver, ScopeGuard, system_resolver
from security_lab.services.findings import FindingService
from security_lab.services.models import ModelService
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
    gateway: LLMGateway
    models: ModelService
    reader: ReadOnlySourceReader
    ai: AIPipeline
    experiments: ExperimentService
    lab: LabRunner


def build_context(
    settings: Settings | None = None,
    resolver: Resolver = system_resolver,
    *,
    http: HttpClient | None = None,
    provider_factory: ProviderFactory = build_provider,
    lab_executor: Executor | None = None,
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
    keys = KeySource(settings.secrets_env_path)
    gateway = LLMGateway(sessions, audit, http or HttpClient(), keys, provider_factory)
    guard = ScopeGuard(sessions, audit, resolver)
    models = ModelService(sessions, audit, gateway, keys)
    reader = ReadOnlySourceReader(guard)
    ai = AIPipeline(sessions, audit, gateway, models, reader)
    findings = FindingService(sessions, audit)
    lab = LabRunner(
        sessions, audit, findings, settings.lab_dir, lab_executor or SubprocessExecutor()
    )
    return AppContext(
        settings=settings,
        engine=engine,
        sessions=sessions,
        audit=audit,
        projects=ProjectService(sessions, audit),
        scope=ScopeService(sessions, audit),
        guard=guard,
        findings=findings,
        gateway=gateway,
        models=models,
        reader=reader,
        ai=ai,
        experiments=ExperimentService(sessions, audit, ai, models, reader, lab),
        lab=lab,
    )
