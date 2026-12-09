"""Invariantes S1, S3 y S6: denegación por defecto, IP permitidas y aprobación solo humana."""

from __future__ import annotations

import os
import sqlite3
from pathlib import Path

import pytest

from security_lab.context import AppContext
from security_lab.domain.scope import ActorKind, EnvironmentKind, ScopeKind, TestType
from security_lab.policies.scope_guard import ip_policy_violation
from security_lab.services.scope import Attestation, ScopeError
from tests.conftest import FakeDNS

pytestmark = pytest.mark.security

PASSIVE = TestType.DYNAMIC_PASSIVE
ACTIVE = TestType.DYNAMIC_ACTIVE
OK_ATTEST = Attestation(True, True, True, reference="Correo del responsable 2026-12-01")


def _setup(ctx: AppContext, env_kind: EnvironmentKind = EnvironmentKind.LAB) -> tuple[int, int]:
    p = ctx.projects.create_project("ana", "Juice Shop")
    e = ctx.projects.create_environment("ana", p.id, "lab", env_kind)
    return p.id, e.id


def _grant(
    ctx: AppContext,
    pid: int,
    eid: int | None,
    kind: ScopeKind,
    value: str,
    types: list[TestType] | None = None,
) -> int:
    req = ctx.scope.request_change(
        actor="ana",
        actor_kind=ActorKind.HUMAN,
        project_id=pid,
        environment_id=eid,
        kind=kind,
        value=value,
        test_types=types or [PASSIVE],
        reason="laboratorio local",
    )
    return ctx.scope.approve_request(
        req.id, approver="ana", approver_kind=ActorKind.HUMAN, attestation=OK_ATTEST
    ).id


# --------------------------------------------------------------------- denegación por defecto
def test_default_deny(ctx: AppContext, dns: FakeDNS) -> None:
    pid, _ = _setup(ctx)
    dns.records["juice-shop"] = ["172.30.0.2"]
    d = ctx.guard.check_url(pid, "http://juice-shop:3000/", PASSIVE)
    assert not d.allowed


def test_pending_request_grants_nothing(ctx: AppContext, dns: FakeDNS) -> None:
    pid, eid = _setup(ctx)
    dns.records["juice-shop"] = ["172.30.0.2"]
    ctx.scope.request_change(
        actor="ana",
        actor_kind=ActorKind.HUMAN,
        project_id=pid,
        environment_id=eid,
        kind=ScopeKind.HOST,
        value="juice-shop",
        test_types=[PASSIVE],
        reason="laboratorio",
    )
    assert not ctx.guard.check_url(pid, "http://juice-shop/", PASSIVE).allowed


def test_approved_lab_host(ctx: AppContext, dns: FakeDNS) -> None:
    pid, eid = _setup(ctx)
    dns.records["juice-shop"] = ["172.30.0.2"]
    entry = _grant(ctx, pid, eid, ScopeKind.HOST, "juice-shop:3000")
    d = ctx.guard.check_url(pid, "http://juice-shop:3000/rest/products", PASSIVE)
    assert d.allowed and d.entry_id == entry
    assert d.pinned_ips == ("172.30.0.2",)
    assert not ctx.guard.check_url(pid, "http://juice-shop:3001/", PASSIVE).allowed
    assert not ctx.guard.check_url(pid, "http://juice-shop:3000/", ACTIVE).allowed


def test_scope_is_per_project(ctx: AppContext, dns: FakeDNS) -> None:
    pid, eid = _setup(ctx)
    other = ctx.projects.create_project("ana", "Otro")
    dns.records["juice-shop"] = ["172.30.0.2"]
    _grant(ctx, pid, eid, ScopeKind.HOST, "juice-shop")
    assert not ctx.guard.check_url(other.id, "http://juice-shop/", PASSIVE).allowed


# --------------------------------------------------------------------- política de IP
@pytest.mark.parametrize(
    "ips",
    [["8.8.8.8"], ["169.254.169.254"], ["172.30.0.2", "93.184.216.34"], ["::ffff:169.254.169.254"]],
)
def test_lab_host_resolving_outside_lab_is_denied(
    ctx: AppContext, dns: FakeDNS, ips: list[str]
) -> None:
    pid, eid = _setup(ctx)
    dns.records["juice-shop"] = ["172.30.0.2"]
    _grant(ctx, pid, eid, ScopeKind.HOST, "juice-shop")
    dns.records["juice-shop"] = ips  # p. ej. DNS rebinding tras la aprobación
    d = ctx.guard.check_url(pid, "http://juice-shop/", PASSIVE)
    assert not d.allowed
    assert d.pinned_ips  # quien ejecute la prueba recibe siempre las IP comprobadas


def test_metadata_ip_denied_even_in_authorized_env() -> None:
    from security_lab.policies.scope_guard import _ip

    for ip in ("169.254.169.254", "::ffff:169.254.169.254", "0.0.0.0", "fe80::1"):  # noqa: S104
        assert ip_policy_violation(_ip(ip), EnvironmentKind.AUTHORIZED)
    assert ip_policy_violation(_ip("93.184.216.34"), EnvironmentKind.AUTHORIZED) is None
    assert ip_policy_violation(_ip("93.184.216.34"), EnvironmentKind.LAB)


def test_authorized_env_allows_public_ip_only_when_approved(ctx: AppContext, dns: FakeDNS) -> None:
    pid, eid = _setup(ctx, EnvironmentKind.AUTHORIZED)
    dns.records["staging.mi-app.test"] = ["93.184.216.34"]
    assert not ctx.guard.check_url(pid, "https://staging.mi-app.test/", PASSIVE).allowed
    _grant(ctx, pid, eid, ScopeKind.HOST, "staging.mi-app.test")
    assert ctx.guard.check_url(pid, "https://staging.mi-app.test/", PASSIVE).allowed


@pytest.mark.parametrize(
    "url",
    [
        "http://2130706433:3000/",
        "http://0x7f.0.0.1:3000/",
        "http://0177.0.0.1:3000/",
        "http://ana:secreto@127.0.0.1:3000/",
        "file:///etc/passwd",
        "ftp://127.0.0.1/",
        "http://127.0.0.1:3000/../../admin",
    ],
)
def test_tricky_urls_denied(ctx: AppContext, url: str) -> None:
    pid, eid = _setup(ctx)
    _grant(ctx, pid, eid, ScopeKind.CIDR, "127.0.0.0/24")
    assert ctx.guard.check_url(pid, "http://127.0.0.1:3000/", PASSIVE).allowed
    assert not ctx.guard.check_url(pid, url, PASSIVE).allowed


def test_unresolvable_host_denied(ctx: AppContext) -> None:
    pid, eid = _setup(ctx)
    _grant(ctx, pid, eid, ScopeKind.HOST, "no-existe.test")
    assert not ctx.guard.check_url(pid, "http://no-existe.test/", PASSIVE).allowed


def test_url_prefix_respects_segment_boundary(ctx: AppContext) -> None:
    pid, eid = _setup(ctx)
    _grant(ctx, pid, eid, ScopeKind.URL_PREFIX, "http://127.0.0.1:3000/api")
    assert ctx.guard.check_url(pid, "http://127.0.0.1:3000/api", PASSIVE).allowed
    assert ctx.guard.check_url(pid, "http://127.0.0.1:3000/api/users", PASSIVE).allowed
    assert not ctx.guard.check_url(pid, "http://127.0.0.1:3000/apix", PASSIVE).allowed
    assert not ctx.guard.check_url(pid, "http://127.0.0.1:3000/", PASSIVE).allowed
    assert not ctx.guard.check_url(pid, "https://127.0.0.1:3000/api", PASSIVE).allowed


def test_revoked_entry_denies(ctx: AppContext) -> None:
    pid, eid = _setup(ctx)
    entry = _grant(ctx, pid, eid, ScopeKind.HOST, "127.0.0.1")
    ctx.scope.revoke_entry(entry, actor="ana")
    assert not ctx.guard.check_url(pid, "http://127.0.0.1/", PASSIVE).allowed


def test_active_scan_requires_explicit_grant(ctx: AppContext) -> None:
    pid, eid = _setup(ctx)
    _grant(ctx, pid, eid, ScopeKind.HOST, "127.0.0.1", [PASSIVE, ACTIVE])
    assert ctx.guard.check_url(pid, "http://127.0.0.1/", ACTIVE).allowed


# --------------------------------------------------------------------- rutas de código
def test_paths(ctx: AppContext, tmp_path: Path) -> None:
    pid, _ = _setup(ctx)
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "app.py").write_text("print(1)")
    secret_dir = tmp_path / "otros"
    secret_dir.mkdir()
    (secret_dir / "id_rsa").write_text("x")
    os.symlink(secret_dir / "id_rsa", repo / "enlace")

    _grant(ctx, pid, None, ScopeKind.PATH, str(repo), [TestType.STATIC_CODE])
    st = TestType.STATIC_CODE
    assert ctx.guard.check_path(pid, repo / "src" / "app.py", st).allowed
    assert not ctx.guard.check_path(
        pid, repo / "src" / ".." / ".." / "otros" / "id_rsa", st
    ).allowed
    assert not ctx.guard.check_path(pid, repo / "enlace", st).allowed  # symlink que escapa
    assert not ctx.guard.check_path(pid, repo / "src", TestType.DEPENDENCY_SCAN).allowed
    assert not ctx.guard.check_path(pid, repo / "src", PASSIVE).allowed


# --------------------------------------------------------------------- aprobación humana
@pytest.mark.parametrize("kind", [ActorKind.AI, ActorKind.SYSTEM])
def test_only_humans_approve(ctx: AppContext, kind: ActorKind) -> None:
    pid, eid = _setup(ctx)
    req = ctx.scope.request_change(
        actor="modelo",
        actor_kind=ActorKind.AI,
        project_id=pid,
        environment_id=eid,
        kind=ScopeKind.HOST,
        value="127.0.0.1",
        test_types=[PASSIVE],
        reason="sugerido por la IA",
    )
    with pytest.raises(PermissionError):
        ctx.scope.approve_request(req.id, approver="bot", approver_kind=kind, attestation=OK_ATTEST)
    assert ctx.scope.list_entries(pid) == []
    assert ctx.audit.recent(action_prefix="scope.approve_denied")


@pytest.mark.parametrize(
    "attest",
    [
        Attestation(False, True, True, "ref ok"),
        Attestation(True, False, True, "ref ok"),
        Attestation(True, True, False, "ref ok"),
        Attestation(True, True, True, ""),
    ],
)
def test_attestations_required(ctx: AppContext, attest: Attestation) -> None:
    pid, eid = _setup(ctx, EnvironmentKind.AUTHORIZED)
    req = ctx.scope.request_change(
        actor="ana",
        actor_kind=ActorKind.HUMAN,
        project_id=pid,
        environment_id=eid,
        kind=ScopeKind.HOST,
        value="10.1.2.3",
        test_types=[PASSIVE],
        reason="staging propio",
    )
    with pytest.raises(ScopeError):
        ctx.scope.approve_request(
            req.id, approver="ana", approver_kind=ActorKind.HUMAN, attestation=attest
        )


def test_decided_requests_are_final(ctx: AppContext) -> None:
    pid, eid = _setup(ctx)
    req = ctx.scope.request_change(
        actor="ana",
        actor_kind=ActorKind.HUMAN,
        project_id=pid,
        environment_id=eid,
        kind=ScopeKind.HOST,
        value="127.0.0.1",
        test_types=[PASSIVE],
        reason="laboratorio",
    )
    ctx.scope.reject_request(req.id, actor="ana", note="no")
    with pytest.raises(ScopeError):
        ctx.scope.approve_request(
            req.id, approver="ana", approver_kind=ActorKind.HUMAN, attestation=OK_ATTEST
        )


def test_db_refuses_entries_without_approved_request(ctx: AppContext) -> None:
    pid, eid = _setup(ctx)
    req = ctx.scope.request_change(
        actor="ana",
        actor_kind=ActorKind.HUMAN,
        project_id=pid,
        environment_id=eid,
        kind=ScopeKind.HOST,
        value="127.0.0.1",
        test_types=[PASSIVE],
        reason="laboratorio",
    )
    con = sqlite3.connect(ctx.settings.db_path)
    with pytest.raises(sqlite3.IntegrityError):
        con.execute(
            "INSERT INTO scope_entries (project_id, environment_id, request_id, kind, value, "
            "test_types, status, approved_by, approved_at) VALUES (?,?,?,?,?,?,?,?,?)",
            (pid, eid, req.id, "host", "127.0.0.1", '["dynamic_passive"]', "active", "x", "t"),
        )


def test_every_decision_is_audited(ctx: AppContext) -> None:
    pid, eid = _setup(ctx)
    _grant(ctx, pid, eid, ScopeKind.HOST, "127.0.0.1")
    ctx.guard.check_url(pid, "http://127.0.0.1/", PASSIVE)
    ctx.guard.check_url(pid, "http://8.8.8.8/", PASSIVE)
    checks = ctx.audit.recent(action_prefix="scope.check")
    assert [c.details["allowed"] for c in checks] == [False, True]
    actions = {r.action for r in ctx.audit.recent(limit=50)}
    assert {"project.create", "environment.create", "scope.request", "scope.approve"} <= actions
    assert ctx.audit.verify().ok
