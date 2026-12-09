"""Solicitudes de ampliación de alcance y su aprobación humana.

Invariantes:

* Una entrada de alcance solo nace al aprobar una solicitud (también lo impone un
  trigger en la base de datos).
* ``approve_request`` exige ``ActorKind.HUMAN`` y las declaraciones de autorización.
  Además, un test estático garantiza que solo la interfaz (acción explícita de una
  persona) la invoca: ni el pipeline ni el código de IA pueden llamarla.
* Reducir el alcance (revocar, rechazar, cancelar) no requiere aprobación, pero se audita.
"""

from __future__ import annotations

from dataclasses import dataclass

from sqlalchemy import func, select
from sqlalchemy.orm import Session, sessionmaker

from security_lab.db.models import Environment, Project, ScopeChangeRequest, ScopeEntry
from security_lab.domain.scope import (
    ActorKind,
    EntryStatus,
    EnvironmentKind,
    RequestStatus,
    ScopeKind,
    TestType,
)
from security_lab.policies.audit import AuditLog
from security_lab.policies.scope_guard import validate_scope_value
from security_lab.services._time import now_iso


class ScopeError(ValueError):
    pass


@dataclass(frozen=True)
class Attestation:
    """Declaraciones que la persona que aprueba debe confirmar expresamente."""

    has_authorization: bool
    not_production: bool
    no_real_credentials: bool
    reference: str = ""  # documento, correo o ticket que respalda la autorización

    def problems(self, env_kind: EnvironmentKind | None) -> list[str]:
        out = []
        if not self.has_authorization:
            out.append("Falta confirmar la autorización expresa")
        if not self.not_production:
            out.append("Falta confirmar que no es un entorno de producción")
        if not self.no_real_credentials:
            out.append("Falta confirmar que no hay credenciales reales")
        if env_kind == EnvironmentKind.AUTHORIZED and len(self.reference.strip()) < 5:
            out.append("Los entornos autorizados requieren una referencia de la autorización")
        return out


@dataclass(frozen=True)
class RequestView:
    id: int
    project_id: int
    environment_id: int | None
    kind: ScopeKind
    value: str
    test_types: tuple[TestType, ...]
    reason: str
    status: RequestStatus
    requested_by: str
    requested_by_kind: ActorKind
    requested_at: str
    decided_by: str | None
    decided_at: str | None
    decision_note: str


@dataclass(frozen=True)
class EntryView:
    id: int
    project_id: int
    environment_id: int | None
    kind: ScopeKind
    value: str
    test_types: tuple[TestType, ...]
    status: EntryStatus
    approved_by: str
    approved_at: str


class ScopeService:
    def __init__(self, sessions: sessionmaker[Session], audit: AuditLog) -> None:
        self._sessions = sessions
        self._audit = audit

    # ------------------------------------------------------------------ solicitudes
    def request_change(
        self,
        *,
        actor: str,
        actor_kind: ActorKind,
        project_id: int,
        kind: ScopeKind,
        value: str,
        test_types: list[TestType],
        reason: str,
        environment_id: int | None = None,
    ) -> RequestView:
        if len(reason.strip()) < 5:
            raise ScopeError("Explica el motivo de la solicitud")
        with self._sessions.begin() as s:
            if s.get(Project, project_id) is None:
                raise ScopeError("El proyecto no existe")
            env_kind = self._env_kind(s, project_id, environment_id, kind)
            canonical = validate_scope_value(kind, value, env_kind, test_types)
            req = ScopeChangeRequest(
                project_id=project_id,
                environment_id=environment_id,
                kind=kind.value,
                value=canonical,
                test_types=sorted({t.value for t in test_types}),
                reason=reason.strip(),
                status=RequestStatus.PENDING.value,
                requested_by=actor,
                requested_by_kind=actor_kind.value,
                requested_at=now_iso(),
                decision_note="",
                authorization_ref="",
            )
            s.add(req)
            s.flush()
            view = _request_view(req)
        self._audit.record(
            actor,
            "scope.request",
            f"scope_request:{view.id}",
            {
                "project_id": project_id,
                "kind": kind.value,
                "value": canonical,
                "test_types": list(view.test_types),
                "actor_kind": actor_kind.value,
            },
        )
        return view

    def approve_request(
        self,
        request_id: int,
        *,
        approver: str,
        approver_kind: ActorKind,
        attestation: Attestation,
        note: str = "",
    ) -> EntryView:
        if approver_kind != ActorKind.HUMAN:
            self._audit.record(
                approver,
                "scope.approve_denied",
                f"scope_request:{request_id}",
                {"approver_kind": approver_kind.value},
            )
            raise PermissionError("Solo una persona puede aprobar ampliaciones de alcance")
        with self._sessions.begin() as s:
            req = self._pending(s, request_id)
            env_kind = self._env_kind(s, req.project_id, req.environment_id, ScopeKind(req.kind))
            problems = attestation.problems(env_kind)
            if problems:
                raise ScopeError("; ".join(problems))
            # Revalidar: las reglas pueden haber cambiado desde la solicitud.
            validate_scope_value(
                ScopeKind(req.kind), req.value, env_kind, [TestType(t) for t in req.test_types]
            )
            ts = now_iso()
            req.status = RequestStatus.APPROVED.value
            req.decided_by = approver
            req.decided_at = ts
            req.decision_note = note.strip()
            req.authorization_ref = attestation.reference.strip()
            s.flush()
            entry = ScopeEntry(
                project_id=req.project_id,
                environment_id=req.environment_id,
                request_id=req.id,
                kind=req.kind,
                value=req.value,
                test_types=list(req.test_types),
                status=EntryStatus.ACTIVE.value,
                approved_by=approver,
                approved_at=ts,
            )
            s.add(entry)
            s.flush()
            view = _entry_view(entry)
        self._audit.record(
            approver,
            "scope.approve",
            f"scope_request:{request_id}",
            {
                "entry_id": view.id,
                "value": view.value,
                "test_types": list(view.test_types),
                "reference": attestation.reference,
                "note": note,
            },
        )
        return view

    def reject_request(self, request_id: int, *, actor: str, note: str = "") -> None:
        self._close(request_id, actor, RequestStatus.REJECTED, note)

    def cancel_request(self, request_id: int, *, actor: str) -> None:
        self._close(request_id, actor, RequestStatus.CANCELLED, "")

    def revoke_entry(self, entry_id: int, *, actor: str, reason: str = "") -> None:
        with self._sessions.begin() as s:
            entry = s.get(ScopeEntry, entry_id)
            if entry is None or entry.status != EntryStatus.ACTIVE:
                raise ScopeError("La entrada no existe o ya está revocada")
            entry.status = EntryStatus.REVOKED.value
            entry.revoked_by = actor
            entry.revoked_at = now_iso()
        self._audit.record(actor, "scope.revoke", f"scope_entry:{entry_id}", {"reason": reason})

    # ------------------------------------------------------------------ consultas
    def list_requests(
        self, project_id: int | None = None, status: RequestStatus | None = None
    ) -> list[RequestView]:
        with self._sessions() as s:
            stmt = select(ScopeChangeRequest).order_by(ScopeChangeRequest.id.desc())
            if project_id is not None:
                stmt = stmt.where(ScopeChangeRequest.project_id == project_id)
            if status is not None:
                stmt = stmt.where(ScopeChangeRequest.status == status.value)
            return [_request_view(r) for r in s.scalars(stmt)]

    def count_pending(self) -> int:
        with self._sessions() as s:
            return int(
                s.scalar(
                    select(func.count())
                    .select_from(ScopeChangeRequest)
                    .where(ScopeChangeRequest.status == RequestStatus.PENDING.value)
                )
                or 0
            )

    def list_entries(self, project_id: int, include_revoked: bool = False) -> list[EntryView]:
        with self._sessions() as s:
            stmt = select(ScopeEntry).where(ScopeEntry.project_id == project_id)
            if not include_revoked:
                stmt = stmt.where(ScopeEntry.status == EntryStatus.ACTIVE.value)
            return [_entry_view(e) for e in s.scalars(stmt.order_by(ScopeEntry.id))]

    # ------------------------------------------------------------------ internos
    @staticmethod
    def _env_kind(
        s: Session, project_id: int, environment_id: int | None, kind: ScopeKind
    ) -> EnvironmentKind | None:
        if environment_id is None:
            if kind != ScopeKind.PATH:
                raise ScopeError("Los destinos de red deben pertenecer a un entorno")
            return None
        env = s.get(Environment, environment_id)
        if env is None or env.project_id != project_id:
            raise ScopeError("El entorno no pertenece al proyecto")
        return EnvironmentKind(env.kind)

    @staticmethod
    def _pending(s: Session, request_id: int) -> ScopeChangeRequest:
        req = s.get(ScopeChangeRequest, request_id)
        if req is None:
            raise ScopeError("La solicitud no existe")
        if req.status != RequestStatus.PENDING:
            raise ScopeError(f"La solicitud ya está {req.status}")
        return req

    def _close(self, request_id: int, actor: str, status: RequestStatus, note: str) -> None:
        with self._sessions.begin() as s:
            req = self._pending(s, request_id)
            req.status = status.value
            req.decided_by = actor
            req.decided_at = now_iso()
            req.decision_note = note.strip()
        self._audit.record(
            actor, f"scope.{status.value}", f"scope_request:{request_id}", {"note": note}
        )


def _request_view(r: ScopeChangeRequest) -> RequestView:
    return RequestView(
        id=r.id,
        project_id=r.project_id,
        environment_id=r.environment_id,
        kind=ScopeKind(r.kind),
        value=r.value,
        test_types=tuple(TestType(t) for t in r.test_types),
        reason=r.reason,
        status=RequestStatus(r.status),
        requested_by=r.requested_by,
        requested_by_kind=ActorKind(r.requested_by_kind),
        requested_at=r.requested_at,
        decided_by=r.decided_by,
        decided_at=r.decided_at,
        decision_note=r.decision_note,
    )


def _entry_view(e: ScopeEntry) -> EntryView:
    return EntryView(
        id=e.id,
        project_id=e.project_id,
        environment_id=e.environment_id,
        kind=ScopeKind(e.kind),
        value=e.value,
        test_types=tuple(TestType(t) for t in e.test_types),
        status=EntryStatus(e.status),
        approved_by=e.approved_by,
        approved_at=e.approved_at,
    )
