"""Registro de auditoría con detección de manipulaciones.

Modelo de amenaza y garantías (ver docs/ARQUITECTURA.md §2.1):

* Cada entrada lleva ``hash = HMAC-SHA256(clave, contenido + prev_hash)``. La clave
  vive fuera de la base de datos (``audit.key``, permisos 0600). Sin la clave no se
  pueden recalcular los hashes tras alterar, borrar o reordenar entradas.
* Cada entrada se ancla también en un fichero aparte (``audit_anchors.jsonl``). Las
  anclas detectan el truncamiento de la cola, que el encadenamiento por sí solo no
  detecta.
* Triggers SQLite impiden UPDATE/DELETE accidentales (defensa en profundidad,
  eliminables por quien tenga acceso al fichero).
* ``checkpoint()`` devuelve la cabeza actual para guardarla fuera de la máquina.
  Es la única defensa frente a un atacante con acceso a la cuenta local, que
  puede leer la clave y reescribir todo de forma consistente.

Esto hace el registro *evidente ante manipulaciones*, no inmutable.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import stat
import threading
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

from sqlalchemy import select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, sessionmaker

from security_lab.db.models import AuditEntry
from security_lab.policies.redaction import redact_data, redact_text

GENESIS_HASH = "0" * 64
_ACTION_RE = re.compile(r"^[a-z0-9_.:\-]{1,100}$")
_REQUIRED_TRIGGERS = ("audit_log_no_update", "audit_log_no_delete")


class AuditKeyError(RuntimeError):
    """La clave de auditoría no existe, no es válida o tiene permisos inseguros."""


def load_or_create_key(path: Path) -> bytes:
    if not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="ascii") as fh:
            fh.write(secrets.token_hex(32))
    mode = stat.S_IMODE(path.stat().st_mode)
    if mode & 0o077:
        raise AuditKeyError(
            f"Permisos inseguros en {path} ({oct(mode)}). Ejecuta: chmod 600 {path}"
        )
    raw = path.read_text(encoding="ascii").strip()
    try:
        key = bytes.fromhex(raw)
    except ValueError as exc:
        raise AuditKeyError(f"Clave de auditoría corrupta en {path}") from exc
    if len(key) < 32:
        raise AuditKeyError(f"Clave de auditoría demasiado corta en {path}")
    return key


def _canonical(payload: dict[str, Any]) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8"
    )


def compute_entry_hash(
    key: bytes,
    *,
    seq: int,
    ts: str,
    actor: str,
    action: str,
    target: str,
    details_json: str,
    prev_hash: str,
) -> str:
    payload = {
        "seq": seq,
        "ts": ts,
        "actor": actor,
        "action": action,
        "target": target,
        "details": details_json,
        "prev": prev_hash,
    }
    return hmac.new(key, _canonical(payload), hashlib.sha256).hexdigest()


@dataclass(frozen=True)
class Checkpoint:
    seq: int
    hash: str
    ts: str

    def to_string(self) -> str:
        return f"{self.seq}:{self.hash}"

    @classmethod
    def parse(cls, value: str) -> Checkpoint:
        seq_s, _, digest = value.strip().partition(":")
        if not seq_s.isdigit() or not re.fullmatch(r"[0-9a-f]{64}", digest):
            raise ValueError("Formato de checkpoint esperado: <seq>:<hash hex de 64>")
        return cls(seq=int(seq_s), hash=digest, ts="")


@dataclass(frozen=True)
class Issue:
    severity: Literal["error", "warning"]
    message: str
    seq: int | None = None


@dataclass
class VerificationReport:
    entries_checked: int = 0
    head: Checkpoint | None = None
    anchors_checked: int = 0
    issues: list[Issue] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not any(i.severity == "error" for i in self.issues)

    @property
    def errors(self) -> list[Issue]:
        return [i for i in self.issues if i.severity == "error"]

    @property
    def warnings(self) -> list[Issue]:
        return [i for i in self.issues if i.severity == "warning"]


@dataclass(frozen=True)
class AuditRecordView:
    seq: int
    ts: str
    actor: str
    action: str
    target: str
    details: dict[str, Any]
    hash: str


class AuditLog:
    def __init__(
        self,
        session_factory: sessionmaker[Session],
        key_path: Path,
        anchor_path: Path,
        max_details_chars: int = 20_000,
    ) -> None:
        self._sessions = session_factory
        self._key = load_or_create_key(key_path)
        self._anchor_path = anchor_path
        self._max_details = max_details_chars
        self._lock = threading.Lock()

    # ------------------------------------------------------------------ escritura
    def record(
        self,
        actor: str,
        action: str,
        target: str = "",
        details: dict[str, Any] | None = None,
    ) -> AuditRecordView:
        if not _ACTION_RE.match(action):
            raise ValueError(f"Acción de auditoría no válida: {action!r}")
        actor = redact_text(actor.strip())[:100] or "desconocido"
        target = redact_text(target)[:300]
        safe_details = redact_data(details or {})
        details_json = json.dumps(safe_details, sort_keys=True, ensure_ascii=False, default=str)
        if len(details_json) > self._max_details:
            details_json = json.dumps(
                {"_truncated": True, "preview": details_json[: self._max_details // 2]},
                ensure_ascii=False,
            )

        with self._lock:
            last_error: Exception | None = None
            for _ in range(5):
                try:
                    entry = self._append(actor, action, target, details_json)
                    break
                except IntegrityError as exc:  # otro proceso escribió a la vez
                    last_error = exc
            else:
                raise RuntimeError(
                    "No se pudo escribir en el registro de auditoría"
                ) from last_error
            self._write_anchor(entry)
        return self._view(entry)

    def _append(self, actor: str, action: str, target: str, details_json: str) -> AuditEntry:
        with self._sessions.begin() as session:
            last = session.execute(
                select(AuditEntry.seq, AuditEntry.hash).order_by(AuditEntry.seq.desc()).limit(1)
            ).first()
            seq = (last.seq + 1) if last else 1
            prev_hash = last.hash if last else GENESIS_HASH
            ts = datetime.now(UTC).isoformat(timespec="microseconds")
            digest = compute_entry_hash(
                self._key,
                seq=seq,
                ts=ts,
                actor=actor,
                action=action,
                target=target,
                details_json=details_json,
                prev_hash=prev_hash,
            )
            entry = AuditEntry(
                seq=seq,
                ts=ts,
                actor=actor,
                action=action,
                target=target,
                details_json=details_json,
                prev_hash=prev_hash,
                hash=digest,
            )
            session.add(entry)
        return entry

    def _write_anchor(self, entry: AuditEntry) -> None:
        line = json.dumps({"seq": entry.seq, "hash": entry.hash, "ts": entry.ts}) + "\n"
        fd = os.open(self._anchor_path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        try:
            os.write(fd, line.encode("ascii"))
            os.fsync(fd)
        finally:
            os.close(fd)

    # ------------------------------------------------------------------ lectura
    def recent(self, limit: int = 100, action_prefix: str | None = None) -> list[AuditRecordView]:
        with self._sessions() as session:
            stmt = select(AuditEntry).order_by(AuditEntry.seq.desc()).limit(limit)
            if action_prefix:
                stmt = stmt.where(AuditEntry.action.startswith(action_prefix))
            return [self._view(e) for e in session.scalars(stmt)]

    def checkpoint(self) -> Checkpoint | None:
        with self._sessions() as session:
            last = session.scalars(
                select(AuditEntry).order_by(AuditEntry.seq.desc()).limit(1)
            ).first()
            return Checkpoint(seq=last.seq, hash=last.hash, ts=last.ts) if last else None

    @staticmethod
    def _view(entry: AuditEntry) -> AuditRecordView:
        try:
            details = json.loads(entry.details_json)
        except json.JSONDecodeError:
            details = {"_unparseable": True}
        return AuditRecordView(
            seq=entry.seq,
            ts=entry.ts,
            actor=entry.actor,
            action=entry.action,
            target=entry.target,
            details=details if isinstance(details, dict) else {"value": details},
            hash=entry.hash,
        )

    # ------------------------------------------------------------------ verificación
    def _iter_rows(self, session: Session) -> Iterator[AuditEntry]:
        yield from session.scalars(
            select(AuditEntry).order_by(AuditEntry.seq).execution_options(yield_per=500)
        )

    def _read_anchors(self, report: VerificationReport) -> dict[int, str]:
        anchors: dict[int, str] = {}
        if not self._anchor_path.exists():
            return anchors
        with self._anchor_path.open(encoding="ascii", errors="replace") as fh:
            for lineno, line in enumerate(fh, start=1):
                if not line.strip():
                    continue
                try:
                    obj = json.loads(line)
                    anchors[int(obj["seq"])] = str(obj["hash"])
                except (ValueError, KeyError, TypeError):
                    report.issues.append(
                        Issue("error", f"Línea {lineno} del fichero de anclas ilegible")
                    )
        return anchors

    def verify(self, external_checkpoint: Checkpoint | None = None) -> VerificationReport:
        report = VerificationReport()
        hashes: dict[int, str] = {}
        expected_seq = 1
        prev_hash = GENESIS_HASH
        last: AuditEntry | None = None

        with self._sessions() as session:
            for row in self._iter_rows(session):
                report.entries_checked += 1
                if row.seq != expected_seq:
                    report.issues.append(
                        Issue(
                            "error",
                            f"Faltan entradas: se esperaba seq {expected_seq} y aparece {row.seq}",
                            row.seq,
                        )
                    )
                if row.prev_hash != prev_hash:
                    report.issues.append(
                        Issue("error", "Encadenamiento roto con la entrada anterior", row.seq)
                    )
                recomputed = compute_entry_hash(
                    self._key,
                    seq=row.seq,
                    ts=row.ts,
                    actor=row.actor,
                    action=row.action,
                    target=row.target,
                    details_json=row.details_json,
                    prev_hash=row.prev_hash,
                )
                if not hmac.compare_digest(recomputed, row.hash):
                    report.issues.append(
                        Issue(
                            "error",
                            "Contenido alterado o firmado con otra clave (HMAC no coincide)",
                            row.seq,
                        )
                    )
                hashes[row.seq] = row.hash
                prev_hash = row.hash
                expected_seq = row.seq + 1
                last = row

            triggers = {
                r[0]
                for r in session.execute(
                    text("SELECT name FROM sqlite_master WHERE type='trigger'")
                )
            }

        for name in _REQUIRED_TRIGGERS:
            if name not in triggers:
                report.issues.append(
                    Issue("warning", f"Falta el trigger de protección '{name}' en la base de datos")
                )

        if last is not None:
            report.head = Checkpoint(seq=last.seq, hash=last.hash, ts=last.ts)
        max_seq = last.seq if last else 0

        anchors = self._read_anchors(report)
        report.anchors_checked = len(anchors)
        if max_seq and not anchors:
            report.issues.append(
                Issue("warning", "No hay fichero de anclas: no se puede detectar truncamiento")
            )
        for seq, digest in sorted(anchors.items()):
            if seq > max_seq:
                report.issues.append(
                    Issue(
                        "error",
                        f"Truncamiento: el ancla {seq} no existe en la base de datos "
                        f"(última entrada {max_seq})",
                        seq,
                    )
                )
            elif seq not in hashes:
                report.issues.append(Issue("error", "Entrada anclada eliminada", seq))
            elif not hmac.compare_digest(hashes[seq], digest):
                report.issues.append(Issue("error", "La entrada no coincide con su ancla", seq))
        if anchors and max_seq > max(anchors):
            report.issues.append(
                Issue(
                    "warning",
                    f"Entradas sin anclar a partir de seq {max(anchors) + 1}",
                    max(anchors) + 1,
                )
            )

        if external_checkpoint is not None:
            stored = hashes.get(external_checkpoint.seq)
            if stored is None:
                report.issues.append(
                    Issue(
                        "error",
                        "El checkpoint externo apunta a una entrada inexistente",
                        external_checkpoint.seq,
                    )
                )
            elif not hmac.compare_digest(stored, external_checkpoint.hash):
                report.issues.append(
                    Issue(
                        "error",
                        "El registro no coincide con el checkpoint externo",
                        external_checkpoint.seq,
                    )
                )
        return report
