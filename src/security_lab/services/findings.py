"""Importación, consulta, agrupación y exportación de hallazgos."""

from __future__ import annotations

import csv
import hashlib
import io
import json
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass, field
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from security_lab.db.models import Finding, Project, Scan
from security_lab.domain.enums import FindingOrigin
from security_lab.domain.finding import LocationKind, Severity
from security_lab.domain.fingerprint import compute_dedup_key, compute_fingerprint
from security_lab.importers import ImportLimits, ReportImportError, detect_and_parse
from security_lab.policies.audit import AuditLog
from security_lab.services._time import now_iso


class DuplicateImportError(ReportImportError):
    """El mismo fichero ya se importó en este proyecto."""


@dataclass(frozen=True)
class ImportResult:
    scan_id: int
    tool: str
    format: str
    tool_version: str
    imported: int
    merged_in_file: int
    skipped: int
    warnings: tuple[str, ...]


@dataclass(frozen=True)
class FindingView:
    id: int
    project_id: int
    scan_id: int
    origin: FindingOrigin
    source_tool: str
    rule_id: str
    title: str
    description: str
    remediation: str
    severity: Severity
    confidence: str
    cwe: tuple[str, ...]
    cve: tuple[str, ...]
    location_kind: LocationKind
    location: str
    file_path: str
    line_start: int | None
    package: str
    installed_version: str
    fixed_version: str
    url: str
    method: str
    param: str
    evidence: str
    references: tuple[str, ...]
    dedup_key: str
    occurrences: int


@dataclass(frozen=True)
class FindingGroup:
    dedup_key: str
    severity: Severity
    title: str
    location: str
    tools: tuple[str, ...]
    finding_ids: tuple[int, ...]

    @property
    def size(self) -> int:
        return len(self.finding_ids)


@dataclass(frozen=True)
class ScanView:
    id: int
    tool: str
    tool_version: str
    format: str
    source: str
    filename: str
    finding_count: int
    skipped: int
    imported_by: str
    imported_at: str


@dataclass
class FindingFilter:
    project_id: int
    severities: set[Severity] = field(default_factory=set)
    tools: set[str] = field(default_factory=set)
    kinds: set[LocationKind] = field(default_factory=set)
    text: str = ""
    scan_id: int | None = None


@dataclass(frozen=True)
class FindingStats:
    total: int
    unique: int
    by_severity: dict[Severity, int]
    by_tool: dict[str, int]
    by_kind: dict[LocationKind, int]


def describe_location(f: Finding | FindingView) -> str:
    kind = LocationKind(f.location_kind)
    if kind == LocationKind.DEPENDENCY:
        return f"{f.package}@{f.installed_version}"
    if kind == LocationKind.URL:
        extra = f" [{f.param}]" if f.param else ""
        return f"{f.method + ' ' if f.method else ''}{f.url}{extra}"
    return f"{f.file_path}:{f.line_start}" if f.line_start else f.file_path


class FindingService:
    def __init__(
        self, sessions: sessionmaker[Session], audit: AuditLog, limits: ImportLimits | None = None
    ) -> None:
        self._sessions = sessions
        self._audit = audit
        self._limits = limits or ImportLimits()

    # ------------------------------------------------------------------ importación
    def import_report(
        self,
        *,
        actor: str,
        project_id: int,
        filename: str,
        data: bytes,
        source: str = "upload",
        allow_duplicate: bool = False,
        fallback_tool_version: str = "",
    ) -> ImportResult:
        """Importa un informe.

        ``fallback_tool_version`` solo se usa si el informe no declara la versión de la
        herramienta (Trivy no la incluye); el laboratorio la aporta desde la imagen fijada.
        """
        safe_name = filename.replace("\\", "/").rsplit("/", 1)[-1][:300] or "informe"
        digest = hashlib.sha256(data).hexdigest()
        with self._sessions() as s:
            if s.get(Project, project_id) is None:
                raise ReportImportError("El proyecto no existe")
            if not allow_duplicate and s.scalar(
                select(Scan.id).where(Scan.project_id == project_id, Scan.file_sha256 == digest)
            ):
                raise DuplicateImportError("Este fichero ya se importó en el proyecto")
        try:
            report = detect_and_parse(data, self._limits)
        except ReportImportError as exc:
            self._audit.record(
                actor,
                "findings.import_failed",
                f"project:{project_id}",
                {
                    "project_id": project_id,
                    "filename": safe_name,
                    "sha256": digest,
                    "error": str(exc),
                },
            )
            raise

        ts = now_iso()
        by_fp: dict[str, Finding] = {}
        merged = 0
        with self._sessions.begin() as s:
            scan = Scan(
                project_id=project_id,
                tool=report.tool.value,
                tool_version=report.tool_version or fallback_tool_version[:64],
                format=report.format,
                source=source,
                filename=safe_name,
                file_sha256=digest,
                finding_count=0,
                skipped=report.skipped,
                imported_by=actor,
                imported_at=ts,
            )
            s.add(scan)
            s.flush()
            for nf in report.findings:
                fp = compute_fingerprint(nf)
                if fp in by_fp:
                    by_fp[fp].occurrences += 1
                    merged += 1
                    continue
                row = Finding(
                    project_id=project_id,
                    scan_id=scan.id,
                    origin=FindingOrigin.TOOL.value,
                    created_at=ts,
                    fingerprint=fp,
                    dedup_key=compute_dedup_key(nf),
                    occurrences=1,
                    **nf.model_dump(mode="json", exclude={"tool_name"}),
                    tool_name=nf.tool_name,
                )
                by_fp[fp] = row
                s.add(row)
            scan.finding_count = len(by_fp)
            scan_id = scan.id
        result = ImportResult(
            scan_id=scan_id,
            tool=report.tool.value,
            format=report.format,
            tool_version=report.tool_version or fallback_tool_version[:64],
            imported=len(by_fp),
            merged_in_file=merged,
            skipped=report.skipped,
            warnings=tuple(report.warnings),
        )
        self._audit.record(
            actor,
            "findings.import",
            f"scan:{scan_id}",
            {
                "project_id": project_id,
                "filename": safe_name,
                "sha256": digest,
                "tool": result.tool,
                "format": result.format,
                "imported": result.imported,
                "merged": merged,
                "skipped": result.skipped,
                "source": source,
            },
        )
        return result

    # ------------------------------------------------------------------ consultas
    def _query(self, s: Session, flt: FindingFilter) -> list[Finding]:
        stmt = select(Finding).where(Finding.project_id == flt.project_id)
        if flt.severities:
            stmt = stmt.where(Finding.severity.in_([v.value for v in flt.severities]))
        if flt.tools:
            stmt = stmt.where(Finding.source_tool.in_(sorted(flt.tools)))
        if flt.kinds:
            stmt = stmt.where(Finding.location_kind.in_([k.value for k in flt.kinds]))
        if flt.scan_id is not None:
            stmt = stmt.where(Finding.scan_id == flt.scan_id)
        rows = list(s.scalars(stmt.order_by(Finding.id)))
        if flt.text.strip():
            needle = flt.text.strip().lower()
            rows = [
                r
                for r in rows
                if needle
                in " ".join(
                    [
                        r.title,
                        r.rule_id,
                        r.file_path,
                        r.url,
                        r.package,
                        " ".join(r.cwe),
                        " ".join(r.cve),
                    ]
                ).lower()
            ]
        rows.sort(key=lambda r: (-Severity(r.severity).rank, r.id))
        return rows

    def list_findings(self, flt: FindingFilter) -> list[FindingView]:
        with self._sessions() as s:
            return [_view(r) for r in self._query(s, flt)]

    def list_findings_by_ids(self, ids: set[int]) -> list[FindingView]:
        if not ids:
            return []
        with self._sessions() as s:
            return [_view(r) for r in s.scalars(select(Finding).where(Finding.id.in_(ids)))]

    def get(self, finding_id: int) -> FindingView | None:
        with self._sessions() as s:
            row = s.get(Finding, finding_id)
            return _view(row) if row else None

    def groups(self, flt: FindingFilter) -> list[FindingGroup]:
        with self._sessions() as s:
            rows = self._query(s, flt)
        buckets: dict[str, list[Finding]] = defaultdict(list)
        for r in rows:
            buckets[r.dedup_key].append(r)
        out = []
        for key, members in buckets.items():
            top = max(members, key=lambda r: (Severity(r.severity).rank, -r.id))
            out.append(
                FindingGroup(
                    dedup_key=key,
                    severity=Severity(top.severity),
                    title=top.title,
                    location=describe_location(top),
                    tools=tuple(sorted({m.source_tool for m in members})),
                    finding_ids=tuple(m.id for m in members),
                )
            )
        out.sort(key=lambda g: (-g.severity.rank, -g.size, g.title))
        return out

    def stats(self, project_id: int | None = None) -> FindingStats:
        with self._sessions() as s:
            stmt = select(
                Finding.severity, Finding.source_tool, Finding.location_kind, Finding.dedup_key
            )
            if project_id is not None:
                stmt = stmt.where(Finding.project_id == project_id)
            rows = s.execute(stmt).all()
        sev = Counter(Severity(r[0]) for r in rows)
        return FindingStats(
            total=len(rows),
            unique=len({(r[3]) for r in rows}),
            by_severity={k: sev.get(k, 0) for k in reversed(Severity)},
            by_tool=dict(Counter(r[1] for r in rows).most_common()),
            by_kind=dict(Counter(LocationKind(r[2]) for r in rows)),
        )

    def list_scans(self, project_id: int) -> list[ScanView]:
        with self._sessions() as s:
            rows = s.scalars(
                select(Scan).where(Scan.project_id == project_id).order_by(Scan.id.desc())
            )
            return [
                ScanView(
                    id=r.id,
                    tool=r.tool,
                    tool_version=r.tool_version,
                    format=r.format,
                    source=r.source,
                    filename=r.filename,
                    finding_count=r.finding_count,
                    skipped=r.skipped,
                    imported_by=r.imported_by,
                    imported_at=r.imported_at,
                )
                for r in rows
            ]

    # ------------------------------------------------------------------ exportación
    def export(self, flt: FindingFilter, fmt: str, actor: str, project_name: str = "") -> bytes:
        findings = self.list_findings(flt)
        if fmt == "csv":
            data = _to_csv(findings)
        elif fmt == "json":
            data = json.dumps(
                [_export_dict(f) for f in findings], ensure_ascii=False, indent=2
            ).encode("utf-8")
        elif fmt == "md":
            data = _to_markdown(project_name, findings, self.groups(flt)).encode("utf-8")
        else:
            raise ValueError(f"Formato de exportación no soportado: {fmt}")
        self._audit.record(
            actor,
            "findings.export",
            f"project:{flt.project_id}",
            {"project_id": flt.project_id, "format": fmt, "count": len(findings)},
        )
        return data


# ---------------------------------------------------------------------- utilidades
def _view(r: Finding) -> FindingView:
    return FindingView(
        id=r.id,
        project_id=r.project_id,
        scan_id=r.scan_id,
        origin=FindingOrigin(r.origin),
        source_tool=r.source_tool,
        rule_id=r.rule_id,
        title=r.title,
        description=r.description,
        remediation=r.remediation,
        severity=Severity(r.severity),
        confidence=r.confidence,
        cwe=tuple(r.cwe),
        cve=tuple(r.cve),
        location_kind=LocationKind(r.location_kind),
        location=describe_location(r),
        file_path=r.file_path,
        line_start=r.line_start,
        package=r.package,
        installed_version=r.installed_version,
        fixed_version=r.fixed_version,
        url=r.url,
        method=r.method,
        param=r.param,
        evidence=r.evidence,
        references=tuple(r.references),
        dedup_key=r.dedup_key,
        occurrences=r.occurrences,
    )


def _export_dict(f: FindingView) -> dict[str, Any]:
    d = asdict(f)
    d["origin"] = f.origin.value
    d["severity"] = f.severity.value
    d["location_kind"] = f.location_kind.value
    return d


_CSV_COLUMNS = [
    "id",
    "severity",
    "origin",
    "source_tool",
    "rule_id",
    "title",
    "cwe",
    "cve",
    "location_kind",
    "location",
    "fixed_version",
    "occurrences",
    "dedup_key",
]
_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def csv_safe(value: Any) -> str:
    """Evita la inyección de fórmulas al abrir el CSV en una hoja de cálculo."""
    text = ", ".join(value) if isinstance(value, list | tuple) else str(value)
    return "'" + text if text.startswith(_FORMULA_PREFIXES) else text


def _to_csv(findings: list[FindingView]) -> bytes:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(_CSV_COLUMNS)
    for f in findings:
        d = _export_dict(f)
        writer.writerow([csv_safe(d[c]) for c in _CSV_COLUMNS])
    return buf.getvalue().encode("utf-8-sig")


def md_safe(text: str) -> str:
    """Texto no confiable dentro de una tabla Markdown.

    Sin HTML, saltos ni barras, y sin sintaxis de enlace o imagen: un ``![](http://…)``
    en un título haría que el visor del informe cargase un recurso remoto (una baliza).
    """
    return (
        text.replace("\\", "\\\\")
        .replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace("|", "\\|")
        .replace("[", "\\[")
        .replace("]", "\\]")
        .replace("\n", " ")
        .replace("`", "'")
    )


def _to_markdown(project: str, findings: list[FindingView], groups: list[FindingGroup]) -> str:
    sev = Counter(f.severity for f in findings)
    tools = Counter(f.source_tool for f in findings)
    lines = [
        f"# Informe de hallazgos · {md_safe(project)}",
        "",
        f"Generado por Security Lab el {now_iso()} UTC. Origen de todos los hallazgos: "
        "herramientas convencionales (sin IA).",
        "",
        "## Resumen",
        "",
        f"- Hallazgos: **{len(findings)}** · problemas únicos tras deduplicar: **{len(groups)}**",
        "- Por severidad: " + ", ".join(f"{s.value} {sev.get(s, 0)}" for s in reversed(Severity)),
        "- Por herramienta: " + ", ".join(f"{t} {n}" for t, n in tools.most_common()),
        "",
        "## Problemas únicos (por severidad)",
        "",
        "| Severidad | Título | Ubicación | Herramientas | Hallazgos |",
        "|---|---|---|---|---|",
    ]
    for g in groups:
        lines.append(
            f"| {g.severity.value} | {md_safe(g.title)} | {md_safe(g.location)} | "
            f"{', '.join(g.tools)} | {g.size} |"
        )
    lines += [
        "",
        "> El contenido de este informe procede de herramientas externas y se trata "
        "como dato no confiable.",
        "",
    ]
    return "\n".join(lines)
