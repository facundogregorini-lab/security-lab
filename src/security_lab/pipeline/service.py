"""Pipeline de IA.

Reglas que aplica este módulo (ver ARQUITECTURA.md §3.1 y §6.2):

* La IA nunca modifica hallazgos ni el alcance. Todo lo que produce se guarda como
  *sugerencia* inmutable, enlazada a la ejecución y a la llamada al modelo.
* Solo una persona puede aceptar o rechazar una sugerencia (``ActorKind.HUMAN``); la
  base de datos impide cambiar el contenido de una sugerencia o decidirla dos veces.
* Al aceptar un hallazgo propuesto se crea un hallazgo de origen ``ai``. Su atribución
  se calcula al proponerlo: en ``tools_plus_ai`` un hallazgo que coincide con uno de
  herramienta es ``duplicate_of_tool`` y no cuenta como detección del modelo.
* Las referencias que da el modelo se limitan al lote enviado (``H1``…, ficheros del
  lote, líneas existentes). Lo demás se descarta y se cuenta.
* Si el modelo no da una respuesta válida, cada hallazgo afectado queda en
  ``needs_human``, que cuenta como intervención humana.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from typing import Any

from sqlalchemy import Select, select
from sqlalchemy.orm import Session, sessionmaker

from security_lab.db.models import AIRun, AISuggestion, Finding, Project, Scan
from security_lab.domain.ai import (
    AITask,
    Attribution,
    RunStatus,
    SuggestionKind,
    SuggestionStatus,
    base_priority,
)
from security_lab.domain.enums import ExperimentMode, FindingOrigin
from security_lab.domain.finding import LocationKind, NormalizedFinding, Severity, SourceTool
from security_lab.domain.fingerprint import compute_dedup_key, compute_fingerprint
from security_lab.domain.scope import ActorKind
from security_lab.llm.core import ModelConfigView, PolicyError
from security_lab.llm.gateway import LLMGateway, LLMResult, PromptSpec, UntrustedPart
from security_lab.pipeline.prompts import load_prompt
from security_lab.pipeline.schemas import CodeFindingOut, CodeReviewOutput, TriageOutput
from security_lab.policies.audit import AuditLog
from security_lab.policies.readonly_fs import ReadOnlySourceReader, SourceFile, SourceSnapshot
from security_lab.services._time import now_iso
from security_lab.services.models import ModelService

DEFAULT_TRIAGE_BATCH = 12
DEFAULT_CODE_BUDGET = 40_000  # caracteres de código por llamada
CHUNK_LINES = 400


class PipelineError(RuntimeError):
    """La ejecución no puede comenzar (modelo, modalidad o ruta no válidos)."""


@dataclass(frozen=True)
class CostEstimate:
    """Estimación previa a una ejecución (ver :meth:`AIPipeline.estimate`)."""

    calls: int
    tokens_in: int
    tokens_out_max: int
    cost_usd_max: float
    priced: bool  # False: el modelo no tiene precios configurados (coste desconocido o 0)


# Caracteres que añaden a cada llamada las instrucciones y los delimitadores de contenido.
_CALL_OVERHEAD = 600


@dataclass(frozen=True)
class RunView:
    id: int
    project_id: int
    mode: ExperimentMode
    tasks: tuple[str, ...]
    model_config_id: int
    model_name: str
    status: RunStatus
    code_root: str
    code_files: int
    code_tree_sha256: str
    calls: int
    failed_calls: int
    tokens_in: int
    tokens_out: int
    cost_usd: float
    latency_ms: int
    secrets_redacted: int
    suggestions: int
    discarded: int
    error: str
    created_by: str
    started_at: str
    finished_at: str
    models_reported: tuple[str, ...] = ()
    prompts: tuple[dict[str, str], ...] = ()
    model_snapshot: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class SuggestionView:
    id: int
    run_id: int
    project_id: int
    kind: SuggestionKind
    finding_id: int | None
    llm_call_id: int | None
    payload: dict[str, Any]
    attribution: Attribution
    matched_finding_id: int | None
    status: SuggestionStatus
    created_finding_id: int | None
    reviewed_by: str
    reviewed_at: str
    review_note: str
    created_at: str


@dataclass
class _Totals:
    calls: int = 0
    failed: int = 0
    tokens_in: int = 0
    tokens_out: int = 0
    cost: float = 0.0
    latency: int = 0
    secrets: int = 0
    suggestions: int = 0
    discarded: int = 0
    errors: list[str] = field(default_factory=list)
    models: set[str] = field(default_factory=set)

    def add(self, r: LLMResult[Any]) -> None:
        self.calls += 1
        if r.model_reported:
            self.models.add(r.model_reported[:100])
        self.failed += 0 if r.ok else 1
        self.tokens_in += r.tokens_in
        self.tokens_out += r.tokens_out
        self.cost += r.cost_usd
        self.latency += r.latency_ms
        self.secrets += r.secrets_redacted
        if r.error:
            self.errors.append(r.error)


@dataclass(frozen=True)
class _RunOpts:
    scan_ids: frozenset[int] | None = None
    use_cache: bool = True


def _tool_findings(project_id: int, opts: _RunOpts) -> Select[Finding]:
    stmt = select(Finding).where(
        Finding.project_id == project_id, Finding.origin == FindingOrigin.TOOL.value
    )
    if opts.scan_ids is not None:
        stmt = stmt.where(Finding.scan_id.in_(opts.scan_ids))
    return stmt


def _run_view(r: AIRun) -> RunView:
    return RunView(
        id=r.id,
        project_id=r.project_id,
        mode=ExperimentMode(r.mode),
        tasks=tuple(r.tasks),
        model_config_id=r.model_config_id,
        model_name=str(r.model_snapshot.get("name", "")),
        status=RunStatus(r.status),
        code_root=r.code_root,
        code_files=r.code_files,
        code_tree_sha256=r.code_tree_sha256,
        calls=r.calls,
        failed_calls=r.failed_calls,
        tokens_in=r.tokens_in,
        tokens_out=r.tokens_out,
        cost_usd=r.cost_usd,
        latency_ms=r.latency_ms,
        secrets_redacted=r.secrets_redacted,
        suggestions=r.suggestions,
        discarded=r.discarded,
        error=r.error,
        created_by=r.created_by,
        started_at=r.started_at,
        finished_at=r.finished_at,
        models_reported=tuple(r.models_reported or ()),
        prompts=tuple(r.prompts),
        model_snapshot=dict(r.model_snapshot),
    )


def _sug_view(s: AISuggestion) -> SuggestionView:
    return SuggestionView(
        id=s.id,
        run_id=s.run_id,
        project_id=s.project_id,
        kind=SuggestionKind(s.kind),
        finding_id=s.finding_id,
        llm_call_id=s.llm_call_id,
        payload=dict(s.payload),
        attribution=Attribution(s.attribution),
        matched_finding_id=s.matched_finding_id,
        status=SuggestionStatus(s.status),
        created_finding_id=s.created_finding_id,
        reviewed_by=s.reviewed_by,
        reviewed_at=s.reviewed_at,
        review_note=s.review_note,
        created_at=s.created_at,
    )


def _model_snapshot(m: ModelConfigView) -> dict[str, Any]:
    return {
        "name": m.name,
        "provider_kind": m.provider_kind.value,
        "endpoint_host": m.endpoint_host,
        "trust": m.trust.value,
        "weights": m.weights.value,
        "model_name": m.model_name,
        "params": m.params.model_dump(mode="json"),
        "price_in_per_mtok": m.price_in_per_mtok,
        "price_out_per_mtok": m.price_out_per_mtok,
    }


def number_lines(text: str, start: int = 1) -> str:
    return "\n".join(f"{i:>5}| {line}" for i, line in enumerate(text.splitlines(), start))


def _normalize_ref_path(path: str) -> str:
    path = path.strip().replace("\\", "/")
    while path.startswith("./"):
        path = path[2:]
    return path.lstrip("/")


_SLUG_RE = re.compile(r"[^a-z0-9]+")


class AIPipeline:
    def __init__(
        self,
        sessions: sessionmaker[Session],
        audit: AuditLog,
        gateway: LLMGateway,
        models: ModelService,
        reader: ReadOnlySourceReader,
        *,
        triage_batch: int = DEFAULT_TRIAGE_BATCH,
        code_budget: int = DEFAULT_CODE_BUDGET,
    ) -> None:
        self._sessions = sessions
        self._audit = audit
        self._gateway = gateway
        self._models = models
        self._reader = reader
        self._triage_batch = triage_batch
        self._code_budget = code_budget

    def _plan(
        self, project_id: int, model_id: int, mode: ExperimentMode, code_root: str | None
    ) -> tuple[ModelConfigView, list[AITask]]:
        """Valida la petición y decide qué tareas se ejecutan (común a run y estimate)."""
        model = self._models.get(model_id)
        if model is None:
            raise PipelineError("El modelo no existe")
        if not model.enabled:
            raise PipelineError(f"El modelo '{model.name}' está desactivado")
        if mode == ExperimentMode.TOOLS_ONLY:
            raise PipelineError("La modalidad 'solo herramientas' no usa IA")
        if mode == ExperimentMode.AI_CODE_REVIEW and not code_root:
            raise PipelineError("La revisión de código necesita una ruta autorizada")
        with self._sessions() as s:
            if s.get(Project, project_id) is None:
                raise PipelineError("El proyecto no existe")
        tasks: list[AITask] = []
        if mode == ExperimentMode.TOOLS_PLUS_AI:
            tasks.append(AITask.TRIAGE)
        if code_root:
            tasks.append(AITask.CODE_REVIEW)
            if not model.allow_source_code:
                raise PipelineError(
                    f"El modelo '{model.name}' no tiene permitido recibir código fuente"
                )
        return model, tasks

    def estimate(
        self,
        *,
        actor: str,
        project_id: int,
        model_id: int,
        mode: ExperimentMode,
        code_root: str | None = None,
        scan_ids: frozenset[int] | None = None,
    ) -> CostEstimate:
        """Estima llamadas, tokens y coste de :meth:`run` sin llamar al modelo.

        Usa los mismos lotes que la ejecución real y aproxima los tokens de entrada como
        caracteres / 4 más el prompt de sistema. El coste es una **cota superior**: supone
        que cada respuesta usa todo ``max_output_tokens``. No cuenta reintentos ni caché.
        """
        model, tasks = self._plan(project_id, model_id, mode, code_root)
        opts = _RunOpts(scan_ids, True)
        calls = 0
        chars = 0
        if AITask.TRIAGE in tasks:
            system = len(load_prompt(AITask.TRIAGE).system)
            with self._sessions() as s:
                rows = list(s.scalars(_tool_findings(project_id, opts)))
                lines = [
                    len(json.dumps(self._finding_for_model("H0", f, model), ensure_ascii=False))
                    for f in rows
                ]
            for start in range(0, len(lines), self._triage_batch):
                calls += 1
                chars += system + sum(lines[start : start + self._triage_batch]) + _CALL_OVERHEAD
        if AITask.CODE_REVIEW in tasks and code_root:
            system = len(load_prompt(AITask.CODE_REVIEW).system)
            snapshot = self._reader.collect(project_id, code_root, actor)
            for batch in self._code_batches(snapshot):
                calls += 1
                # Cada línea numerada añade unos 8 caracteres ("  123 | ").
                text = sum(len(t) + 8 * (t.count("\n") + 1) for _, _, t in batch)
                chars += system + text + _CALL_OVERHEAD
        tokens_in = chars // 4
        tokens_out = calls * model.params.max_output_tokens
        cost = (
            tokens_in * model.price_in_per_mtok + tokens_out * model.price_out_per_mtok
        ) / 1_000_000
        return CostEstimate(
            calls=calls,
            tokens_in=tokens_in,
            tokens_out_max=tokens_out,
            cost_usd_max=round(cost, 6),
            priced=bool(model.price_in_per_mtok or model.price_out_per_mtok),
        )

    # ================================================================== ejecución
    def run(
        self,
        *,
        actor: str,
        project_id: int,
        model_id: int,
        mode: ExperimentMode,
        code_root: str | None = None,
        scan_ids: frozenset[int] | None = None,
        use_cache: bool = True,
    ) -> RunView:
        """Ejecuta las tareas de IA de ``mode``.

        ``scan_ids`` limita los hallazgos de herramientas a un conjunto congelado (los
        experimentos lo usan); ``use_cache=False`` fuerza llamadas nuevas al modelo para
        medir la variación entre repeticiones.
        """
        opts = _RunOpts(scan_ids, use_cache)
        model, tasks = self._plan(project_id, model_id, mode, code_root)
        prompts = {t: load_prompt(t) for t in tasks}

        # Se lee el código antes de crear la ejecución: una ruta no autorizada no cuenta
        # como ejecución (y la denegación queda auditada por ScopeGuard).
        snapshot: SourceSnapshot | None = None
        if code_root:
            snapshot = self._reader.collect(project_id, code_root, actor)

        with self._sessions.begin() as s:
            run = AIRun(
                project_id=project_id,
                mode=mode.value,
                tasks=[t.value for t in tasks],
                model_config_id=model.id,
                model_snapshot=_model_snapshot(model),
                prompts=[
                    {"id": p.prompt_id, "version": p.version, "sha256": p.sha256}
                    for p in prompts.values()
                ],
                code_root=snapshot.root if snapshot else "",
                code_tree_sha256=snapshot.tree_sha256 if snapshot else "",
                code_files=len(snapshot.files) if snapshot else 0,
                status=RunStatus.RUNNING.value,
                created_by=actor[:100],
                started_at=now_iso(),
            )
            s.add(run)
            s.flush()
            run_id = run.id
        self._audit.record(
            actor,
            "ai.run_start",
            target=f"ai_run:{run_id}",
            details={
                "project_id": project_id,
                "mode": mode.value,
                "model": model.name,
                "tasks": [t.value for t in tasks],
                "code_files": len(snapshot.files) if snapshot else 0,
                "skipped_files": len(snapshot.skipped) if snapshot else 0,
            },
        )

        totals = _Totals()
        status = RunStatus.COMPLETED
        try:
            if AITask.TRIAGE in prompts:
                self._triage(actor, run_id, project_id, model, prompts[AITask.TRIAGE], opts, totals)
            if snapshot is not None:
                self._code_review(
                    actor,
                    run_id,
                    project_id,
                    model,
                    prompts[AITask.CODE_REVIEW],
                    snapshot,
                    mode,
                    opts,
                    totals,
                )
        except PolicyError as exc:
            status = RunStatus.FAILED
            totals.errors.insert(0, str(exc))

        with self._sessions.begin() as s:
            run = s.get_one(AIRun, run_id)
            run.status = status.value
            run.calls = totals.calls
            run.failed_calls = totals.failed
            run.tokens_in = totals.tokens_in
            run.tokens_out = totals.tokens_out
            run.cost_usd = round(totals.cost, 8)
            run.latency_ms = totals.latency
            run.secrets_redacted = totals.secrets
            run.suggestions = totals.suggestions
            run.discarded = totals.discarded
            run.error = "; ".join(dict.fromkeys(totals.errors))[:2000]
            run.models_reported = sorted(totals.models)
            run.finished_at = now_iso()
            view = _run_view(run)
        self._audit.record(
            actor,
            "ai.run_finish",
            target=f"ai_run:{run_id}",
            details={
                "status": view.status.value,
                "calls": view.calls,
                "failed_calls": view.failed_calls,
                "suggestions": view.suggestions,
                "discarded": view.discarded,
                "cost_usd": view.cost_usd,
            },
        )
        return view

    # ------------------------------------------------------------------ triaje
    def _triage(
        self,
        actor: str,
        run_id: int,
        project_id: int,
        model: ModelConfigView,
        prompt: PromptSpec,
        opts: _RunOpts,
        totals: _Totals,
    ) -> None:
        with self._sessions() as s:
            rows = list(s.scalars(_tool_findings(project_id, opts)))
            for r in rows:
                s.expunge(r)
        rows.sort(key=lambda r: (-Severity(r.severity).rank, r.id))
        for start in range(0, len(rows), self._triage_batch):
            batch = rows[start : start + self._triage_batch]
            refs = {f"H{i + 1}": f for i, f in enumerate(batch)}
            lines = [
                json.dumps(self._finding_for_model(ref, f, model), ensure_ascii=False)
                for ref, f in refs.items()
            ]
            result = self._gateway.complete_structured(
                actor=actor,
                config=model,
                task="triage",
                prompt=prompt,
                instructions=(
                    f"Clasifica los {len(refs)} hallazgos del bloque (referencias "
                    f"{', '.join(refs)}). Cada línea es un objeto JSON con un hallazgo."
                ),
                schema=TriageOutput,
                use_cache=opts.use_cache,
                parts=[UntrustedPart("hallazgos", "\n".join(lines))],
            )
            totals.add(result)
            self._store_triage(run_id, project_id, refs, result, totals)

    @staticmethod
    def _finding_for_model(ref: str, f: Finding, model: ModelConfigView) -> dict[str, Any]:
        location = f.file_path or f.url or f.package
        if f.line_start:
            location = f"{location}:{f.line_start}"
        data: dict[str, Any] = {
            "ref": ref,
            "herramienta": f.source_tool,
            "regla": f.rule_id[:200],
            "titulo": f.title,
            "severidad": f.severity,
            "prioridad_base": base_priority(f.severity),
            "tipo": f.location_kind,
            "ubicacion": location[:300],
            "cwe": list(f.cwe),
            "cve": list(f.cve),
            "descripcion": f.description[:1500],
            "remediacion_herramienta": f.remediation[:800],
        }
        if f.package:
            data["paquete"] = f"{f.package} {f.installed_version} → {f.fixed_version}".strip()
        if f.url:
            data["peticion"] = f"{f.method} {f.url} {f.param}".strip()
        # La evidencia de herramientas de código es código: solo a modelos autorizados.
        if f.evidence and (model.allow_source_code or f.location_kind != LocationKind.CODE.value):
            data["evidencia"] = f.evidence[:500]
        return data

    def _store_triage(
        self,
        run_id: int,
        project_id: int,
        refs: dict[str, Finding],
        result: LLMResult[TriageOutput],
        totals: _Totals,
    ) -> None:
        now = now_iso()
        rows: list[AISuggestion] = []
        answered: set[str] = set()
        if result.output is not None:
            for item in result.output.items:
                finding = refs.get(item.ref)
                if finding is None or item.ref in answered:
                    totals.discarded += 1
                    continue
                answered.add(item.ref)
                base = base_priority(finding.severity)
                priority = min(max(item.priority, base - 1), base + 1)
                same = sorted(
                    {refs[r].id for r in item.same_issue_as if r in refs and r != item.ref}
                )
                totals.discarded += sum(1 for r in item.same_issue_as if r not in refs)
                rows.append(
                    AISuggestion(
                        run_id=run_id,
                        project_id=project_id,
                        kind=SuggestionKind.TRIAGE.value,
                        finding_id=finding.id,
                        llm_call_id=result.call_id,
                        payload={
                            "verdict": item.verdict,
                            "severity": item.severity,
                            "tool_severity": finding.severity,
                            "priority": priority,
                            "base_priority": base,
                            "priority_clamped": priority != item.priority,
                            "cwe": item.cwe,
                            "rationale": item.rationale,
                            "remediation": item.remediation,
                            "same_issue_as": same,
                        },
                        attribution=Attribution.NOT_APPLICABLE.value,
                        status=SuggestionStatus.PENDING.value,
                        created_at=now,
                    )
                )
        error = result.error or "El modelo no respondió sobre este hallazgo"
        for ref, finding in refs.items():
            if ref not in answered:
                rows.append(
                    AISuggestion(
                        run_id=run_id,
                        project_id=project_id,
                        kind=SuggestionKind.TRIAGE.value,
                        finding_id=finding.id,
                        llm_call_id=result.call_id,
                        payload={"error": error},
                        attribution=Attribution.NOT_APPLICABLE.value,
                        status=SuggestionStatus.NEEDS_HUMAN.value,
                        created_at=now,
                    )
                )
        with self._sessions.begin() as s:
            s.add_all(rows)
        totals.suggestions += len(rows)

    # ------------------------------------------------------------------ revisión de código
    def _code_review(
        self,
        actor: str,
        run_id: int,
        project_id: int,
        model: ModelConfigView,
        prompt: PromptSpec,
        snapshot: SourceSnapshot,
        mode: ExperimentMode,
        opts: _RunOpts,
        totals: _Totals,
    ) -> None:
        with self._sessions() as s:
            tool_findings = [
                (f.id, f.dedup_key, f.file_path, f.line_start, f.title, list(f.cwe))
                for f in s.scalars(_tool_findings(project_id, opts))
            ]
        tool_keys = {key: fid for fid, key, *_ in tool_findings}
        seen_keys: set[str] = set()

        for batch in self._code_batches(snapshot):
            files = {f.path: f for f, _, _ in batch}
            ranges: dict[str, list[tuple[int, int]]] = {}
            for f, rng, _ in batch:
                ranges.setdefault(f.path, []).append(rng)
            parts = [
                UntrustedPart(
                    label="codigo",
                    content=f"Fichero: {f.path} (líneas {a}–{b})\n{number_lines(text, a)}",
                    is_source_code=True,
                )
                for f, (a, b), text in batch
            ]
            if mode == ExperimentMode.TOOLS_PLUS_AI:
                known = [
                    f"- {path}:{line or '?'} · {title} · {', '.join(cwe) or 'sin CWE'}"
                    for _, _, path, line, title, cwe in tool_findings
                    if _normalize_ref_path(path) in files
                ]
                if known:
                    parts.append(
                        UntrustedPart(
                            "resultados-herramientas",
                            "Ya detectado por herramientas en estos ficheros:\n" + "\n".join(known),
                        )
                    )
            result = self._gateway.complete_structured(
                actor=actor,
                config=model,
                task="code_review",
                prompt=prompt,
                instructions=(
                    "Revisa estos ficheros y devuelve las vulnerabilidades encontradas: "
                    + ", ".join(sorted(files))
                ),
                schema=CodeReviewOutput,
                use_cache=opts.use_cache,
                parts=parts,
            )
            totals.add(result)
            if result.output is None:
                continue
            rows = []
            for out in result.output.findings:
                row = self._code_suggestion(
                    run_id,
                    project_id,
                    result.call_id,
                    out,
                    files,
                    ranges,
                    mode,
                    tool_keys,
                    seen_keys,
                )
                if row is None:
                    totals.discarded += 1
                else:
                    rows.append(row)
            with self._sessions.begin() as s:
                s.add_all(rows)
            totals.suggestions += len(rows)

    def _code_batches(
        self, snapshot: SourceSnapshot
    ) -> list[list[tuple[SourceFile, tuple[int, int], str]]]:
        chunks: list[tuple[SourceFile, tuple[int, int], str]] = []
        for f in snapshot.files:
            lines = f.content.splitlines()
            for i in range(0, max(len(lines), 1), CHUNK_LINES):
                part = lines[i : i + CHUNK_LINES]
                chunks.append((f, (i + 1, i + len(part)), "\n".join(part)))
        batches: list[list[tuple[SourceFile, tuple[int, int], str]]] = []
        current: list[tuple[SourceFile, tuple[int, int], str]] = []
        size = 0
        for chunk in chunks:
            n = len(chunk[2])
            if current and size + n > self._code_budget:
                batches.append(current)
                current, size = [], 0
            current.append(chunk)
            size += n
        if current:
            batches.append(current)
        return batches

    @staticmethod
    def _code_suggestion(
        run_id: int,
        project_id: int,
        call_id: int,
        out: CodeFindingOut,
        files: dict[str, SourceFile],
        ranges: dict[str, list[tuple[int, int]]],
        mode: ExperimentMode,
        tool_keys: dict[str, int],
        seen_keys: set[str],
    ) -> AISuggestion | None:
        path = _normalize_ref_path(out.file)
        source = files.get(path)
        if source is None:
            return None  # fichero que no estaba en el lote: inventado o fuera de alcance
        if not any(a <= out.line_start <= b for a, b in ranges.get(path, [])):
            return None  # línea que no se envió en este lote
        line_end = out.line_end if out.line_end and out.line_end >= out.line_start else None
        if line_end is not None:
            line_end = min(line_end, source.line_count)
        slug = _SLUG_RE.sub("-", out.title.lower()).strip("-")[:60] or "hallazgo"
        nf = NormalizedFinding(
            source_tool=SourceTool.AI,
            rule_id=f"ai:{out.cwe or slug}",
            title=out.title,
            description=out.description,
            remediation=out.remediation,
            severity=Severity(out.severity),
            cwe=[out.cwe] if out.cwe else [],
            location_kind=LocationKind.CODE,
            file_path=path,
            line_start=out.line_start,
            line_end=line_end,
            evidence=out.evidence,
        )
        key = compute_dedup_key(nf)
        if key in seen_keys:
            return None  # el mismo problema ya propuesto en esta ejecución
        seen_keys.add(key)
        matched = tool_keys.get(key)
        if matched is None:
            attribution = Attribution.CREDITED
        elif mode == ExperimentMode.TOOLS_PLUS_AI:
            attribution = Attribution.DUPLICATE_OF_TOOL
        else:
            attribution = Attribution.OVERLAP_TOOL
        return AISuggestion(
            run_id=run_id,
            project_id=project_id,
            kind=SuggestionKind.NEW_FINDING.value,
            finding_id=None,
            llm_call_id=call_id,
            payload={
                "finding": nf.model_dump(mode="json"),
                "dedup_key": key,
                "fingerprint": compute_fingerprint(nf),
            },
            attribution=attribution.value,
            matched_finding_id=matched,
            status=SuggestionStatus.PENDING.value,
            created_at=now_iso(),
        )

    # ================================================================== consultas
    def list_runs(self, project_id: int, limit: int = 100) -> list[RunView]:
        with self._sessions() as s:
            stmt = (
                select(AIRun)
                .where(AIRun.project_id == project_id)
                .order_by(AIRun.id.desc())
                .limit(limit)
            )
            return [_run_view(r) for r in s.scalars(stmt)]

    def get_run(self, run_id: int) -> RunView | None:
        with self._sessions() as s:
            r = s.get(AIRun, run_id)
            return _run_view(r) if r else None

    def list_suggestions(
        self,
        project_id: int,
        *,
        statuses: set[SuggestionStatus] | None = None,
        run_id: int | None = None,
        finding_id: int | None = None,
    ) -> list[SuggestionView]:
        with self._sessions() as s:
            stmt = select(AISuggestion).where(AISuggestion.project_id == project_id)
            if statuses:
                stmt = stmt.where(AISuggestion.status.in_([v.value for v in statuses]))
            if run_id is not None:
                stmt = stmt.where(AISuggestion.run_id == run_id)
            if finding_id is not None:
                stmt = stmt.where(AISuggestion.finding_id == finding_id)
            return [_sug_view(r) for r in s.scalars(stmt.order_by(AISuggestion.id))]

    def count_open(self, project_id: int | None = None) -> int:
        with self._sessions() as s:
            stmt = select(AISuggestion.id).where(
                AISuggestion.status.in_(
                    [SuggestionStatus.PENDING.value, SuggestionStatus.NEEDS_HUMAN.value]
                )
            )
            if project_id is not None:
                stmt = stmt.where(AISuggestion.project_id == project_id)
            return len(list(s.scalars(stmt)))

    # ================================================================== revisión humana
    def review(
        self,
        *,
        actor: str,
        actor_kind: ActorKind,
        suggestion_id: int,
        accept: bool,
        note: str = "",
    ) -> SuggestionView:
        if actor_kind != ActorKind.HUMAN:
            raise PermissionError("Solo una persona puede revisar sugerencias de la IA")
        now = now_iso()
        with self._sessions.begin() as s:
            sug = s.get(AISuggestion, suggestion_id)
            if sug is None:
                raise PipelineError("La sugerencia no existe")
            if sug.status not in (
                SuggestionStatus.PENDING.value,
                SuggestionStatus.NEEDS_HUMAN.value,
            ):
                raise PipelineError("La sugerencia ya fue revisada")
            if accept and sug.status == SuggestionStatus.NEEDS_HUMAN.value:
                raise PipelineError("No hay propuesta que aceptar: revisa el hallazgo a mano")
            created: int | None = None
            if accept and sug.kind == SuggestionKind.NEW_FINDING.value:
                created = self._create_ai_finding(s, sug, actor, now)
            sug.status = (SuggestionStatus.ACCEPTED if accept else SuggestionStatus.REJECTED).value
            sug.reviewed_by = actor[:100]
            sug.reviewed_at = now
            sug.review_note = note.strip()[:2000]
            sug.created_finding_id = created
            s.flush()
            view = _sug_view(sug)
        self._audit.record(
            actor,
            "ai.review",
            target=f"ai_suggestion:{suggestion_id}",
            details={
                "decision": view.status.value,
                "kind": view.kind.value,
                "finding_id": view.finding_id,
                "created_finding_id": created,
                "attribution": view.attribution.value,
            },
        )
        return view

    @staticmethod
    def _create_ai_finding(s: Session, sug: AISuggestion, actor: str, now: str) -> int:
        nf = NormalizedFinding.model_validate(sug.payload["finding"])
        run = s.get_one(AIRun, sug.run_id)
        digest = hashlib.sha256(f"ai-run:{run.id}".encode()).hexdigest()
        scan = s.scalar(
            select(Scan).where(Scan.project_id == sug.project_id, Scan.file_sha256 == digest)
        )
        if scan is None:
            scan = Scan(
                project_id=sug.project_id,
                tool=SourceTool.AI.value,
                tool_version=str(run.model_snapshot.get("model_name", ""))[:50],
                format="ai_run",
                source="ai",
                filename=f"ejecución IA {run.id} · {run.model_snapshot.get('name', '')}"[:300],
                file_sha256=digest,
                finding_count=0,
                skipped=0,
                imported_by=actor[:100],
                imported_at=now,
            )
            s.add(scan)
            s.flush()
        fingerprint = compute_fingerprint(nf)
        existing = s.scalar(
            select(Finding).where(Finding.scan_id == scan.id, Finding.fingerprint == fingerprint)
        )
        if existing is not None:
            return existing.id
        row = Finding(
            project_id=sug.project_id,
            scan_id=scan.id,
            origin=FindingOrigin.AI.value,
            created_at=now,
            fingerprint=fingerprint,
            dedup_key=compute_dedup_key(nf),
            occurrences=1,
            **nf.model_dump(mode="json", exclude={"tool_name"}),
            tool_name=str(run.model_snapshot.get("name", ""))[:60],
        )
        s.add(row)
        scan.finding_count += 1
        s.flush()
        return row.id
