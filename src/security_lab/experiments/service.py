"""Experimentos: condiciones congeladas, ejecuciones repetibles, métricas y comparación.

* Un experimento fija sus condiciones al crearse (modalidad, modelo, conjunto de
  informes, ruta de código y verdad de referencia) y la base de datos impide cambiarlas.
* Cada repetición crea una ejecución con su manifiesto de reproducibilidad. Las
  repeticiones no usan la caché de respuestas: miden la variación real del modelo.
* La verdad de referencia nunca se envía al modelo; solo se usa después para medir.
* Las métricas se calculan al terminar y quedan congeladas. La valoración humana de las
  recomendaciones se añade aparte, solo por una persona.
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
import statistics
import time
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

from pydantic import ValidationError
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, sessionmaker

from security_lab.db.models import (
    AIRun,
    AISuggestion,
    Experiment,
    ExperimentRun,
    Finding,
    GroundTruthRow,
    ModelConfig,
    Project,
    RunRating,
    Scan,
)
from security_lab.domain.ai import SuggestionKind, SuggestionStatus
from security_lab.domain.enums import ExperimentMode, FindingOrigin, ProviderKind, ProviderTrust
from security_lab.domain.ground_truth import GroundTruth, Observed
from security_lab.domain.reproducibility import (
    CodeRef,
    Conditions,
    InferenceParams,
    ModelSpec,
    PromptRef,
    Results,
    RunManifest,
    ToolVersion,
)
from security_lab.domain.scope import ActorKind
from security_lab.experiments.metrics import (
    AIProposal,
    Observations,
    RunMetrics,
    ToolObservation,
    TriageVerdict,
    compute,
)
from security_lab.lab.runner import LabRunner
from security_lab.pipeline.service import AIPipeline, CostEstimate, PipelineError
from security_lab.policies.audit import AuditLog
from security_lab.policies.readonly_fs import ReadOnlySourceReader, SourceAccessError
from security_lab.services._time import now_iso
from security_lab.services.findings import csv_safe
from security_lab.services.models import ModelService

MAX_REPETITIONS = 10


class ExperimentError(ValueError):
    pass


@dataclass(frozen=True)
class GroundTruthView:
    id: int
    project_id: int
    name: str
    version: str
    sha256: str
    vuln_count: int
    source: str
    created_by: str
    created_at: str


@dataclass(frozen=True)
class ExperimentView:
    id: int
    project_id: int
    name: str
    description: str
    mode: ExperimentMode
    model_config_id: int | None
    model_name: str
    code_root: str
    scan_ids: tuple[int, ...]
    dataset_sha256: str
    ground_truth_id: int
    created_by: str
    created_at: str


@dataclass(frozen=True)
class ExperimentRunView:
    id: int
    experiment_id: int
    repetition: int
    status: str
    ai_run_id: int | None
    equivalence_key: str
    manifest: dict[str, Any]
    metrics: RunMetrics | None
    error: str
    created_by: str
    started_at: str
    finished_at: str
    rating: float | None  # media de las valoraciones humanas (1–5)
    ratings: int

    @property
    def wall_time_s(self) -> float:
        return float(self.manifest.get("results", {}).get("wall_time_s", 0.0))

    @property
    def tools_time_s(self) -> float:
        return float(self.manifest.get("results", {}).get("tools_time_s", 0.0))

    @property
    def cost_usd(self) -> float:
        return float(self.manifest.get("results", {}).get("cost_usd", 0.0))

    @property
    def tokens(self) -> int:
        r = self.manifest.get("results", {})
        return int(r.get("tokens_in", 0)) + int(r.get("tokens_out", 0))


@dataclass(frozen=True)
class Stat:
    mean: float | None
    stdev: float | None
    n: int

    def fmt(self, digits: int = 2, pct: bool = False) -> str:
        if self.mean is None:
            return "—"
        k = 100 if pct else 1
        out = f"{self.mean * k:.{digits}f}{'%' if pct else ''}"
        if self.stdev:
            out += f" ± {self.stdev * k:.{digits}f}"
        return out


@dataclass(frozen=True)
class ComparisonRow:
    experiment: ExperimentView
    runs: int
    keys: int  # claves de equivalencia distintas (1 = condiciones idénticas)
    recall: Stat
    precision: Stat
    false_positives: Stat
    model_credited: Stat
    triage_accuracy: Stat
    tp_dismissed: Stat
    cwe_agreement: Stat
    human_interventions: Stat
    rating: Stat
    wall_time_s: Stat
    tools_time_s: Stat
    cost_usd: Stat
    tokens: Stat


def _stat(values: list[float | None]) -> Stat:
    vals = [v for v in values if v is not None]
    if not vals:
        return Stat(None, None, 0)
    return Stat(
        statistics.fmean(vals), statistics.stdev(vals) if len(vals) > 1 else None, len(vals)
    )


def _gt_view(r: GroundTruthRow) -> GroundTruthView:
    return GroundTruthView(
        id=r.id,
        project_id=r.project_id,
        name=r.name,
        version=r.version,
        sha256=r.sha256,
        vuln_count=r.vuln_count,
        source=r.source,
        created_by=r.created_by,
        created_at=r.created_at,
    )


def _finding_obs(f: Finding) -> Observed:
    return Observed(
        kind=f.location_kind,  # type: ignore[arg-type]
        file=f.file_path,
        line_start=f.line_start,
        line_end=f.line_end,
        cwe=tuple(f.cwe),
        package=f.package,
        version=f.installed_version,
        url=f.url,
        method=f.method,
        param=f.param,
    )


def _payload_obs(nf: dict[str, Any]) -> Observed:
    return Observed(
        kind=nf.get("location_kind", "code"),
        file=str(nf.get("file_path", "")),
        line_start=nf.get("line_start"),
        line_end=nf.get("line_end"),
        cwe=tuple(nf.get("cwe") or ()),
    )


class ExperimentService:
    def __init__(
        self,
        sessions: sessionmaker[Session],
        audit: AuditLog,
        ai: AIPipeline,
        models: ModelService,
        reader: ReadOnlySourceReader,
        lab: LabRunner | None = None,
    ) -> None:
        self._lab = lab
        self._sessions = sessions
        self._audit = audit
        self._ai = ai
        self._models = models
        self._reader = reader

    # ================================================================== verdad de referencia
    def add_ground_truth(
        self, *, actor: str, project_id: int, data: bytes, source: str = "upload"
    ) -> GroundTruthView:
        try:
            gt = GroundTruth.parse(data)
        except (ValidationError, ValueError) as exc:
            raise ExperimentError(f"Verdad de referencia no válida: {_first_error(exc)}") from exc
        digest = gt.sha256
        with self._sessions.begin() as s:
            if s.get(Project, project_id) is None:
                raise ExperimentError("El proyecto no existe")
            existing = s.scalar(
                select(GroundTruthRow).where(
                    GroundTruthRow.project_id == project_id, GroundTruthRow.sha256 == digest
                )
            )
            if existing is not None:
                return _gt_view(existing)
            row = GroundTruthRow(
                project_id=project_id,
                name=gt.name,
                version=gt.version,
                sha256=digest,
                content=gt.model_dump(mode="json"),
                vuln_count=len(gt.vulns),
                source=source[:20],
                created_by=actor[:100],
                created_at=now_iso(),
            )
            s.add(row)
            s.flush()
            view = _gt_view(row)
        self._audit.record(
            actor,
            "ground_truth.add",
            f"ground_truth:{view.id}",
            {"project_id": project_id, "sha256": digest, "vulns": view.vuln_count},
        )
        return view

    def list_ground_truths(self, project_id: int) -> list[GroundTruthView]:
        with self._sessions() as s:
            stmt = select(GroundTruthRow).where(GroundTruthRow.project_id == project_id)
            return [_gt_view(r) for r in s.scalars(stmt.order_by(GroundTruthRow.id))]

    def _ground_truth(self, s: Session, gt_id: int) -> GroundTruth:
        row = s.get_one(GroundTruthRow, gt_id)
        return GroundTruth.model_validate(row.content)

    # ================================================================== experimentos
    def create(
        self,
        *,
        actor: str,
        project_id: int,
        name: str,
        mode: ExperimentMode,
        ground_truth_id: int,
        scan_ids: list[int],
        model_id: int | None = None,
        code_root: str = "",
        description: str = "",
    ) -> ExperimentView:
        name = name.strip()
        if not 3 <= len(name) <= 200:
            raise ExperimentError("El nombre debe tener entre 3 y 200 caracteres")
        if mode == ExperimentMode.TOOLS_ONLY:
            if model_id is not None or code_root:
                raise ExperimentError("La modalidad 'solo herramientas' no usa modelo ni código")
            if not scan_ids:
                raise ExperimentError("Elige al menos un informe de herramientas")
        else:
            if model_id is None:
                raise ExperimentError("Elige un modelo")
            model = self._models.get(model_id)
            if model is None:
                raise ExperimentError("El modelo no existe")
            if code_root and not model.allow_source_code:
                raise ExperimentError(f"El modelo '{model.name}' no puede recibir código fuente")
        if mode == ExperimentMode.AI_CODE_REVIEW and not code_root:
            raise ExperimentError("La revisión de código necesita una ruta autorizada")
        if mode == ExperimentMode.TOOLS_PLUS_AI and not scan_ids:
            raise ExperimentError("Elige al menos un informe de herramientas")

        with self._sessions.begin() as s:
            if s.get(Project, project_id) is None:
                raise ExperimentError("El proyecto no existe")
            gt = s.get(GroundTruthRow, ground_truth_id)
            if gt is None or gt.project_id != project_id:
                raise ExperimentError("La verdad de referencia no pertenece al proyecto")
            scans = list(s.scalars(select(Scan).where(Scan.id.in_(scan_ids))))
            if len(scans) != len(set(scan_ids)) or any(
                sc.project_id != project_id or sc.tool == "ai" for sc in scans
            ):
                raise ExperimentError("Los informes deben ser de herramientas de este proyecto")
            dataset = hashlib.sha256(
                "\n".join(sorted(sc.file_sha256 for sc in scans)).encode()
            ).hexdigest()
            row = Experiment(
                project_id=project_id,
                name=name,
                description=description.strip()[:4000],
                mode=mode.value,
                model_config_id=model_id,
                code_root=code_root,
                scan_ids=sorted(set(scan_ids)),
                dataset_sha256=dataset,
                ground_truth_id=ground_truth_id,
                created_by=actor[:100],
                created_at=now_iso(),
            )
            s.add(row)
            try:
                s.flush()
            except IntegrityError as exc:
                raise ExperimentError(f"Ya existe un experimento llamado '{name}'") from exc
            view = self._exp_view(s, row)
        self._audit.record(
            actor,
            "experiment.create",
            f"experiment:{view.id}",
            {
                "project_id": project_id,
                "mode": mode.value,
                "model_id": model_id,
                "scans": list(view.scan_ids),
                "ground_truth_id": ground_truth_id,
                "code_root": code_root,
            },
        )
        return view

    def list_experiments(self, project_id: int) -> list[ExperimentView]:
        with self._sessions() as s:
            stmt = select(Experiment).where(Experiment.project_id == project_id)
            return [self._exp_view(s, r) for r in s.scalars(stmt.order_by(Experiment.id))]

    def get(self, experiment_id: int) -> ExperimentView | None:
        with self._sessions() as s:
            r = s.get(Experiment, experiment_id)
            return self._exp_view(s, r) if r else None

    @staticmethod
    def _exp_view(s: Session, r: Experiment) -> ExperimentView:
        model_name = ""
        if r.model_config_id is not None:
            m = s.get(ModelConfig, r.model_config_id)
            model_name = m.name if m else ""
        return ExperimentView(
            id=r.id,
            project_id=r.project_id,
            name=r.name,
            description=r.description,
            mode=ExperimentMode(r.mode),
            model_config_id=r.model_config_id,
            model_name=model_name,
            code_root=r.code_root,
            scan_ids=tuple(r.scan_ids),
            dataset_sha256=r.dataset_sha256,
            ground_truth_id=r.ground_truth_id,
            created_by=r.created_by,
            created_at=r.created_at,
        )

    # ================================================================== ejecución
    def run(
        self, *, actor: str, experiment_id: int, repetitions: int = 1
    ) -> list[ExperimentRunView]:
        if not 1 <= repetitions <= MAX_REPETITIONS:
            raise ExperimentError(f"Entre 1 y {MAX_REPETITIONS} repeticiones")
        exp = self.get(experiment_id)
        if exp is None:
            raise ExperimentError("El experimento no existe")
        return [self._run_once(actor, exp) for _ in range(repetitions)]

    def estimate(
        self, *, actor: str, experiment_id: int, repetitions: int = 1
    ) -> CostEstimate | None:
        """Coste estimado de ``repetitions`` ejecuciones; ``None`` si no usa IA."""
        if not 1 <= repetitions <= MAX_REPETITIONS:
            raise ExperimentError(f"Entre 1 y {MAX_REPETITIONS} repeticiones")
        exp = self.get(experiment_id)
        if exp is None:
            raise ExperimentError("El experimento no existe")
        if exp.mode == ExperimentMode.TOOLS_ONLY or exp.model_config_id is None:
            return None
        try:
            one = self._ai.estimate(
                actor=actor,
                project_id=exp.project_id,
                model_id=exp.model_config_id,
                mode=exp.mode,
                code_root=exp.code_root or None,
                scan_ids=frozenset(exp.scan_ids),
            )
        except (PipelineError, SourceAccessError) as exc:
            raise ExperimentError(str(exc)) from exc
        # Las repeticiones no usan caché: cada una paga sus llamadas.
        return replace(
            one,
            calls=one.calls * repetitions,
            tokens_in=one.tokens_in * repetitions,
            tokens_out_max=one.tokens_out_max * repetitions,
            cost_usd_max=round(one.cost_usd_max * repetitions, 6),
        )

    def _run_once(self, actor: str, exp: ExperimentView) -> ExperimentRunView:
        with self._sessions.begin() as s:
            rep = (
                s.scalar(
                    select(func.max(ExperimentRun.repetition)).where(
                        ExperimentRun.experiment_id == exp.id
                    )
                )
                or 0
            ) + 1
            row = ExperimentRun(
                experiment_id=exp.id,
                repetition=rep,
                status="running",
                created_by=actor[:100],
                started_at=now_iso(),
            )
            s.add(row)
            s.flush()
            run_id = row.id
        self._audit.record(
            actor,
            "experiment.run_start",
            f"experiment_run:{run_id}",
            {"experiment_id": exp.id, "repetition": rep, "mode": exp.mode.value},
        )

        started = time.monotonic()
        status, error = "completed", ""
        ai_run = None
        code_files: frozenset[str] = frozenset()
        tree_sha = ""
        try:
            if exp.code_root:
                snap = self._reader.collect(exp.project_id, exp.code_root, actor)
                code_files = frozenset(f.path for f in snap.files)
                tree_sha = snap.tree_sha256
            if exp.mode != ExperimentMode.TOOLS_ONLY and exp.model_config_id is not None:
                ai_run = self._ai.run(
                    actor=actor,
                    project_id=exp.project_id,
                    model_id=exp.model_config_id,
                    mode=exp.mode,
                    code_root=exp.code_root or None,
                    scan_ids=frozenset(exp.scan_ids),
                    use_cache=False,
                )
                if ai_run.status.value != "completed":
                    status, error = "failed", ai_run.error
                elif tree_sha and ai_run.code_tree_sha256 != tree_sha:
                    status, error = "failed", "El código cambió durante la ejecución"
        except (PipelineError, SourceAccessError) as exc:
            status, error = "failed", str(exc)
        wall = round(time.monotonic() - started, 3)

        with self._sessions.begin() as s:
            gt = self._ground_truth(s, exp.ground_truth_id)
            obs = self._observations(s, exp, ai_run.id if ai_run else None, code_files)
            metrics = compute(exp.mode, gt, obs)
            manifest = self._manifest(
                s, exp, ai_run.id if ai_run else None, tree_sha, metrics, wall
            )
            if self._lab is not None:
                manifest.results.tools_time_s = self._lab.tool_time(exp.scan_ids)
            row = s.get_one(ExperimentRun, run_id)
            row.status = status
            row.ai_run_id = ai_run.id if ai_run else None
            row.equivalence_key = manifest.equivalence_key()
            row.manifest = manifest.model_dump(mode="json")
            row.metrics = metrics.model_dump(mode="json")
            row.error = error[:2000]
            row.finished_at = now_iso()
            s.flush()
            view = self._run_view(s, row)
        self._audit.record(
            actor,
            "experiment.run_finish",
            f"experiment_run:{run_id}",
            {
                "experiment_id": exp.id,
                "status": status,
                "recall": metrics.recall,
                "false_positives": metrics.false_positives,
                "model_credited": len(metrics.model_credited),
                "equivalence_key": view.equivalence_key,
            },
        )
        return view

    @staticmethod
    def _observations(
        s: Session, exp: ExperimentView, ai_run_id: int | None, code_files: frozenset[str]
    ) -> Observations:
        o = Observations(code_files=code_files)
        tools = s.scalars(
            select(Finding).where(
                Finding.scan_id.in_(exp.scan_ids), Finding.origin == FindingOrigin.TOOL.value
            )
        )
        o.tools = [ToolObservation(f.id, _finding_obs(f)) for f in tools]
        if ai_run_id is None:
            return o
        for sug in s.scalars(select(AISuggestion).where(AISuggestion.run_id == ai_run_id)):
            p = sug.payload
            if sug.kind == SuggestionKind.TRIAGE.value and sug.finding_id is not None:
                verdict = (
                    "" if sug.status == SuggestionStatus.NEEDS_HUMAN.value else p.get("verdict", "")
                )
                o.triage.append(TriageVerdict(sug.finding_id, verdict, p.get("cwe") or ""))
            elif sug.kind == SuggestionKind.NEW_FINDING.value:
                nf = p.get("finding", {})
                cwe = (nf.get("cwe") or [""])[0]
                o.proposals.append(
                    AIProposal(
                        _payload_obs(nf),
                        cwe=cwe,
                        needs_human=sug.status == SuggestionStatus.NEEDS_HUMAN.value,
                    )
                )
        return o

    @staticmethod
    def _manifest(
        s: Session,
        exp: ExperimentView,
        ai_run_id: int | None,
        tree_sha: str,
        metrics: RunMetrics,
        wall: float,
    ) -> RunManifest:
        scans = list(s.scalars(select(Scan).where(Scan.id.in_(exp.scan_ids))))
        tools = tuple(
            sorted(
                {ToolVersion(name=sc.tool, version=sc.tool_version or "?") for sc in scans},
                key=lambda t: (t.name, t.version),
            )
        )
        model = None
        inference = InferenceParams()
        prompts: tuple[PromptRef, ...] = ()
        results = Results(
            wall_time_s=wall,
            confirmed_findings=len(metrics.detected),
            false_positives=metrics.false_positives,
            human_interventions=metrics.human_interventions,
        )
        if ai_run_id is not None:
            r = s.get_one(AIRun, ai_run_id)
            snap = r.model_snapshot
            reported = list(r.models_reported or [])
            model = ModelSpec(
                provider_kind=ProviderKind(snap["provider_kind"]),
                provider_name=str(snap.get("name", "")),
                endpoint_host=snap.get("endpoint_host") or None,
                trust=ProviderTrust(snap["trust"]),
                model_name=str(snap.get("model_name", "")),
                model_version=", ".join(reported) or None,
            )
            params = dict(snap.get("params", {}))
            inference = InferenceParams(
                temperature=params.pop("temperature", None),
                top_p=params.pop("top_p", None),
                max_output_tokens=params.pop("max_output_tokens", None),
                seed=params.pop("seed", None),
                extra={k: v for k, v in params.items() if k != "timeout_s"},
            )
            prompts = tuple(
                PromptRef(prompt_id=p["id"], version=p["version"], sha256=p["sha256"])
                for p in r.prompts
            )
            results.tokens_in = r.tokens_in
            results.tokens_out = r.tokens_out
            results.cost_usd = r.cost_usd
        code = (
            CodeRef(name=Path(exp.code_root).name, content_sha256=tree_sha or None)
            if exp.code_root
            else None
        )
        return RunManifest(
            conditions=Conditions(
                mode=exp.mode,
                model=model,
                inference=inference,
                code=code,
                dataset_sha256=exp.dataset_sha256,
                tools=tools,
                prompts=prompts,
            ),
            results=results,
        )

    # ================================================================== consultas
    def runs(self, experiment_id: int) -> list[ExperimentRunView]:
        with self._sessions() as s:
            stmt = select(ExperimentRun).where(ExperimentRun.experiment_id == experiment_id)
            return [self._run_view(s, r) for r in s.scalars(stmt.order_by(ExperimentRun.id))]

    def get_run(self, run_id: int) -> ExperimentRunView | None:
        with self._sessions() as s:
            r = s.get(ExperimentRun, run_id)
            return self._run_view(s, r) if r else None

    @staticmethod
    def _run_view(s: Session, r: ExperimentRun) -> ExperimentRunView:
        scores = list(s.scalars(select(RunRating.score).where(RunRating.run_id == r.id)))
        return ExperimentRunView(
            id=r.id,
            experiment_id=r.experiment_id,
            repetition=r.repetition,
            status=r.status,
            ai_run_id=r.ai_run_id,
            equivalence_key=r.equivalence_key,
            manifest=dict(r.manifest or {}),
            metrics=RunMetrics.model_validate(r.metrics) if r.metrics else None,
            error=r.error,
            created_by=r.created_by,
            started_at=r.started_at,
            finished_at=r.finished_at,
            rating=round(statistics.fmean(scores), 2) if scores else None,
            ratings=len(scores),
        )

    def compare(self, project_id: int) -> list[ComparisonRow]:
        rows = []
        for exp in self.list_experiments(project_id):
            runs = [r for r in self.runs(exp.id) if r.status == "completed" and r.metrics]
            if not runs:
                continue
            ms = [r.metrics for r in runs if r.metrics is not None]
            rows.append(
                ComparisonRow(
                    experiment=exp,
                    runs=len(runs),
                    keys=len({r.equivalence_key for r in runs}),
                    recall=_stat([m.recall for m in ms]),
                    precision=_stat([m.precision for m in ms]),
                    false_positives=_stat([m.false_positives for m in ms]),
                    model_credited=_stat(
                        [
                            None if exp.mode == ExperimentMode.TOOLS_ONLY else len(m.model_credited)
                            for m in ms
                        ]
                    ),
                    triage_accuracy=_stat([m.triage_accuracy for m in ms]),
                    tp_dismissed=_stat([m.tp_dismissed if m.triage_total else None for m in ms]),
                    cwe_agreement=_stat([m.cwe_agreement for m in ms]),
                    human_interventions=_stat([m.human_interventions for m in ms]),
                    rating=_stat([r.rating for r in runs]),
                    wall_time_s=_stat([r.wall_time_s for r in runs]),
                    tools_time_s=_stat([r.tools_time_s or None for r in runs]),
                    cost_usd=_stat([r.cost_usd for r in runs]),
                    tokens=_stat([r.tokens for r in runs]),
                )
            )
        return rows

    # ================================================================== valoración humana
    def rate(
        self,
        *,
        actor: str,
        actor_kind: ActorKind,
        run_id: int,
        score: int,
        note: str = "",
    ) -> ExperimentRunView:
        """Valoración humana (1–5) de la calidad de las recomendaciones de una ejecución."""
        if actor_kind != ActorKind.HUMAN:
            raise PermissionError("Solo una persona puede valorar las recomendaciones")
        if not 1 <= score <= 5:
            raise ExperimentError("La valoración va de 1 a 5")
        with self._sessions.begin() as s:
            run = s.get(ExperimentRun, run_id)
            if run is None or run.status == "running":
                raise ExperimentError("La ejecución no existe o no ha terminado")
            s.add(
                RunRating(
                    run_id=run_id,
                    rater=actor[:100],
                    score=score,
                    note=note.strip()[:2000],
                    created_at=now_iso(),
                )
            )
            s.flush()
            view = self._run_view(s, run)
        self._audit.record(actor, "experiment.rate", f"experiment_run:{run_id}", {"score": score})
        return view

    # ================================================================== exportación
    def export(self, *, actor: str, project_id: int, fmt: str) -> bytes:
        records = []
        for exp in self.list_experiments(project_id):
            for r in self.runs(exp.id):
                m = r.metrics
                records.append(
                    {
                        "experimento": exp.name,
                        "modalidad": exp.mode.value,
                        "modelo": exp.model_name,
                        "repeticion": r.repetition,
                        "estado": r.status,
                        "clave_equivalencia": r.equivalence_key,
                        "recall": m.recall if m else None,
                        "precision": m.precision if m else None,
                        "falsos_positivos": m.false_positives if m else None,
                        "detectadas": ", ".join(m.detected) if m else "",
                        "atribuidas_al_modelo": ", ".join(m.model_credited) if m else "",
                        "exactitud_clasificacion": m.triage_accuracy if m else None,
                        "tp_descartados": m.tp_dismissed if m else None,
                        "concordancia_cwe": m.cwe_agreement if m else None,
                        "intervenciones_humanas": m.human_interventions if m else None,
                        "valoracion_humana": r.rating,
                        "tiempo_s": r.wall_time_s,
                        "tiempo_herramientas_s": r.tools_time_s,
                        "coste_usd": r.cost_usd,
                        "tokens": r.tokens,
                        "manifiesto": r.manifest,
                    }
                )
        if fmt == "json":
            data = json.dumps(records, ensure_ascii=False, indent=2).encode("utf-8")
        elif fmt == "csv":
            buf = io.StringIO()
            cols = [c for c in (records[0] if records else {}) if c != "manifiesto"]
            writer = csv.writer(buf)
            writer.writerow(cols)
            for rec in records:
                writer.writerow(["" if rec[c] is None else csv_safe(rec[c]) for c in cols])
            data = buf.getvalue().encode("utf-8-sig")
        else:
            raise ExperimentError(f"Formato no soportado: {fmt}")
        self._audit.record(
            actor,
            "experiment.export",
            f"project:{project_id}",
            {"format": fmt, "runs": len(records)},
        )
        return data


def _first_error(exc: Exception) -> str:
    if isinstance(exc, ValidationError):
        e = exc.errors()[0]
        loc = ".".join(str(x) for x in e.get("loc", ()))
        return f"{loc}: {e.get('msg', '')}"[:300]
    return str(exc)[:300]
