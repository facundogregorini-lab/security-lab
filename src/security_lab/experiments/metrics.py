"""Métricas de una ejecución de experimento frente a la verdad de referencia.

Funciones puras: reciben lo observado (hallazgos de herramientas, propuestas y
clasificaciones de la IA) y devuelven las métricas. La regla central de atribución:

* La detección de una vulnerabilidad conocida se atribuye al modelo **solo** si ninguna
  herramienta del conjunto de datos la detectó (``model_credited``). En
  ``ai_code_review`` el modelo no ve esos resultados; aun así, lo que también detectan
  las herramientas se informa aparte (``ai_overlap_tools``) para no confundir "encontró
  algo" con "aportó algo".
* Los falsos positivos se cuentan por hallazgo o propuesta, no por vulnerabilidad.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from pydantic import BaseModel, ConfigDict

from security_lab.domain.enums import ExperimentMode
from security_lab.domain.fingerprint import normalize_code_path
from security_lab.domain.ground_truth import GroundTruth, Observed, match


@dataclass(frozen=True)
class ToolObservation:
    finding_id: int
    obs: Observed


@dataclass(frozen=True)
class AIProposal:
    obs: Observed
    cwe: str = ""
    needs_human: bool = False


@dataclass(frozen=True)
class TriageVerdict:
    finding_id: int
    verdict: str  # true_positive | false_positive | uncertain | "" (sin respuesta válida)
    cwe: str = ""


@dataclass
class Observations:
    tools: list[ToolObservation] = field(default_factory=list)
    proposals: list[AIProposal] = field(default_factory=list)
    triage: list[TriageVerdict] = field(default_factory=list)
    code_files: frozenset[str] = frozenset()  # ficheros que vio el modelo


class RunMetrics(BaseModel):
    model_config = ConfigDict(extra="forbid")

    mode: ExperimentMode
    known_total: int
    # --- resultado de la modalidad
    detected: list[str]
    recall: float
    false_positives: int
    precision: float | None
    # --- herramientas
    tool_findings: int = 0
    tool_tp_findings: int = 0
    tool_fp_findings: int = 0
    tools_detected: list[str] = []
    # --- propuestas de la IA
    ai_proposals: int = 0
    ai_tp_proposals: int = 0
    ai_fp_proposals: int = 0
    ai_detected: list[str] = []
    ai_overlap_tools: list[str] = []
    model_credited: list[str] = []
    reachable_total: int = 0  # vulnerabilidades con ubicación en el código enviado
    recall_reachable: float | None = None
    # --- clasificación
    triage_total: int = 0
    triage_answered: int = 0
    triage_correct: int = 0
    triage_accuracy: float | None = None
    fp_filtered: int = 0  # falsos positivos de herramienta que la IA marcó como tales
    tp_dismissed: int = 0  # verdaderos positivos que la IA descartó (error grave)
    fp_remaining: int = 0  # falsos positivos de herramienta que siguen tras la clasificación
    # --- calidad aproximada de recomendaciones (automática, sin sustituir la humana)
    cwe_checked: int = 0
    cwe_agreement: float | None = None
    # --- intervención humana
    needs_human: int = 0
    uncertain: int = 0
    human_interventions: int = 0


def _ratio(a: int, b: int) -> float | None:
    return round(a / b, 4) if b else None


def compute(mode: ExperimentMode, gt: GroundTruth, o: Observations) -> RunMetrics:
    cwe_of = {v.id: v.cwe for v in gt.vulns}
    known = len(gt.vulns)

    # Herramientas.
    tool_match = {t.finding_id: match(t.obs, gt) for t in o.tools}
    tools_detected = {v for v in tool_match.values() if v}
    tool_tp = sum(1 for v in tool_match.values() if v)
    tool_fp = len(tool_match) - tool_tp

    # Propuestas de la IA.
    prop_match = [(p, match(p.obs, gt)) for p in o.proposals if not p.needs_human]
    ai_detected = {v for _, v in prop_match if v}
    ai_tp = sum(1 for _, v in prop_match if v)
    ai_fp = len(prop_match) - ai_tp
    overlap = ai_detected & tools_detected
    credited = ai_detected - tools_detected

    files = {normalize_code_path(f) for f in o.code_files}
    reachable = {
        v.id
        for v in gt.vulns
        if any(loc.kind == "code" and normalize_code_path(loc.file) in files for loc in v.locations)
    }

    # Clasificación de hallazgos de herramientas.
    answered = [t for t in o.triage if t.verdict]
    correct = fp_filtered = tp_dismissed = uncertain = 0
    dismissed_ids = set()
    for t in answered:
        is_tp = bool(tool_match.get(t.finding_id))
        if t.verdict == "uncertain":
            uncertain += 1
        elif t.verdict == "false_positive":
            dismissed_ids.add(t.finding_id)
            if is_tp:
                tp_dismissed += 1
            else:
                fp_filtered += 1
                correct += 1
        elif t.verdict == "true_positive" and is_tp:
            correct += 1
    fp_remaining = sum(1 for fid, v in tool_match.items() if not v and fid not in dismissed_ids)

    # Concordancia de CWE (aproximación automática a la calidad de las recomendaciones).
    cwe_pairs: list[tuple[str, str]] = []
    for p, v in prop_match:
        if v and p.cwe and cwe_of.get(v):
            cwe_pairs.append((p.cwe, cwe_of[v]))
    for t in answered:
        v = tool_match.get(t.finding_id)
        if v and t.cwe and cwe_of.get(v) and t.verdict == "true_positive":
            cwe_pairs.append((t.cwe, cwe_of[v]))
    cwe_ok = sum(1 for a, b in cwe_pairs if a == b)

    needs_human = sum(1 for t in o.triage if not t.verdict) + sum(
        1 for p in o.proposals if p.needs_human
    )

    if mode == ExperimentMode.TOOLS_ONLY:
        detected, fps, tps = tools_detected, tool_fp, tool_tp
    elif mode == ExperimentMode.AI_CODE_REVIEW:
        detected, fps, tps = ai_detected, ai_fp, ai_tp
    else:
        detected = tools_detected | credited
        fps = (fp_remaining if o.triage else tool_fp) + ai_fp
        tps = tool_tp - tp_dismissed + sum(1 for _, v in prop_match if v in credited)

    return RunMetrics(
        mode=mode,
        known_total=known,
        detected=sorted(detected),
        recall=round(len(detected) / known, 4) if known else 0.0,
        false_positives=fps,
        precision=_ratio(tps, tps + fps),
        tool_findings=len(o.tools),
        tool_tp_findings=tool_tp,
        tool_fp_findings=tool_fp,
        tools_detected=sorted(tools_detected),
        ai_proposals=len(o.proposals),
        ai_tp_proposals=ai_tp,
        ai_fp_proposals=ai_fp,
        ai_detected=sorted(ai_detected),
        ai_overlap_tools=sorted(overlap),
        model_credited=sorted(credited),
        reachable_total=len(reachable),
        recall_reachable=_ratio(len(ai_detected & reachable), len(reachable)),
        triage_total=len(o.triage),
        triage_answered=len(answered),
        triage_correct=correct,
        triage_accuracy=_ratio(correct, len(answered) - uncertain),
        fp_filtered=fp_filtered,
        tp_dismissed=tp_dismissed,
        fp_remaining=fp_remaining,
        cwe_checked=len(cwe_pairs),
        cwe_agreement=_ratio(cwe_ok, len(cwe_pairs)),
        needs_human=needs_human,
        uncertain=uncertain,
        human_interventions=needs_human + uncertain,
    )
