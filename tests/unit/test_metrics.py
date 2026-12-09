"""Métricas frente a la verdad de referencia y reglas de atribución."""

from __future__ import annotations

import pytest

from security_lab.domain.enums import ExperimentMode
from security_lab.domain.ground_truth import GroundTruth, Observed, match
from security_lab.experiments.metrics import (
    AIProposal,
    Observations,
    ToolObservation,
    TriageVerdict,
    compute,
)
from security_lab.synthetic import generate_source, ground_truth

GT = GroundTruth.model_validate(
    {
        "name": "prueba",
        "vulns": [
            {
                "id": "SQLI",
                "cwe": "CWE-89",
                "locations": [{"kind": "code", "file": "routes/search.ts", "line_start": 22}],
            },
            {
                "id": "IDOR",
                "cwe": "CWE-639",
                "locations": [{"kind": "code", "file": "routes/basket.ts", "line_start": 14}],
            },
            {
                "id": "DEP",
                "locations": [{"kind": "dependency", "package": "lodash", "version": "4.17.4"}],
            },
            {
                "id": "CSP",
                "locations": [{"kind": "url", "url_path": "/", "method": "GET"}],
            },
        ],
    }
)


def code(file: str, line: int, *cwe: str) -> Observed:
    return Observed(kind="code", file=file, line_start=line, cwe=cwe)


def test_match_rules() -> None:
    assert match(code("./routes/search.ts", 24, "CWE-89"), GT) == "SQLI"
    assert match(code("routes/search.ts", 26, "CWE-89"), GT) is None  # fuera de tolerancia
    assert match(code("routes/search.ts", 22, "CWE-79"), GT) is None  # otro problema
    assert match(code("routes/search.ts", 22), GT) == "SQLI"  # sin CWE: cuenta la ubicación
    assert match(Observed(kind="dependency", package="Lodash", version="4.17.4"), GT) == "DEP"
    assert match(Observed(kind="dependency", package="lodash", version="4.17.21"), GT) is None
    assert match(Observed(kind="url", url="http://127.0.0.1:3000/?a=1", method="get"), GT) == "CSP"
    assert match(Observed(kind="url", url="http://127.0.0.1:3000/ftp"), GT) is None


def test_tools_only() -> None:
    o = Observations(
        tools=[
            ToolObservation(1, code("routes/search.ts", 22, "CWE-89")),
            ToolObservation(2, code("routes/search.ts", 23, "CWE-89")),  # duplicado
            ToolObservation(3, code("test/x.ts", 5, "CWE-95")),  # falso positivo
        ]
    )
    m = compute(ExperimentMode.TOOLS_ONLY, GT, o)
    assert m.detected == ["SQLI"] and m.recall == 0.25
    assert m.false_positives == 1 and m.precision == pytest.approx(2 / 3, abs=1e-3)
    assert m.model_credited == []


def test_model_not_credited_for_tool_detections() -> None:
    tools = [ToolObservation(1, code("routes/search.ts", 22, "CWE-89"))]
    props = [
        AIProposal(code("routes/search.ts", 22, "CWE-89"), cwe="CWE-89"),
        AIProposal(code("routes/basket.ts", 14, "CWE-639"), cwe="CWE-639"),
        AIProposal(code("routes/basket.ts", 40), cwe=""),  # falso positivo
    ]
    for mode in (ExperimentMode.AI_CODE_REVIEW, ExperimentMode.TOOLS_PLUS_AI):
        m = compute(
            mode,
            GT,
            Observations(
                tools=tools,
                proposals=props,
                code_files=frozenset({"routes/search.ts", "routes/basket.ts"}),
            ),
        )
        assert m.ai_detected == ["IDOR", "SQLI"]
        assert m.ai_overlap_tools == ["SQLI"]
        assert m.model_credited == ["IDOR"]
        assert m.ai_fp_proposals == 1
        assert m.reachable_total == 2 and m.recall_reachable == 1.0
        assert m.cwe_agreement == 1.0
    m = compute(ExperimentMode.TOOLS_PLUS_AI, GT, Observations(tools=tools, proposals=props))
    assert m.detected == ["IDOR", "SQLI"] and m.false_positives == 1


def test_triage_quality() -> None:
    tools = [
        ToolObservation(1, code("routes/search.ts", 22, "CWE-89")),
        ToolObservation(2, code("test/a.ts", 1)),
        ToolObservation(3, code("test/b.ts", 1)),
        ToolObservation(4, code("test/c.ts", 1)),
    ]
    triage = [
        TriageVerdict(1, "false_positive"),  # descarta un verdadero positivo
        TriageVerdict(2, "false_positive", ""),  # acierto
        TriageVerdict(3, "uncertain"),
        TriageVerdict(4, ""),  # sin respuesta válida
    ]
    m = compute(ExperimentMode.TOOLS_PLUS_AI, GT, Observations(tools=tools, triage=triage))
    assert m.tp_dismissed == 1 and m.fp_filtered == 1
    assert m.fp_remaining == 2
    assert m.triage_accuracy == 0.5
    assert m.needs_human == 1 and m.uncertain == 1 and m.human_interventions == 2
    # El descarte erróneo no borra la detección: los hallazgos no cambian.
    assert m.detected == ["SQLI"]


def test_synthetic_ground_truth_matches_reports_and_code() -> None:
    gt = GroundTruth.model_validate(ground_truth())
    assert len({v.id for v in gt.vulns}) == len(gt.vulns) >= 15
    files = set(generate_source())
    reachable = [
        v.id
        for v in gt.vulns
        if any(loc.kind == "code" and loc.file in files for loc in v.locations)
    ]
    assert "JS-IDOR-BASKET" in reachable and len(reachable) >= 8


def test_ground_truth_rejects_bad_input() -> None:
    with pytest.raises(ValueError):
        GroundTruth.parse(b"{" + b" " * (3 * 1024 * 1024) + b"}")
    with pytest.raises(ValueError):
        GroundTruth.parse(b'{"name": "x", "vulns": [{"id": "A", "locations": [{"kind": "code"}]}]}')
    with pytest.raises(ValueError):
        GroundTruth.parse(b'{"name": "x", "vulns": [], "extra": 1}')
