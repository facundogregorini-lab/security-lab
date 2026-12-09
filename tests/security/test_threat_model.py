"""El modelo de amenazas cita tests que existen: el documento no puede desfasarse."""

from __future__ import annotations

import ast
import re

import pytest

from tests.conftest import REPO_ROOT

pytestmark = pytest.mark.security

DOC = REPO_ROOT / "docs" / "MODELO_AMENAZAS.md"
REF = re.compile(r"`(tests/[\w/]+\.py)::(test_\w+)`")


def _tests_in(path: str) -> set[str]:
    tree = ast.parse((REPO_ROOT / path).read_text(encoding="utf-8"))
    return {n.name for n in tree.body if isinstance(n, ast.FunctionDef)}


def test_every_cited_test_exists() -> None:
    refs = REF.findall(DOC.read_text(encoding="utf-8"))
    assert len(refs) > 40
    cache: dict[str, set[str]] = {}
    missing = [
        f"{path}::{name}"
        for path, name in refs
        if name not in cache.setdefault(path, _tests_in(path))
    ]
    assert not missing, missing


def test_every_threat_has_a_mitigation_and_verification() -> None:
    rows = [r for r in DOC.read_text(encoding="utf-8").splitlines() if r.startswith("| T")]
    assert len(rows) >= 20
    for row in rows:
        cells = [c.strip() for c in row.strip("|").split("|")]
        threat_id, _threat, _source, mitigation, verification, _residual = cells
        assert mitigation, threat_id
        # Solo la revisión de dependencias (red externa) se verifica a mano.
        assert REF.search(verification) or verification.startswith("Manual"), threat_id
