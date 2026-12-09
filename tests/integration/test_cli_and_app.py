from __future__ import annotations

from pathlib import Path

import pytest
from streamlit.testing.v1 import AppTest

from security_lab import cli
from security_lab.config import get_settings
from tests.conftest import REPO_ROOT


@pytest.fixture
def env_home(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    home = tmp_path / "home"
    monkeypatch.setenv("SECURITY_LAB_HOME", str(home))
    get_settings.cache_clear()
    yield home
    get_settings.cache_clear()


def test_cli_init_verify_checkpoint(env_home: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(["init"]) == 0
    assert cli.main(["verify-audit"]) == 0
    assert "INTEGRIDAD OK" in capsys.readouterr().out
    assert cli.main(["checkpoint"]) == 0
    cp = capsys.readouterr().out.strip()
    assert cp.startswith("1:")
    assert cli.main(["verify-audit", "--checkpoint", cp]) == 0
    bad = "1:" + "0" * 64
    assert cli.main(["verify-audit", "--checkpoint", bad]) == 1


def test_main_app_runs(env_home: Path) -> None:
    at = AppTest.from_file(str(REPO_ROOT / "app" / "main.py"), default_timeout=30)
    at.run()
    assert not at.exception
    assert at.title[0].value == "📊 Dashboard"


@pytest.mark.parametrize(
    "module", ["dashboard", "projects", "experiments", "findings", "models_config"]
)
def test_every_section_renders(env_home: Path, module: str) -> None:
    script = (
        "import sys\n"
        f"sys.path.insert(0, {str(REPO_ROOT / 'app')!r})\n"
        f"from views import {module}\n"
        f"{module}.render()\n"
    )
    at = AppTest.from_string(script, default_timeout=30)
    at.run()
    assert not at.exception, at.exception
    assert at.title
