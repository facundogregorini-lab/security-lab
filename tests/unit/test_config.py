import stat
from pathlib import Path

import pytest
from pydantic import ValidationError

from security_lab.config import load_settings


def test_home_is_private(tmp_path: Path) -> None:
    s = load_settings(home=tmp_path / "h")
    assert stat.S_IMODE(s.home.stat().st_mode) == 0o700


def test_existing_world_readable_home_is_tightened(tmp_path: Path) -> None:
    home = tmp_path / "h"
    home.mkdir(mode=0o755)
    home.chmod(0o755)
    load_settings(home=home)
    assert stat.S_IMODE(home.stat().st_mode) == 0o700


def test_unknown_settings_keys_rejected(tmp_path: Path) -> None:
    f = tmp_path / "s.yaml"
    f.write_text("app:\n  name: x\n  api_key: nope\n")
    with pytest.raises(ValidationError):
        load_settings(home=tmp_path / "h", settings_file=f)


def test_env_home(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("SECURITY_LAB_HOME", str(tmp_path / "envhome"))
    assert load_settings().home == (tmp_path / "envhome").resolve()
