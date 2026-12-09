from __future__ import annotations

from pathlib import Path

import pytest

from security_lab.config import Settings, load_settings
from security_lab.context import AppContext, build_context

REPO_ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def settings(tmp_path: Path) -> Settings:
    return load_settings(home=tmp_path / "home")


class FakeDNS:
    """Resolver controlable desde los tests (sin red)."""

    def __init__(self) -> None:
        self.records: dict[str, list[str]] = {}
        self.calls: list[str] = []

    def __call__(self, host: str) -> list[str]:
        self.calls.append(host)
        if host not in self.records:
            raise OSError(f"NXDOMAIN {host}")
        return list(self.records[host])


@pytest.fixture
def dns() -> FakeDNS:
    return FakeDNS()


@pytest.fixture
def ctx(settings: Settings, dns: FakeDNS) -> AppContext:
    return build_context(settings, resolver=dns)
