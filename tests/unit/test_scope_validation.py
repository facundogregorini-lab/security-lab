from pathlib import Path

import pytest

from security_lab.domain.scope import EnvironmentKind, ScopeKind, TestType
from security_lab.policies.scope_guard import (
    ScopeValidationError,
    normalize_host,
    parse_host_entry,
    parse_target_url,
    validate_scope_value,
)

LAB = EnvironmentKind.LAB
AUTH = EnvironmentKind.AUTHORIZED
PASSIVE = [TestType.DYNAMIC_PASSIVE]


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("Juice-Shop.", "juice-shop"),
        ("cafe.be", "cafe.be"),
        ("127.0.0.1", "127.0.0.1"),
        ("[::1]", "::1"),
        ("bücher.example", "xn--bcher-kva.example"),
    ],
)
def test_normalize_host(raw: str, expected: str) -> None:
    assert normalize_host(raw) == expected


@pytest.mark.parametrize("raw", ["2130706433", "0x7f.1", "0177.0.0.1", "1.2.3", "", "a_b.test"])
def test_normalize_host_rejects_ambiguous(raw: str) -> None:
    with pytest.raises(ScopeValidationError):
        normalize_host(raw)


def test_parse_host_entry() -> None:
    assert parse_host_entry("juice-shop:3000") == ("juice-shop", 3000)
    assert parse_host_entry("[::1]:8080") == ("::1", 8080)
    assert parse_host_entry("localhost") == ("localhost", None)
    with pytest.raises(ScopeValidationError):
        parse_host_entry("host:99999")


@pytest.mark.parametrize(
    "url",
    [
        "file:///etc/passwd",
        "gopher://x",
        "http://user:pw@host/",
        "http://host/a/../b",
        "http://ho st/",
        "http://host\\@evil/",
    ],
)
def test_parse_target_url_rejects(url: str) -> None:
    with pytest.raises(ScopeValidationError):
        parse_target_url(url)


def test_url_default_ports() -> None:
    assert parse_target_url("https://Example.test").port == 443
    assert parse_target_url("http://x.test:3000/a").origin == "http://x.test:3000"


def test_validate_network_values() -> None:
    assert (
        validate_scope_value(ScopeKind.HOST, "Juice-Shop:3000", LAB, PASSIVE) == "juice-shop:3000"
    )
    assert validate_scope_value(ScopeKind.CIDR, "172.30.0.0/24", LAB, PASSIVE) == "172.30.0.0/24"
    assert (
        validate_scope_value(ScopeKind.URL_PREFIX, "http://127.0.0.1:3000/rest/", LAB, PASSIVE)
        == "http://127.0.0.1:3000/rest/"
    )


@pytest.mark.parametrize(
    ("kind", "value", "env"),
    [
        (ScopeKind.CIDR, "10.0.0.0/8", LAB),  # demasiado amplio
        (ScopeKind.CIDR, "8.8.8.0/24", LAB),  # público en laboratorio
        (ScopeKind.CIDR, "169.254.169.0/24", AUTH),  # metadatos cloud
        (ScopeKind.HOST, "8.8.8.8", LAB),
        (ScopeKind.HOST, "169.254.169.254", AUTH),
        (ScopeKind.URL_PREFIX, "http://[::ffff:169.254.169.254]/", AUTH),
        (ScopeKind.HOST, "juice-shop", None),  # destino de red sin entorno
    ],
)
def test_validate_rejects(kind: ScopeKind, value: str, env: EnvironmentKind | None) -> None:
    with pytest.raises(ScopeValidationError):
        validate_scope_value(kind, value, env, PASSIVE)


def test_test_type_must_fit_kind(tmp_path: Path) -> None:
    with pytest.raises(ScopeValidationError):
        validate_scope_value(ScopeKind.HOST, "juice-shop", LAB, [TestType.STATIC_CODE])
    with pytest.raises(ScopeValidationError):
        validate_scope_value(ScopeKind.PATH, str(tmp_path), None, PASSIVE)
    with pytest.raises(ScopeValidationError):
        validate_scope_value(ScopeKind.HOST, "juice-shop", LAB, [])


def test_validate_paths(tmp_path: Path) -> None:
    ok = validate_scope_value(ScopeKind.PATH, str(tmp_path), None, [TestType.STATIC_CODE])
    assert ok == str(tmp_path.resolve())
    for bad in ["relative/path", "/", str(Path.home()), str(tmp_path / "missing")]:
        with pytest.raises(ScopeValidationError):
            validate_scope_value(ScopeKind.PATH, bad, None, [TestType.STATIC_CODE])
