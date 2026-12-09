"""ScopeGuard: decide si una prueba está dentro del alcance autorizado.

Reglas (denegación por defecto):

* Solo cuentan entradas de alcance **activas**, creadas al aprobar una solicitud
  humana, que incluyan explícitamente el tipo de prueba pedido.
* Destinos de red: solo ``http``/``https``, sin credenciales en la URL, host
  canónico (se rechazan formas numéricas raras como ``2130706433`` o ``0x7f.1``).
  El host se resuelve y **todas** las IP deben cumplir la política:
  - siempre denegadas: metadatos cloud, link-local, multicast, no especificadas…
  - entornos ``lab``: solo loopback o redes privadas.
* La decisión devuelve las IP resueltas (``pinned_ips``). Quien ejecute la prueba
  debe conectarse a esas IP y no volver a resolver, para evitar *DNS rebinding*.
* Rutas de código: se canonicalizan (enlaces simbólicos incluidos) y deben quedar
  dentro de un directorio autorizado.

Este es el único módulo autorizado a usar ``socket``, y solo para resolver DNS.
"""

from __future__ import annotations

import ipaddress
import re
import socket
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from security_lab.db.models import Environment, ScopeEntry
from security_lab.domain.scope import (
    NETWORK_TEST_TYPES,
    PATH_TEST_TYPES,
    EntryStatus,
    EnvironmentKind,
    ScopeKind,
    TestType,
)
from security_lab.policies.audit import AuditLog

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
Resolver = Callable[[str], list[str]]

ALWAYS_DENIED_NETS = tuple(
    ipaddress.ip_network(n)
    for n in (
        "0.0.0.0/8",
        "169.254.0.0/16",  # link-local, incluye metadatos cloud 169.254.169.254
        "100.64.0.0/10",  # CGNAT
        "192.0.0.0/24",
        "224.0.0.0/4",
        "240.0.0.0/4",
        "255.255.255.255/32",
        "::/128",
        "fe80::/10",
        "ff00::/8",
        "fd00:ec2::254/128",  # metadatos AWS IPv6
    )
)
LAB_ALLOWED_NETS = tuple(
    ipaddress.ip_network(n)
    for n in ("127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "::1/128", "fc00::/7")
)
MAX_CIDR_PREFIX = {4: 16, 6: 48}  # no se admiten rangos más amplios que /16 o /48

_HOST_RE = re.compile(
    r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$"
)
_NUMERIC_LABEL_RE = re.compile(r"^(0x[0-9a-f]*|[0-9]+)$")
DEFAULT_PORTS = {"http": 80, "https": 443}


class ScopeValidationError(ValueError):
    """El valor propuesto para el alcance no es válido."""


def system_resolver(host: str) -> list[str]:
    infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    return sorted({str(info[4][0]) for info in infos})


def _ip(value: str) -> IPAddress:
    ip = ipaddress.ip_address(value.split("%", 1)[0])
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped
    return ip


def _ip_literal(host: str) -> IPAddress | None:
    try:
        return _ip(host.strip("[]"))
    except ValueError:
        return None


def normalize_host(host: str) -> str:
    """Host en minúsculas, sin punto final y en ASCII (IDNA). Rechaza formas ambiguas."""
    host = host.strip().strip("[]").rstrip(".").lower()
    if not host:
        raise ScopeValidationError("Host vacío")
    if _ip_literal(host) is not None:
        return str(_ip_literal(host))
    if all(_NUMERIC_LABEL_RE.match(label) for label in host.split(".")):
        # 2130706433, 0x7f.1, 0177.0.0.1…: válidas para getaddrinfo pero engañosas.
        raise ScopeValidationError(f"Forma numérica de host no canónica: {host}")
    try:
        ascii_host = host.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ScopeValidationError(f"Host no válido: {host}") from exc
    if not _HOST_RE.match(ascii_host):
        raise ScopeValidationError(f"Host no válido: {host}")
    return ascii_host


@dataclass(frozen=True)
class ParsedUrl:
    scheme: str
    host: str
    port: int
    path: str

    @property
    def origin(self) -> str:
        host = f"[{self.host}]" if ":" in self.host else self.host
        return f"{self.scheme}://{host}:{self.port}"


def parse_target_url(url: str) -> ParsedUrl:
    if any(c.isspace() for c in url) or "\\" in url:
        raise ScopeValidationError("La URL contiene espacios o barras invertidas")
    parts = urlsplit(url)
    scheme = parts.scheme.lower()
    if scheme not in DEFAULT_PORTS:
        raise ScopeValidationError("Solo se admiten URL http o https")
    if parts.username is not None or parts.password is not None:
        raise ScopeValidationError("La URL no puede contener credenciales")
    if not parts.hostname:
        raise ScopeValidationError("La URL no tiene host")
    try:
        port = parts.port or DEFAULT_PORTS[scheme]
    except ValueError as exc:
        raise ScopeValidationError("Puerto no válido") from exc
    path = parts.path or "/"
    if "/../" in f"{path}/" or "/./" in f"{path}/":
        raise ScopeValidationError("La ruta de la URL no está normalizada")
    return ParsedUrl(scheme=scheme, host=normalize_host(parts.hostname), port=port, path=path)


def parse_host_entry(value: str) -> tuple[str, int | None]:
    value = value.strip()
    if value.startswith("["):  # [::1]:3000
        host, _, rest = value[1:].partition("]")
        port_s = rest.removeprefix(":") or None
    elif value.count(":") == 1:
        host, port_s = value.split(":")
    else:
        host, port_s = value, None
    port = None
    if port_s is not None:
        if not port_s.isdigit() or not 0 < int(port_s) < 65536:
            raise ScopeValidationError(f"Puerto no válido: {port_s}")
        port = int(port_s)
    return normalize_host(host), port


def ip_policy_violation(ip: IPAddress, env_kind: EnvironmentKind) -> str | None:
    if any(ip in net for net in ALWAYS_DENIED_NETS):
        return f"{ip} pertenece a un rango siempre prohibido"
    if env_kind == EnvironmentKind.LAB and not any(ip in net for net in LAB_ALLOWED_NETS):
        return f"{ip} no es una dirección local o privada (entorno de laboratorio)"
    return None


def validate_scope_value(
    kind: ScopeKind,
    value: str,
    env_kind: EnvironmentKind | None,
    test_types: Iterable[TestType],
) -> str:
    """Valida y normaliza el valor de una solicitud de alcance. Devuelve el valor canónico."""
    types = set(test_types)
    if not types:
        raise ScopeValidationError("Indica al menos un tipo de prueba")
    if kind == ScopeKind.PATH:
        if not types <= PATH_TEST_TYPES:
            raise ScopeValidationError("Una ruta solo admite análisis estático o de dependencias")
        path = Path(value).expanduser()
        if not path.is_absolute():
            raise ScopeValidationError("La ruta debe ser absoluta")
        resolved = path.resolve(strict=False)
        if not resolved.is_dir():
            raise ScopeValidationError("La ruta debe ser un directorio existente")
        if resolved == Path(resolved.anchor) or resolved == Path.home().resolve():
            raise ScopeValidationError(
                "No se puede autorizar la raíz ni la carpeta personal entera"
            )
        return str(resolved)

    if env_kind is None:
        raise ScopeValidationError("Los destinos de red deben pertenecer a un entorno")
    if not types <= NETWORK_TEST_TYPES:
        raise ScopeValidationError("Un destino de red solo admite pruebas dinámicas")

    if kind == ScopeKind.CIDR:
        try:
            net = ipaddress.ip_network(value.strip(), strict=True)
        except ValueError as exc:
            raise ScopeValidationError(f"CIDR no válido: {value}") from exc
        if net.prefixlen < MAX_CIDR_PREFIX[net.version]:
            raise ScopeValidationError(
                f"Rango demasiado amplio (mínimo /{MAX_CIDR_PREFIX[net.version]})"
            )
        for edge in (net.network_address, net.broadcast_address):
            reason = ip_policy_violation(_ip(str(edge)), env_kind)
            if reason:
                raise ScopeValidationError(reason)
        return str(net)

    if kind == ScopeKind.HOST:
        host, port = parse_host_entry(value)
        literal = _ip_literal(host)
        if literal is not None and (reason := ip_policy_violation(literal, env_kind)):
            raise ScopeValidationError(reason)
        shown = f"[{host}]" if ":" in host else host
        return f"{shown}:{port}" if port else shown

    if kind == ScopeKind.URL_PREFIX:
        parsed = parse_target_url(value)
        literal = _ip_literal(parsed.host)
        if literal is not None and (reason := ip_policy_violation(literal, env_kind)):
            raise ScopeValidationError(reason)
        return parsed.origin + parsed.path

    raise ScopeValidationError(f"Tipo de alcance desconocido: {kind}")  # pragma: no cover


@dataclass(frozen=True)
class ScopeDecision:
    allowed: bool
    reason: str
    entry_id: int | None = None
    pinned_ips: tuple[str, ...] = field(default_factory=tuple)


class ScopeGuard:
    def __init__(
        self,
        sessions: sessionmaker[Session],
        audit: AuditLog,
        resolver: Resolver = system_resolver,
    ) -> None:
        self._sessions = sessions
        self._audit = audit
        self._resolve = resolver

    # ------------------------------------------------------------------ API pública
    def check_url(
        self, project_id: int, url: str, test_type: TestType, actor: str = "system"
    ) -> ScopeDecision:
        decision = self._check_url(project_id, url, test_type)
        self._log(actor, project_id, url, test_type, decision)
        return decision

    def check_path(
        self, project_id: int, path: str | Path, test_type: TestType, actor: str = "system"
    ) -> ScopeDecision:
        decision = self._check_path(project_id, Path(path), test_type)
        self._log(actor, project_id, str(path), test_type, decision)
        return decision

    # ------------------------------------------------------------------ internos
    def _entries(
        self, session: Session, project_id: int, kinds: set[ScopeKind]
    ) -> list[ScopeEntry]:
        stmt = select(ScopeEntry).where(
            ScopeEntry.project_id == project_id,
            ScopeEntry.status == EntryStatus.ACTIVE,
            ScopeEntry.kind.in_([k.value for k in kinds]),
        )
        return list(session.scalars(stmt))

    def _check_url(self, project_id: int, url: str, test_type: TestType) -> ScopeDecision:
        if test_type not in NETWORK_TEST_TYPES:
            return ScopeDecision(False, "Tipo de prueba no aplicable a destinos de red")
        try:
            target = parse_target_url(url)
        except ScopeValidationError as exc:
            return ScopeDecision(False, str(exc))

        literal = _ip_literal(target.host)
        if literal is not None:
            ips = [literal]
        else:
            try:
                ips = [_ip(a) for a in self._resolve(target.host)]
            except (OSError, ValueError) as exc:
                return ScopeDecision(False, f"No se pudo resolver {target.host}: {exc}")
        if not ips:
            return ScopeDecision(False, f"{target.host} no resuelve a ninguna IP")
        pinned = tuple(str(i) for i in ips)

        with self._sessions() as session:
            entries = self._entries(
                session, project_id, {ScopeKind.HOST, ScopeKind.URL_PREFIX, ScopeKind.CIDR}
            )
            matched = [e for e in entries if self._matches(e, target, ips)]
            if not matched:
                return ScopeDecision(
                    False, "Ninguna entrada de alcance aprobada cubre el destino", pinned_ips=pinned
                )
            with_type = [e for e in matched if test_type.value in e.test_types]
            if not with_type:
                return ScopeDecision(
                    False,
                    f"El alcance aprobado no permite pruebas '{test_type.value}'",
                    pinned_ips=pinned,
                )
            reasons = []
            for entry in with_type:
                env = (
                    session.get(Environment, entry.environment_id) if entry.environment_id else None
                )
                if env is None:
                    reasons.append(f"entrada {entry.id} sin entorno")
                    continue
                violations = [
                    v for ip in ips if (v := ip_policy_violation(ip, EnvironmentKind(env.kind)))
                ]
                if violations:
                    reasons.extend(violations)
                    continue
                return ScopeDecision(
                    True,
                    f"Autorizado por la entrada {entry.id}",
                    entry_id=entry.id,
                    pinned_ips=pinned,
                )
        return ScopeDecision(False, "; ".join(sorted(set(reasons))), pinned_ips=pinned)

    @staticmethod
    def _matches(entry: ScopeEntry, target: ParsedUrl, ips: list[IPAddress]) -> bool:
        kind = ScopeKind(entry.kind)
        if kind == ScopeKind.HOST:
            host, port = parse_host_entry(entry.value)
            return host == target.host and (port is None or port == target.port)
        if kind == ScopeKind.URL_PREFIX:
            prefix = parse_target_url(entry.value)
            if prefix.origin != target.origin:
                return False
            base = prefix.path if prefix.path.endswith("/") else prefix.path + "/"
            return target.path == prefix.path or target.path.startswith(base)
        if kind == ScopeKind.CIDR:
            net = ipaddress.ip_network(entry.value)
            return all(ip in net for ip in ips)
        return False

    def _check_path(self, project_id: int, path: Path, test_type: TestType) -> ScopeDecision:
        if test_type not in PATH_TEST_TYPES:
            return ScopeDecision(False, "Tipo de prueba no aplicable a código")
        try:
            resolved = path.expanduser().resolve(strict=True)
        except (OSError, RuntimeError):
            return ScopeDecision(False, "La ruta no existe")
        with self._sessions() as session:
            for entry in self._entries(session, project_id, {ScopeKind.PATH}):
                root = Path(entry.value).resolve(strict=False)
                if resolved == root or resolved.is_relative_to(root):
                    if test_type.value not in entry.test_types:
                        continue
                    return ScopeDecision(
                        True, f"Autorizado por la entrada {entry.id}", entry_id=entry.id
                    )
        return ScopeDecision(False, "Ninguna ruta aprobada contiene el destino")

    def _log(
        self, actor: str, project_id: int, target: str, test_type: TestType, d: ScopeDecision
    ) -> None:
        self._audit.record(
            actor,
            "scope.check",
            target,
            {
                "project_id": project_id,
                "test_type": test_type.value,
                "allowed": d.allowed,
                "reason": d.reason,
                "entry_id": d.entry_id,
                "pinned_ips": list(d.pinned_ips),
            },
        )
