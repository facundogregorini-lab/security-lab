"""Validación de la URL base de un proveedor y coherencia con su nivel de confianza.

* Sin credenciales, consulta ni fragmento en la URL (las claves van en cabeceras).
* ``local``: el host debe ser de loopback (``localhost``, ``127.0.0.0/8``, ``::1``).
* ``private``: se admite ``http`` solo hacia IP de loopback o privadas; con nombre de
  host, ``https`` obligatorio.
* ``external``: siempre ``https``.
* Nunca rangos prohibidos (metadatos cloud, link-local…).
"""

from __future__ import annotations

import ipaddress
from urllib.parse import urlsplit, urlunsplit

from security_lab.domain.enums import ProviderKind, ProviderTrust
from security_lab.llm.core import PolicyError
from security_lab.policies.scope_guard import (
    ALWAYS_DENIED_NETS,
    LAB_ALLOWED_NETS,
    ScopeValidationError,
    normalize_host,
)

DEFAULT_BASE_URLS: dict[ProviderKind, str] = {
    ProviderKind.OLLAMA: "http://127.0.0.1:11434",
    ProviderKind.OPENAI_COMPATIBLE: "",
    ProviderKind.OPENAI: "https://api.openai.com/v1",
    ProviderKind.ANTHROPIC: "https://api.anthropic.com",
}
# Proveedores comerciales: siempre externos y con clave.
FORCED_EXTERNAL = {ProviderKind.OPENAI, ProviderKind.ANTHROPIC}
LOOPBACK_NAMES = {"localhost"}


def _ip(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return None
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped
    return ip


def validate_base_url(url: str, kind: ProviderKind, trust: ProviderTrust) -> str:
    """Devuelve la URL normalizada (sin barra final) o lanza ``PolicyError``."""
    url = url.strip()
    if not url:
        raise PolicyError("Indica la URL base del proveedor")
    if kind in FORCED_EXTERNAL and trust != ProviderTrust.EXTERNAL:
        raise PolicyError(f"{kind.value} es un servicio de terceros: su confianza es 'external'")
    if any(c.isspace() for c in url) or "\\" in url:
        raise PolicyError("La URL contiene espacios o barras invertidas")
    parts = urlsplit(url)
    scheme = parts.scheme.lower()
    if scheme not in {"http", "https"}:
        raise PolicyError("Solo se admiten URL http o https")
    if parts.username is not None or parts.password is not None:
        raise PolicyError("La URL no puede contener credenciales: usa una variable de entorno")
    if parts.query or parts.fragment:
        raise PolicyError("La URL base no puede tener parámetros ni fragmento")
    if not parts.hostname:
        raise PolicyError("La URL no tiene host")
    try:
        host = normalize_host(parts.hostname)
        port = parts.port
    except (ScopeValidationError, ValueError) as exc:
        raise PolicyError(str(exc)) from exc

    ip = _ip(host)
    if ip is not None and any(ip in net for net in ALWAYS_DENIED_NETS):
        raise PolicyError(f"{ip} pertenece a un rango siempre prohibido")
    is_loopback = host in LOOPBACK_NAMES or (ip is not None and ip.is_loopback)
    is_private_ip = ip is not None and any(ip in net for net in LAB_ALLOWED_NETS)

    if trust == ProviderTrust.LOCAL and not is_loopback:
        raise PolicyError("Un proveedor 'local' debe apuntar a esta máquina (localhost/127.0.0.1)")
    if trust == ProviderTrust.EXTERNAL and scheme != "https":
        raise PolicyError("Un proveedor externo requiere https")
    if trust == ProviderTrust.PRIVATE and scheme == "http" and not (is_loopback or is_private_ip):
        raise PolicyError("Con http solo se admite una IP privada o de loopback; si no, usa https")

    netloc = f"[{host}]" if ":" in host else host
    if port is not None:
        netloc = f"{netloc}:{port}"
    path = parts.path.rstrip("/")
    return urlunsplit((scheme, netloc, path, "", ""))
