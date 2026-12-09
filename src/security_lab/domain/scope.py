"""Conceptos de alcance autorizado."""

from __future__ import annotations

from enum import StrEnum


class EnvironmentKind(StrEnum):
    """Tipo de entorno de un proyecto.

    - ``LAB``: laboratorio local aislado. Solo se aceptan IP de loopback o privadas.
    - ``AUTHORIZED``: entorno no productivo con autorización expresa documentada.
    """

    LAB = "lab"
    AUTHORIZED = "authorized"


class ScopeKind(StrEnum):
    HOST = "host"  # nombre o IP, con puerto opcional: juice-shop:3000
    URL_PREFIX = "url_prefix"  # http://127.0.0.1:3000/rest/
    CIDR = "cidr"  # 172.30.0.0/24
    PATH = "path"  # directorio de código propio (solo lectura)


class TestType(StrEnum):
    STATIC_CODE = "static_code"  # lectura de código (herramientas o IA)
    DEPENDENCY_SCAN = "dependency_scan"  # análisis de dependencias e imágenes
    DYNAMIC_PASSIVE = "dynamic_passive"  # ZAP baseline / spider sin ataques
    DYNAMIC_ACTIVE = "dynamic_active"  # escaneo activo: requiere permiso explícito

    __test__ = False  # evita que pytest lo confunda con una clase de tests


PATH_TEST_TYPES = frozenset({TestType.STATIC_CODE, TestType.DEPENDENCY_SCAN})
NETWORK_TEST_TYPES = frozenset({TestType.DYNAMIC_PASSIVE, TestType.DYNAMIC_ACTIVE})


class RequestStatus(StrEnum):
    PENDING = "pending"
    APPROVED = "approved"
    REJECTED = "rejected"
    CANCELLED = "cancelled"


class EntryStatus(StrEnum):
    ACTIVE = "active"
    REVOKED = "revoked"


class ActorKind(StrEnum):
    """Quién origina una acción. Solo ``HUMAN`` puede aprobar ampliaciones de alcance."""

    HUMAN = "human"
    SYSTEM = "system"
    AI = "ai"
