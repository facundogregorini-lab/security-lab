"""Imágenes y red del laboratorio: un único lugar para fijar versiones.

Cada imagen se fija por etiqueta **y** por digest del índice multiarquitectura
(``nombre:etiqueta@sha256:…``): Docker rechaza cualquier contenido distinto aunque la
etiqueta se reescriba en el registro, y el mismo digest sirve en amd64 y arm64 (Mac con
Apple Silicon). ``make lab-prepare`` las descarga y registra el digest en la auditoría.

Para actualizar una herramienta: ``docker pull nombre:etiqueta`` en una máquina de
confianza, ``docker buildx imagetools inspect nombre:etiqueta`` para leer el digest del
índice, cambia la constante aquí (y ``docker/lab/compose.yaml`` para Juice Shop) y pasa
los tests: ``test_images_are_pinned_by_digest`` comprueba el formato y que coincidan.
"""

from __future__ import annotations

import ipaddress

from security_lab.config import REPO_ROOT

COMPOSE_FILE = REPO_ROOT / "docker" / "lab" / "compose.yaml"
SEMGREP_RULES_DIR = REPO_ROOT / "docker" / "lab" / "semgrep"
COMPOSE_PROJECT = "securitylab"
LAB_NETWORK = "securitylab_lab"
LAB_SUBNET = ipaddress.ip_network("172.30.0.0/24")

JUICE_SHOP_IMAGE = (
    "bkimminich/juice-shop:v17.1.1"
    "@sha256:9e437b456e444ff001d1663e4f6f05c796fe02f1058dd2651d6791a15b43dfeb"
)
ZAP_IMAGE = (
    "ghcr.io/zaproxy/zaproxy:2.15.0"
    "@sha256:8dc78e39fafc3281ac2cf54eab05c3ea02721a1ea58f1c135f981a57f4e218b1"
)
SEMGREP_IMAGE = (
    "semgrep/semgrep:1.95.0@sha256:30e6afa99ebd8e7b4115d4904898108eb4bf77025819e9263f09cf14e6f6e549"
)
TRIVY_IMAGE = (
    "ghcr.io/aquasecurity/trivy:0.56.2"
    "@sha256:26245f364b6f5d223003dc344ec1eb5eb8439052bfecb31d79aeba0c74344b3a"
)
TRIVY_CACHE_VOLUME = "securitylab-trivy-cache"

TOOL_IMAGES = {"zap": ZAP_IMAGE, "semgrep": SEMGREP_IMAGE, "trivy": TRIVY_IMAGE}

# Servicios del laboratorio accesibles por nombre: host → (IP fija, puerto).
LAB_SERVICES: dict[str, tuple[str, int]] = {"juice-shop": ("172.30.0.10", 3000)}


def image_version(image: str) -> str:
    """Etiqueta de una imagen fijada (``nombre:etiqueta@sha256:…`` → ``etiqueta``)."""
    name = image.split("@", 1)[0]
    last = name.rsplit("/", 1)[-1]
    return last.split(":", 1)[1] if ":" in last else ""
