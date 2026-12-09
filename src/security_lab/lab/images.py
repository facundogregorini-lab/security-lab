"""Imágenes y red del laboratorio: un único lugar para fijar versiones.

Las versiones están fijadas por etiqueta. ``make lab-prepare`` las descarga y registra
su digest en el historial del laboratorio. Para actualizar una herramienta, cambia la
etiqueta aquí (y en ``docker/lab/compose.yaml`` para Juice Shop) y vuelve a preparar.
"""

from __future__ import annotations

import ipaddress

from security_lab.config import REPO_ROOT

COMPOSE_FILE = REPO_ROOT / "docker" / "lab" / "compose.yaml"
SEMGREP_RULES_DIR = REPO_ROOT / "docker" / "lab" / "semgrep"
COMPOSE_PROJECT = "securitylab"
LAB_NETWORK = "securitylab_lab"
LAB_SUBNET = ipaddress.ip_network("172.30.0.0/24")

JUICE_SHOP_IMAGE = "bkimminich/juice-shop:v17.1.1"
ZAP_IMAGE = "ghcr.io/zaproxy/zaproxy:2.15.0"
SEMGREP_IMAGE = "semgrep/semgrep:1.95.0"
TRIVY_IMAGE = "ghcr.io/aquasecurity/trivy:0.56.2"
TRIVY_CACHE_VOLUME = "securitylab-trivy-cache"

TOOL_IMAGES = {"zap": ZAP_IMAGE, "semgrep": SEMGREP_IMAGE, "trivy": TRIVY_IMAGE}

# Servicios del laboratorio accesibles por nombre: host → (IP fija, puerto).
LAB_SERVICES: dict[str, tuple[str, int]] = {"juice-shop": ("172.30.0.10", 3000)}
