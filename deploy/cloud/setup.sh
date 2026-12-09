#!/usr/bin/env bash
# Instalación de Security Lab en un servidor privado (Ubuntu 24.04), accesible solo por
# Tailscale. Guía completa: docs/DESPLIEGUE_CLOUD.md.
#
#   sudo bash deploy/cloud/setup.sh instalar     paquetes, Docker, Tailscale, usuario y servicio
#   sudo bash deploy/cloud/setup.sh tailscale    une el servidor a tu tailnet y publica la interfaz
#   sudo bash deploy/cloud/setup.sh cerrar       cortafuegos: nada entra salvo por Tailscale
#   sudo bash deploy/cloud/setup.sh clave NOMBRE guarda una clave de API sin mostrarla
#   sudo bash deploy/cloud/setup.sh comprobar    verifica que nada quede expuesto
#   sudo bash deploy/cloud/setup.sh checkpoint   muestra el checkpoint de auditoría (guárdalo fuera)
#
# Principios: la interfaz escucha solo en 127.0.0.1; `tailscale serve` la publica con
# https únicamente dentro de tu tailnet; nunca se usa `tailscale funnel` (internet).
set -euo pipefail

APP_DIR=/opt/security-lab
SVC_USER=securitylab
SVC_HOME=/var/lib/securitylab
DATA_DIR="$SVC_HOME/.security-lab"
SECRETS="$DATA_DIR/secrets.env"
PORT=8501
SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

# uv fijado por versión y SHA-256 (publicados en GitHub por Astral).
UV_VERSION=0.11.32
declare -A UV_SHA256=(
  [x86_64]=aab924fd522efd06f1c5f3b93a243864fc453132c94b2dc49f1371b528a4b967
  [aarch64]=4d4fa08d95b06642e5800df6a22bd71455f23f988269e18da2847971d8c0bf31
)

info() { printf '\n\033[1;34m==>\033[0m %s\n' "$*"; }
ok() { printf '  \033[32m✔\033[0m %s\n' "$*"; }
fail() { printf '  \033[31m✘\033[0m %s\n' "$*"; FAILED=1; }
die() { printf '\033[31mError:\033[0m %s\n' "$*" >&2; exit 1; }

need_root() { [[ $EUID -eq 0 ]] || die "Ejecuta con sudo: sudo bash $0 $*"; }

as_svc() { sudo -u "$SVC_USER" -H env HOME="$SVC_HOME" SECURITY_LAB_HOME="$DATA_DIR" "$@"; }

check_os() {
  # shellcheck source=/dev/null
  . /etc/os-release
  [[ ${ID:-} == ubuntu ]] || die "Este script es para Ubuntu (detectado: ${ID:-desconocido})"
  [[ ${VERSION_ID:-} == 24.04 ]] || echo "Aviso: probado en Ubuntu 24.04 (detectado ${VERSION_ID:-?})"
}

# ------------------------------------------------------------------------- instalar
install_packages() {
  info "Actualizando el sistema e instalando paquetes base"
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -q
  apt-get upgrade -yq
  apt-get install -yq ca-certificates curl git make rsync ufw unattended-upgrades
  cat >/etc/apt/apt.conf.d/20auto-upgrades <<'EOF'
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
EOF
  ok "Actualizaciones de seguridad automáticas activadas"
}

install_docker() {
  if command -v docker >/dev/null && docker compose version >/dev/null 2>&1; then
    ok "Docker ya instalado"
  else
    info "Instalando Docker Engine (repositorio oficial)"
    # shellcheck source=/dev/null
    . /etc/os-release
    install -m 0755 -d /etc/apt/keyrings
    curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc
    chmod a+r /etc/apt/keyrings/docker.asc
    echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/ubuntu ${VERSION_CODENAME} stable" \
      >/etc/apt/sources.list.d/docker.list
    apt-get update -q
    apt-get install -yq docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
  fi
  if [[ ! -f /etc/docker/daemon.json ]]; then
    # Ningún contenedor puede ganar privilegios; logs rotados para no llenar el disco.
    cat >/etc/docker/daemon.json <<'EOF'
{
  "no-new-privileges": true,
  "log-driver": "local",
  "log-opts": {"max-size": "10m", "max-file": "3"}
}
EOF
    systemctl restart docker
  fi
  systemctl enable --now docker >/dev/null
  ok "Docker listo"
}

install_tailscale() {
  if command -v tailscale >/dev/null; then
    ok "Tailscale ya instalado"
    return
  fi
  info "Instalando Tailscale (repositorio oficial)"
  # shellcheck source=/dev/null
  . /etc/os-release
  curl -fsSL "https://pkgs.tailscale.com/stable/ubuntu/${VERSION_CODENAME}.noarmor.gpg" \
    -o /usr/share/keyrings/tailscale-archive-keyring.gpg
  curl -fsSL "https://pkgs.tailscale.com/stable/ubuntu/${VERSION_CODENAME}.tailscale-keyring.list" \
    -o /etc/apt/sources.list.d/tailscale.list
  apt-get update -q
  apt-get install -yq tailscale
  ok "Tailscale instalado"
}

install_uv() {
  if command -v uv >/dev/null && [[ "$(uv --version | awk '{print $2}')" == "$UV_VERSION" ]]; then
    ok "uv $UV_VERSION ya instalado"
    return
  fi
  local arch tmp
  arch="$(uname -m)"
  [[ -n ${UV_SHA256[$arch]:-} ]] || die "Arquitectura no soportada: $arch"
  info "Instalando uv $UV_VERSION (verificado por SHA-256)"
  tmp="$(mktemp -d)"
  curl -fsSL -o "$tmp/uv.tar.gz" \
    "https://github.com/astral-sh/uv/releases/download/${UV_VERSION}/uv-${arch}-unknown-linux-gnu.tar.gz"
  echo "${UV_SHA256[$arch]}  $tmp/uv.tar.gz" | sha256sum -c --quiet - || die "El SHA-256 de uv no coincide"
  tar -xzf "$tmp/uv.tar.gz" -C "$tmp"
  install -m 0755 "$tmp/uv-${arch}-unknown-linux-gnu/uv" "$tmp/uv-${arch}-unknown-linux-gnu/uvx" /usr/local/bin/
  rm -rf "$tmp"
  ok "uv instalado"
}

install_app() {
  info "Creando el usuario de servicio '$SVC_USER' (sin contraseña ni shell)"
  if ! id "$SVC_USER" >/dev/null 2>&1; then
    useradd --system --home-dir "$SVC_HOME" --create-home --shell /usr/sbin/nologin "$SVC_USER"
  fi
  # El laboratorio lanza contenedores: el grupo docker equivale a root en esta máquina.
  # Por eso el servidor debe dedicarse solo a Security Lab.
  usermod -aG docker "$SVC_USER"
  chmod 0700 "$SVC_HOME"

  info "Copiando la aplicación a $APP_DIR"
  [[ -f "$SRC_DIR/pyproject.toml" ]] || die "No encuentro el proyecto en $SRC_DIR"
  mkdir -p "$APP_DIR"
  rsync -a --delete --exclude .git --exclude .venv --exclude var --exclude '__pycache__' \
    "$SRC_DIR/" "$APP_DIR/"
  mkdir -p "$APP_DIR/var"
  chown -R "$SVC_USER:$SVC_USER" "$APP_DIR"
  chmod 0750 "$APP_DIR"

  info "Instalando dependencias e inicializando los datos"
  (cd "$APP_DIR" && as_svc uv sync --frozen --no-dev && as_svc uv run --no-sync security-lab init)
  ok "Datos en $DATA_DIR (permisos solo para $SVC_USER)"

  info "Instalando el servicio systemd"
  install -m 0644 "$SRC_DIR/deploy/cloud/security-lab.service" /etc/systemd/system/security-lab.service
  systemctl daemon-reload
  systemctl enable security-lab >/dev/null
  systemctl restart security-lab
  ok "Servicio security-lab en marcha (solo en 127.0.0.1:$PORT)"
}

cmd_instalar() {
  need_root instalar
  check_os
  install_packages
  install_docker
  install_tailscale
  install_uv
  install_app
  info "Instalación terminada. Siguiente paso: sudo bash $0 tailscale"
}

# ------------------------------------------------------------------------- tailscale
cmd_tailscale() {
  need_root tailscale
  info "Uniendo el servidor a tu tailnet (abre el enlace que aparece para autorizarlo)"
  tailscale up --ssh
  info "Publicando la interfaz con https solo dentro de la tailnet"
  tailscale serve --bg "http://127.0.0.1:$PORT"
  tailscale serve status
  info "Ábrela desde cualquier dispositivo de tu tailnet en la URL https de arriba."
  echo "Siguiente paso: conéctate por Tailscale (ssh $(hostname)) y ejecuta: sudo bash $0 cerrar"
}

# ------------------------------------------------------------------------- cerrar
in_tailnet() {
  # ¿La sesión SSH actual llega por Tailscale (100.64.0.0/10)?
  local client="${SSH_CONNECTION%% *}"
  [[ $client =~ ^100\.([0-9]+)\. ]] && ((BASH_REMATCH[1] >= 64 && BASH_REMATCH[1] <= 127))
}

cmd_cerrar() {
  need_root cerrar
  tailscale status >/dev/null 2>&1 || die "Primero ejecuta: sudo bash $0 tailscale"
  if [[ -n ${SSH_CONNECTION:-} ]] && ! in_tailnet && [[ ${1:-} != --forzar ]]; then
    die "Estás conectado por la IP pública: al cerrar perderías la conexión. Conéctate por \
Tailscale (ssh $(hostname)) y repite, o usa --forzar si tienes consola web del proveedor."
  fi
  info "Cortafuegos: se deniega toda conexión entrante salvo la de Tailscale"
  ufw --force reset >/dev/null
  ufw default deny incoming
  ufw default allow outgoing
  ufw allow in on tailscale0
  ufw allow 41641/udp comment 'Tailscale: conexiones directas cifradas'
  ufw --force enable
  ufw status verbose
  ok "Cerrado. El SSH público queda bloqueado; entra con: ssh $(hostname) (Tailscale SSH)"
}

# ------------------------------------------------------------------------- clave
cmd_clave() {
  need_root clave
  local name="${1:-}"
  [[ $name =~ ^[A-Z][A-Z0-9_]{1,63}$ ]] || die "Uso: sudo bash $0 clave NOMBRE_DE_VARIABLE (p. ej. ANTHROPIC_API_KEY)"
  local value
  read -rsp "Pega el valor de $name (no se mostrará) y pulsa Enter: " value
  echo
  [[ -n $value && $value != *$'\n'* ]] || die "Valor vacío o no válido"
  install -d -m 0700 -o "$SVC_USER" -g "$SVC_USER" "$DATA_DIR"
  touch "$SECRETS"
  chown "$SVC_USER:$SVC_USER" "$SECRETS"
  chmod 0600 "$SECRETS"
  local tmp
  tmp="$(mktemp "$DATA_DIR/.secrets.XXXXXX")"
  grep -v "^${name}=" "$SECRETS" >"$tmp" || true
  printf '%s=%s\n' "$name" "$value" >>"$tmp"
  chown "$SVC_USER:$SVC_USER" "$tmp"
  chmod 0600 "$tmp"
  mv "$tmp" "$SECRETS"
  unset value
  ok "Clave $name guardada en $SECRETS (0600). En la aplicación, escribe '$name' como variable de entorno."
}

# ------------------------------------------------------------------------- comprobar
cmd_comprobar() {
  need_root comprobar
  FAILED=0
  info "Servicio"
  if systemctl is-active --quiet security-lab; then ok "security-lab activo"; else fail "security-lab no está activo"; fi
  if [[ "$(curl -s --max-time 5 "http://127.0.0.1:$PORT/_stcore/health" || true)" == ok ]]; then
    ok "La interfaz responde en 127.0.0.1:$PORT"
  else
    fail "La interfaz no responde en 127.0.0.1:$PORT"
  fi

  info "Puertos abiertos"
  local exposed
  exposed="$(ss -ltnH | awk '{print $4}' | grep -Ev '^(127\.|\[::1\]|100\.|\[fd7a:115c:a1e0:)' || true)"
  if ss -ltnH | awk '{print $4}' | grep -Eq "^(0\.0\.0\.0|\*|\[::\]):($PORT|3000)$"; then
    fail "La interfaz o Juice Shop escuchan en todas las interfaces"
  else
    ok "La interfaz y Juice Shop no escuchan en IP públicas"
  fi
  [[ -z $exposed ]] || echo "  Puertos fuera de loopback/tailnet (el cortafuegos debe bloquearlos): $(echo "$exposed" | tr '\n' ' ')"

  info "Cortafuegos"
  if ufw status verbose | grep -q 'Status: active' && ufw status verbose | grep -q 'deny (incoming)'; then
    ok "ufw activo y deniega lo entrante"
  else
    fail "ufw no está activo: ejecuta sudo bash $0 cerrar"
  fi

  info "Tailscale"
  if tailscale status >/dev/null 2>&1; then ok "Conectado a la tailnet"; else fail "Tailscale no está conectado"; fi
  if tailscale funnel status 2>/dev/null | grep -qi 'funnel on'; then
    fail "Funnel activo: la interfaz está expuesta a internet. Desactívalo: tailscale funnel --https=443 off"
  else
    ok "Funnel desactivado (nada expuesto a internet)"
  fi

  info "Docker"
  if docker ps --format '{{.Ports}}' | grep -Eq '0\.0\.0\.0|:::'; then
    fail "Hay contenedores con puertos publicados"
  else
    ok "Ningún contenedor publica puertos"
  fi

  info "Datos y claves"
  if [[ -f $SECRETS ]]; then
    [[ "$(stat -c %a "$SECRETS")" == 600 ]] && ok "secrets.env con permisos 0600" || fail "secrets.env no tiene permisos 0600"
  else
    ok "Sin secrets.env (no hay claves guardadas)"
  fi
  if (cd "$APP_DIR" && as_svc .venv/bin/security-lab verify-audit) >/dev/null 2>&1; then
    ok "Registro de auditoría íntegro"
  else
    fail "La verificación del registro de auditoría falló"
  fi

  echo
  if [[ $FAILED -eq 0 ]]; then ok "Todo correcto"; else die "Hay comprobaciones fallidas"; fi
}

# ------------------------------------------------------------------------- checkpoint
cmd_checkpoint() {
  need_root checkpoint
  (cd "$APP_DIR" && as_svc .venv/bin/security-lab checkpoint)
  echo "Guarda esta línea fuera del servidor (gestor de contraseñas, nota). Para contrastarla:"
  echo "  sudo -u $SVC_USER -H env SECURITY_LAB_HOME=$DATA_DIR $APP_DIR/.venv/bin/security-lab verify-audit --checkpoint \"<seq>:<hash>\""
}

# ------------------------------------------------------------------------- main
case "${1:-}" in
  instalar) cmd_instalar ;;
  tailscale) cmd_tailscale ;;
  cerrar) shift; cmd_cerrar "${1:-}" ;;
  clave) shift; cmd_clave "${1:-}" ;;
  comprobar) cmd_comprobar ;;
  checkpoint) cmd_checkpoint ;;
  *)
    sed -n '2,13p' "$0" | sed 's/^# \{0,1\}//'
    exit 1
    ;;
esac
