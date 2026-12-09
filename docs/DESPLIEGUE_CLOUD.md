# Security Lab en un servidor privado en la nube

Esta guía deja Security Lab funcionando en un servidor tuyo en la nube, **accesible solo
desde tus dispositivos** a través de [Tailscale](https://tailscale.com) (una red privada
cifrada). Nada queda publicado en internet.

```
 Tus dispositivos (Mac, móvil…)          Servidor en la nube (Ubuntu 24.04)
 ┌──────────────────────────┐   tailnet  ┌─────────────────────────────────────────┐
 │ navegador ───────────────┼──https────►│ tailscale serve ─► Security Lab          │
 │                          │  privada   │                    (solo 127.0.0.1:8501) │
 │ LM Studio (127.0.0.1)    │◄──https────┤ Docker: laboratorio sin salida a internet│
 │  └ tailscale serve       │            │ Cortafuegos: nada entra salvo Tailscale  │
 └──────────────────────────┘            └──────────────┬──────────────────────────┘
                                                        │ https (salida)
                                     Anthropic, OpenAI, tu servidor de modelos privado
```

| Modelo | Cómo se conecta desde el servidor |
|---|---|
| Anthropic, OpenAI u otro proveedor por API | Directo por https, con la clave guardada en el servidor |
| Servidor de modelos privado (vLLM, etc.) | Por su URL https, o por la tailnet si lo unes a ella |
| LM Studio en tu Mac | Por la tailnet: tu Mac lo publica con `tailscale serve` |

## 1. Antes de empezar (una vez)

1. Crea una cuenta en Tailscale (el plan personal es gratuito).
2. En el panel de Tailscale, **DNS**: activa **MagicDNS** y **HTTPS Certificates**. Así
   cada máquina tiene una dirección `https://nombre.tu-red.ts.net` con certificado válido.
3. Instala Tailscale en tu Mac (`brew install --cask tailscale` o desde tailscale.com) e
   inicia sesión.

## 2. Crear el servidor

En el proveedor que prefieras (Hetzner, DigitalOcean, AWS Lightsail, Google Cloud,
Azure…), crea una máquina virtual:

| | Recomendado |
|---|---|
| Sistema | **Ubuntu 24.04 LTS** |
| Tamaño | 4 vCPU, 16 GB de RAM, 80 GB de disco (las imágenes del laboratorio ocupan ~7 GB) |
| Acceso | **Llave SSH** (no contraseña) |
| Cortafuegos del proveedor | Solo SSH (22) **desde tu IP**, nada más. Se cerrará del todo en el paso 5 |

Úsalo **solo para Security Lab**: el laboratorio necesita controlar Docker, lo que en la
práctica equivale a privilegios de administrador en esa máquina.

## 3. Instalar

Conéctate por SSH con el usuario que te da el proveedor y descarga el proyecto. Si el
repositorio es privado, inicia sesión en GitHub desde el servidor:

```bash
sudo apt-get update && sudo apt-get install -y gh git
```

```bash
gh auth login
```

```bash
gh repo clone facundogregorini-lab/security-lab ~/security-lab -- -b claude/keen-heisenberg-v9xmjv
```

Instala todo (actualizaciones automáticas, Docker, Tailscale, el usuario de servicio
`securitylab` y el servicio de la aplicación):

```bash
sudo bash ~/security-lab/deploy/cloud/setup.sh instalar
```

## 4. Unir el servidor a tu red privada

```bash
sudo bash ~/security-lab/deploy/cloud/setup.sh tailscale
```

Abre el enlace que aparece para autorizar el servidor en tu cuenta. Al terminar verás la
dirección de la aplicación, por ejemplo `https://security-lab.tu-red.ts.net`. Ábrela en
el navegador de tu Mac: solo funciona desde dispositivos de tu tailnet.

## 5. Cerrar el servidor a internet

Sal y vuelve a entrar **por Tailscale** (usa el nombre del servidor, no su IP pública):

```bash
ssh usuario@nombre-del-servidor
```

```bash
sudo bash ~/security-lab/deploy/cloud/setup.sh cerrar
```

El script se niega a cerrar si sigues conectado por la IP pública, para que no te quedes
fuera. Después, en el panel del proveedor, **elimina la regla de SSH**: el servidor no
debe aceptar ninguna conexión entrante desde internet.

## 6. Comprobar

```bash
sudo bash ~/security-lab/deploy/cloud/setup.sh comprobar
```

Verifica que la aplicación solo escucha en `127.0.0.1`, que el cortafuegos deniega lo
entrante, que Tailscale Funnel (publicación en internet) está desactivado, que ningún
contenedor publica puertos, los permisos de las claves y la integridad de la auditoría.

## 7. Conectar modelos

### Anthropic, OpenAI u otro proveedor por API

1. En la consola del proveedor, crea una **clave dedicada a este servidor** y ponle un
   **límite de gasto mensual** y alertas.
2. Guárdala en el servidor (el valor no se muestra ni queda en el historial):

   ```bash
   sudo bash ~/security-lab/deploy/cloud/setup.sh clave ANTHROPIC_API_KEY
   ```

3. En la aplicación, **Modelos y configuración → Modelos**, plantilla **Anthropic** (u
   **OpenAI**), con el identificador exacto del modelo y la variable `ANTHROPIC_API_KEY`.
   Indica los precios por millón de tokens para ver el coste antes de cada ejecución.

Los modelos externos no reciben código fuente salvo que lo actives en su ficha.

### Servidor de modelos privado

Plantilla **Servidor o proveedor compatible con OpenAI**, URL `https://…/v1`, y en
**Dónde se procesan los datos**, *Servidor propio*. Si pide clave, guárdala con
`setup.sh clave NOMBRE` y escribe `NOMBRE` en la ficha. Si el servidor está en tu
tailnet, usa su dirección `https://nombre.tu-red.ts.net/v1`.

### LM Studio en tu Mac

LM Studio sigue escuchando solo en tu Mac; Tailscale lo publica para tu red privada.

1. En LM Studio: pestaña **Developer** → **Start Server** (puerto 1234). Carga el modelo
   con **Context Length** de 8192 o más. *No* actives "Serve on Local Network".
2. En la Terminal del Mac:

   ```bash
   tailscale serve --bg http://127.0.0.1:1234
   ```

   Si el comando `tailscale` no existe, usa la ruta de la app:
   `/Applications/Tailscale.app/Contents/MacOS/Tailscale serve --bg http://127.0.0.1:1234`.
   Muestra una dirección como `https://mi-mac.tu-red.ts.net`.
3. En la aplicación: plantilla **Servidor o proveedor compatible con OpenAI**,
   - URL base: `https://mi-mac.tu-red.ts.net/v1`
   - Identificador: el que muestra LM Studio (por ejemplo `qwen2.5-coder-7b-instruct`)
   - Dónde se procesan los datos: **Servidor propio**
   - Sin clave y con precios 0.
4. Pulsa **Probar**. Tu Mac tiene que estar encendido y con LM Studio en marcha.

Para dejar de publicarlo: `tailscale serve --https=443 off`. Si quieres que solo el
servidor (y no tus otros dispositivos) pueda llegar a LM Studio, limítalo en el panel de
Tailscale, **Access controls**.

## 8. Laboratorio

En la aplicación, **Hallazgos e informes → Laboratorio**: **Comprobar Docker**,
**Preparar** (descarga las imágenes, una vez) y **Arrancar**. Juice Shop corre en una red
interna sin salida a internet y sin puertos publicados, también en el servidor.

## 9. Uso diario y mantenimiento

| Tarea | Cómo |
|---|---|
| Abrir la aplicación | `https://security-lab.tu-red.ts.net` desde un dispositivo de tu tailnet |
| Actualizar a una versión nueva | `cd ~/security-lab && git pull`, luego `sudo bash deploy/cloud/setup.sh instalar` |
| Guardar el checkpoint de auditoría | `sudo bash ~/security-lab/deploy/cloud/setup.sh checkpoint` y guarda la línea **fuera del servidor** |
| Ver el estado o los logs | `systemctl status security-lab` · `journalctl -u security-lab -n 100` |
| Ahorrar costo | Apaga la máquina desde el panel del proveedor cuando no la uses |
| Revisar dependencias | `cd /opt/security-lab && sudo -u securitylab -H make audit-deps` |

El sistema instala solo las actualizaciones de seguridad. Tus datos están en
`/var/lib/securitylab/.security-lab` (solo los lee el usuario `securitylab`).

## 10. Medidas de seguridad y riesgos

| Medida | Qué evita |
|---|---|
| La aplicación escucha solo en `127.0.0.1` y se publica con `tailscale serve` | Que alguien de internet la abra (no tiene login) |
| Cortafuegos que deniega todo lo entrante salvo Tailscale, y sin reglas en el proveedor | Ataques a la máquina desde internet |
| Funnel nunca se activa (y `comprobar` lo vigila) | Publicar la aplicación en internet por error |
| Servicio con usuario sin privilegios, sin shell y con systemd endurecido | Que un fallo en la aplicación dé control de la máquina |
| Actualizaciones de seguridad automáticas | Vulnerabilidades conocidas del sistema |
| `uv` y Docker verificados (SHA-256, repositorio firmado) | Instalar binarios alterados |
| Claves guardadas sin eco, con permisos 0600 | Que queden en el historial o las lea otro usuario |
| Claves dedicadas con límite de gasto | Que un abuso te cueste dinero sin enterarte |
| Checkpoint de auditoría fuera del servidor | Que una reescritura del registro pase desapercibida |

Riesgos que quedan (ver [MODELO_AMENAZAS.md](MODELO_AMENAZAS.md), amenazas T26–T31):
quien acceda a tu cuenta de Tailscale o a un dispositivo de tu tailnet llega a la
aplicación; el grupo `docker` equivale a administrador en el servidor; y lo que se envía
a un proveedor externo sale de tu control (por eso los secretos se ocultan antes).

## Solución de problemas

| Síntoma | Causa probable |
|---|---|
| `setup.sh tailscale` dice que HTTPS no está habilitado | Activa *HTTPS Certificates* en el panel de Tailscale (DNS) |
| La página carga pero se queda "Connecting" | Abre la dirección `https://…ts.net`, no la IP; revisa `journalctl -u security-lab` |
| "Probar" falla con LM Studio | Servidor de LM Studio detenido, Mac dormido, o `tailscale serve` sin ejecutar en el Mac |
| Error de formato con un modelo local | En la ficha del modelo, *Salida estructurada* → "Por instrucciones" |
| `comprobar` marca ufw inactivo | Ejecuta `setup.sh cerrar` conectado por Tailscale |
