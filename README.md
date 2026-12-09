# Security Lab

Herramienta **local** con dos objetivos:

1. **Auditoría defensiva** de aplicaciones propias o expresamente autorizadas.
2. **Laboratorio experimental** para comparar modelos de IA abiertos y cerrados
   en tareas de seguridad (detección, clasificación, deduplicación, priorización
   y remediación), con resultados reproducibles.

> Estado: **fases 0, 1 y 2 completadas**: base del proyecto, registro de auditoría,
> interfaz con 5 secciones, proyectos y alcance autorizado con aprobación humana,
> importación y deduplicación de resultados de Semgrep, Trivy y OWASP ZAP. Ver [docs/ARQUITECTURA.md](docs/ARQUITECTURA.md)
> para la arquitectura y el plan completo.

## Requisitos (macOS)

| Requisito | Para qué | Instalación |
|---|---|---|
| macOS 13 o superior (Apple Silicon o Intel) | | |
| [Homebrew](https://brew.sh) | instalar el resto | ver la web de Homebrew |
| `uv` | Python y dependencias (instala Python 3.12 automáticamente) | `brew install uv` |
| `make` y `git` | comandos del proyecto | `xcode-select --install` |
| Docker Desktop *(a partir de la fase 6)* | laboratorio aislado con OWASP Juice Shop | `brew install --cask docker` |
| Ollama *(opcional, fase 3)* | modelos locales pequeños | `brew install ollama` |

Con 16 GB de RAM, los modelos locales razonables son de hasta ~8B parámetros
cuantizados. Los modelos grandes se usarán a través de proveedores remotos o de
un servidor de inferencia propio: la aplicación no asume que se ejecutan en tu
equipo.

## Instalación

```bash
git clone https://github.com/facundogregorini-lab/security-lab.git
```

```bash
cd security-lab && make install
```

`make install` crea el entorno virtual, instala las dependencias e inicializa los
datos en `~/.security-lab/` (base de datos SQLite, clave de auditoría y anclas,
todo con permisos solo para tu usuario). Para usar otra carpeta, define
`SECURITY_LAB_HOME`.

## Uso

```bash
make start    # inicia en segundo plano → http://localhost:8501
make open     # abre el navegador
make status   # ¿está en marcha?
make stop     # detiene la aplicación
```

La interfaz solo escucha en `127.0.0.1`: no es accesible desde otros equipos.

## Secciones de la interfaz

1. **Dashboard**: estado general e integridad del registro de auditoría.
2. **Proyectos y alcance**: proyectos propios, entornos (laboratorio o autorizado), solicitudes
   de ampliación con aprobación humana, revocación y comprobación de destinos.
3. **Experimentos**: modalidades, ejecuciones y comparación de modelos *(fase 5)*.
4. **Hallazgos e informes**: importación de Semgrep (JSON/SARIF), Trivy (JSON) y OWASP ZAP
   (JSON/XML); filtros, detalle, duplicados, informes y exportación (Markdown, CSV, JSON).
5. **Modelos y configuración**: proveedores de IA *(fase 3)*, configuración y auditoría.

## Alcance autorizado

Ninguna prueba puede ejecutarse contra un destino que no esté aprobado. El flujo es:

1. Crea un proyecto y un entorno (*laboratorio aislado* o *entorno autorizado*).
2. En **Solicitudes**, pide incluir un destino (host, prefijo de URL, rango CIDR o
   directorio de código) e indica qué tipos de prueba necesitas.
3. Aprueba la solicitud confirmando que tienes autorización, que no es producción y que
   no hay credenciales reales.
4. Usa **Comprobar destino** para ver qué permitiría el sistema y por qué.

## Hallazgos

Genera los informes con tus herramientas y súbelos en **Hallazgos e informes → Importar**:

```bash
semgrep scan --config auto --json -o semgrep.json
```

```bash
trivy fs --format json -o trivy.json .
```

```bash
zap-baseline.py -t http://127.0.0.1:3000 -J zap.json
```

Para probar sin herramientas, usa **Cargar datos sintéticos**: son informes de ejemplo al
estilo de OWASP Juice Shop, con resultados etiquetados. Para regenerarlos en
`data/synthetic/`, ejecuta `make synthetic`.

## Registro de auditoría

Todas las operaciones se registran en un log de solo anexado con HMAC
encadenado y anclas en un fichero aparte. Es **evidente ante manipulaciones,
no inmutable**: quien controle tu cuenta de usuario podría reescribirlo entero.
Para detectar también ese caso, guarda de vez en cuando el checkpoint fuera
del equipo y contrástalo:

```bash
make checkpoint
```

```bash
uv run security-lab verify-audit --checkpoint "<seq>:<hash>"
```

## Desarrollo

```bash
make test           # todos los tests
make test-security  # solo invariantes de seguridad
make check          # lint + tipos + tests
```

## Límites de uso

- Solo aplicaciones propias o con autorización expresa.
- Las pruebas dinámicas solo se ejecutan contra laboratorios locales aislados o
  entornos autorizados explícitamente; ampliar el alcance requiere aprobación humana.
- Los modelos de IA nunca ejecutan comandos ni acceden a la red, la terminal o
  credenciales: solo devuelven datos estructurados que se validan.
- Nada se despliega públicamente.
