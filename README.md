# Security Lab

Herramienta **local** con dos objetivos:

1. **Auditoría defensiva** de aplicaciones propias o expresamente autorizadas.
2. **Laboratorio experimental** para comparar modelos de IA abiertos y cerrados
   en tareas de seguridad (detección, clasificación, deduplicación, priorización
   y remediación), con resultados reproducibles.

> Estado: **fases 0 a 5 completadas**: base del proyecto, registro de auditoría,
> interfaz con 5 secciones, proyectos y alcance autorizado con aprobación humana,
> importación y deduplicación de resultados de Semgrep, Trivy y OWASP ZAP, y pasarela de
> modelos de IA (Ollama, servidores compatibles con OpenAI, OpenAI y Anthropic) con
> ocultación de secretos, coste y caché, y análisis con IA (clasificación de hallazgos y
> revisión de código en solo lectura) cuyos resultados son sugerencias que revisa una
> persona; y experimentos repetibles con métricas frente a una verdad de referencia.
> Ver [docs/ARQUITECTURA.md](docs/ARQUITECTURA.md)
> para la arquitectura y el plan completo.

## Requisitos (macOS)

| Requisito | Para qué | Instalación |
|---|---|---|
| macOS 13 o superior (Apple Silicon o Intel) | | |
| [Homebrew](https://brew.sh) | instalar el resto | ver la web de Homebrew |
| `uv` | Python y dependencias (instala Python 3.12 automáticamente) | `brew install uv` |
| `make` y `git` | comandos del proyecto | `xcode-select --install` |
| Docker Desktop *(a partir de la fase 6)* | laboratorio aislado con OWASP Juice Shop | `brew install --cask docker` |
| Ollama *(opcional)* | modelos locales pequeños | `brew install ollama` |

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

## En un servidor privado en la nube

También puede ejecutarse en un servidor tuyo (Ubuntu 24.04) accesible **solo desde tus
dispositivos** por Tailscale, sin nada publicado en internet. Desde ahí se conectan los
modelos por API (Anthropic, OpenAI…), tus servidores de modelos y LM Studio en tu Mac.
Guía paso a paso: [docs/DESPLIEGUE_CLOUD.md](docs/DESPLIEGUE_CLOUD.md).

```bash
sudo bash deploy/cloud/setup.sh instalar
```

## Secciones de la interfaz

1. **Dashboard**: estado general e integridad del registro de auditoría.
2. **Proyectos y alcance**: proyectos propios, entornos (laboratorio o autorizado), solicitudes
   de ampliación con aprobación humana, revocación y comprobación de destinos.
3. **Experimentos**: experimentos con condiciones congeladas, repeticiones, métricas,
   comparación entre modelos y exportación.
4. **Hallazgos e informes**: importación de Semgrep (JSON/SARIF), Trivy (JSON) y OWASP ZAP
   (JSON/XML); filtros, detalle, duplicados, análisis con IA, laboratorio Docker, informes y
   exportación (Markdown, CSV, JSON).
5. **Modelos y configuración**: alta, prueba y activación de modelos, consumo y coste,
   configuración y auditoría.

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

## Modelos de IA

En *Modelos y configuración → Modelos* se añaden modelos sin tocar el código, a partir de
una plantilla:

| Plantilla | Dónde se procesan los datos | Clave |
|---|---|---|
| Ollama en este Mac (`http://127.0.0.1:11434`) | en esta máquina | no |
| Servidor o proveedor compatible con OpenAI (vLLM, LM Studio, llama.cpp, servidor propio, proveedores remotos de modelos abiertos) | servidor propio o tercero | opcional |
| OpenAI | tercero | sí |
| Anthropic | tercero | sí |

Con 16 GB de RAM, en local son viables modelos de 7–8 B cuantizados, por ejemplo:

```bash
ollama pull qwen2.5-coder:7b
```

Los modelos mayores, abiertos o cerrados, se usan a través de un servidor propio o de un
proveedor remoto, con las mismas métricas.

**Claves.** La aplicación guarda solo el *nombre* de la variable (p. ej. `ANTHROPIC_API_KEY`),
nunca su valor. El valor se lee en el momento de cada llamada, del entorno o del fichero
`~/.security-lab/secrets.env` (una línea `NOMBRE=valor` por clave). Ese fichero debe tener
permisos 600; si no, se rechaza:

```bash
chmod 600 ~/.security-lab/secrets.env
```

**Qué se envía.** Antes de cada llamada, también a modelos locales, se ocultan los secretos
del contenido (claves conocidas, contraseñas asignadas en el código, cadenas aleatorias
largas) y se sustituyen por marcadores `[[SECRETO_n]]`. Por defecto, solo los modelos locales
y propios pueden recibir código fuente; para un proveedor externo hay que activarlo
expresamente en su ficha. Los modelos no tienen herramientas y su respuesta solo se acepta
como JSON que cumpla el esquema de la tarea.

**Coste.** Introduce el precio por millón de tokens de entrada y de salida de cada modelo
(0 en local). Cada llamada registra tokens, tiempo y coste; las respuestas repetidas salen de
la caché sin coste.

## Análisis con IA

En *Hallazgos e informes → Análisis con IA* eliges un modelo activo y una modalidad:

- **Herramientas + IA**: el modelo clasifica los hallazgos importados (verdadero o falso
  positivo, severidad, prioridad, CWE, remediación) y, si eliges una ruta de código
  autorizada, propone hallazgos nuevos.
- **IA sobre código propio**: el modelo lee el código, sin ver los resultados de las
  herramientas, y propone hallazgos.

Nada de lo que devuelve el modelo cambia los hallazgos ni el alcance: todo queda como
**sugerencia** que aceptas o rechazas. Un hallazgo propuesto que ya había detectado una
herramienta se marca como tal y no cuenta como detección del modelo. El código solo se
lee de rutas que hayas autorizado para *código estático*, sin seguir enlaces simbólicos.

Si el modelo tiene precios configurados, al pulsar **Ejecutar** se muestra primero el
coste máximo estimado (llamadas y tokens, suponiendo respuestas completas) y la ejecución
solo empieza al pulsar **Confirmar y ejecutar**. En *Experimentos* la estimación se
multiplica por el número de repeticiones.

Para probarlo sin código propio, abre *Código sintético de ejemplo* y pulsa **Generar y
solicitar autorización**; después aprueba la solicitud en *Proyectos y alcance*.

## Experimentos

1. En *Experimentos → Verdad de referencia*, carga la lista de vulnerabilidades conocidas
   del objetivo (JSON; el formato se muestra en la propia pestaña) o usa la sintética.
2. En *Nuevo*, elige modalidad, informes, modelo y ruta de código. Las condiciones quedan
   congeladas.
3. En *Experimentos*, ejecútalo con varias repeticiones. Cada una guarda su manifiesto de
   reproducibilidad y sus métricas, y puedes valorar de 1 a 5 sus recomendaciones.
4. En *Comparación*, compara modalidades y modelos (media ± desviación) y exporta.

Una vulnerabilidad solo se atribuye al modelo si ninguna herramienta del conjunto de
datos la detectó. La verdad de referencia nunca se envía al modelo.

## Laboratorio Docker

Requiere Docker Desktop. El laboratorio levanta **OWASP Juice Shop** en una red interna
de Docker **sin salida a Internet ni puertos publicados**, y ejecuta ZAP, Semgrep y Trivy
como contenedores efímeros con comandos fijos (el modelo nunca ejecuta nada).

```bash
make lab-prepare   # descarga las imágenes y la base de datos de Trivy (requiere Internet)
make lab-up        # arranca Juice Shop y espera a que esté sano
make lab-down      # lo detiene y elimina
```

Después, en *Hallazgos e informes → Laboratorio*:

1. **Solicitar autorización** para `http://juice-shop:3000/` (pasivo; el escaneo activo
   es una ampliación aparte) y apruébala en *Proyectos y alcance*.
2. **Escanear** con ZAP (baseline o, si se aprobó, completo), o lanzar Semgrep y Trivy
   sobre una ruta de código autorizada (montada en solo lectura y sin red).
3. Los informes se importan solos como hallazgos con origen `lab`, y el historial
   muestra el comando exacto de cada acción. El tiempo de las herramientas se suma a las
   métricas de los experimentos.

Juice Shop es deliberadamente vulnerable: no le publiques puertos ni lo conectes a otras
redes. Las imágenes van fijadas por etiqueta y digest (multiarquitectura, válidas en Mac
con Apple Silicon) y `lab-prepare` registra sus digests en la auditoría. Las
herramientas corren con el sistema de archivos en solo lectura.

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
make audit-deps     # vulnerabilidades conocidas en las dependencias (con internet)
```

## Seguridad

- [docs/MODELO_AMENAZAS.md](docs/MODELO_AMENAZAS.md): activos, fuentes de amenaza,
  fronteras de confianza y 31 amenazas con su mitigación, los tests que la verifican y
  el riesgo residual. Un test comprueba que todos los tests citados existen.
- [docs/ARQUITECTURA.md](docs/ARQUITECTURA.md): invariantes de seguridad, diseño y
  registro de cada fase.

## Límites de uso

- Solo aplicaciones propias o con autorización expresa.
- Las pruebas dinámicas solo se ejecutan contra laboratorios locales aislados o
  entornos autorizados explícitamente; ampliar el alcance requiere aprobación humana.
- Los modelos de IA nunca ejecutan comandos ni acceden a la red, la terminal o
  credenciales: solo devuelven datos estructurados que se validan.
- Nada se despliega públicamente: en la nube, solo en un servidor privado accesible por
  Tailscale.
