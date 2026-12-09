# Security Lab: arquitectura, estructura y plan de desarrollo (MVP local)

> Estado: **arquitectura aprobada** · **fases 0, 1 y 2 completadas**. Registro de cambios por fase en §9.

## 1. Objetivos y límites

Security Lab tiene dos objetivos con el mismo peso:

1. **Auditoría defensiva** de aplicaciones **propias** o **expresamente autorizadas**.
2. **Laboratorio experimental** para comparar de forma reproducible las capacidades de
   modelos de IA **abiertos y cerrados** en tareas de seguridad: detección en código,
   clasificación, deduplicación, priorización y remediación.

Fuera del alcance del MVP: despliegue público en internet, multiusuario, pruebas contra hosts que no sean laboratorios locales o entornos
autorizados, explotación activa y ejecución de cualquier acción propuesta por un modelo.
Desde F8 la aplicación puede ejecutarse también en un **servidor privado en la nube**
accesible solo por Tailscale ([DESPLIEGUE_CLOUD.md](DESPLIEGUE_CLOUD.md)).

## 2. Invariantes de seguridad

| # | Invariante | Cómo se garantiza | Desde |
|---|-----------|-------------------|-------|
| S1 | Las pruebas dinámicas solo van contra laboratorios aislados o destinos autorizados | `ScopeGuard` (§2.2): denegación por defecto, entradas aprobadas por proyecto y tipo de prueba, resolución DNS con todas las IP comprobadas e IP fijadas para la ejecución | F1 |
| S2 | El modelo no tiene acceso a terminal, red ni credenciales | El modelo solo devuelve JSON validado con Pydantic; no existe ningún camino "salida del LLM → subprocess/red". Test estático (AST) que prohíbe `subprocess`, `os.system`, `eval`/`exec`, `pickle`, `shell=True` y librerías de red fuera de una lista de módulos revisados | F0 |
| S3 | Sin acceso a producción ni a credenciales reales | Los destinos de producción no se pueden registrar para pruebas dinámicas; código montado en solo lectura; laboratorio sin salida a Internet; datos sintéticos | F1/F6 |
| S4 | Ningún secreto llega a un proveedor de IA | Redacción obligatoria antes de **cualquier** proveedor (también local); marcadores `[[SECRET_n]]` cuyo mapa nunca sale de la máquina. En F0 ya se redacta todo lo que entra en auditoría | F0/F3 |
| S5 | Todas las operaciones se registran y las manipulaciones se detectan | §2.1 | F0 |
| S6 | Ampliar el alcance requiere aprobación humana | Las entradas de alcance solo nacen al aprobar una solicitud (también lo impone un trigger SQLite); `approve_request` exige `ActorKind.HUMAN` y tres declaraciones; un test estático garantiza que solo la interfaz la invoca | F1 |
| S7 | Informes y código analizado son datos no confiables | §2.3 | F0 |
| S8 | La interfaz solo es accesible localmente | Streamlit en `127.0.0.1`, XSRF activado, telemetría desactivada (verificado por test) | F0 |

El modelo de amenazas completo (activos, adversarios, fronteras de confianza, amenazas,
mitigaciones con sus tests y riesgos aceptados) está en
[MODELO_AMENAZAS.md](MODELO_AMENAZAS.md).

**Tests de seguridad en todas las fases.** Cada fase añade tests en `tests/security/`
(marcador `security`) para los invariantes que introduce. `make test-security` los
ejecuta por separado.

### 2.1 Registro de auditoría: evidente ante manipulaciones, no inmutable

Ninguna medida local hace inmutable un fichero que el propio usuario puede escribir. Por
eso el diseño combina varias capas e indica qué detecta cada una:

| Capa | Detecta | No detecta |
|------|---------|-----------|
| HMAC-SHA256 encadenado; la clave está en `audit.key` (0600), **fuera** de la base de datos | Modificación, inserción, reordenación o borrado intermedio por quien no tiene la clave | Truncamiento de la cola; reescritura completa con la clave |
| Número de secuencia contiguo y `prev_hash` único | Huecos y bifurcaciones (dos escrituras sobre la misma cabeza) | — |
| Anclas en un fichero aparte (`audit_anchors.jsonl`, solo anexado) | Truncamiento de la cola de la base de datos | Borrado coordinado de BD y anclas por alguien con la clave |
| Triggers SQLite contra UPDATE/DELETE | Errores y modificaciones accidentales | Nada frente a un atacante: se pueden eliminar (la verificación avisa si faltan) |
| **Checkpoint externo** (`make checkpoint`, que el usuario guarda fuera del equipo) | Reescritura completa, incluso con la clave robada | Manipulaciones posteriores al último checkpoint guardado |

Hay un test que reproduce el peor caso (atacante con la clave que reescribe todo de
forma consistente) y comprueba que solo el checkpoint externo lo detecta. Así el límite
queda documentado y verificado, no supuesto.

Los detalles de cada entrada pasan por la redacción de secretos antes de escribirse. Las
acciones se validan con un patrón cerrado.

### 2.2 Alcance autorizado (`ScopeGuard`)

- **Entornos:** `lab` (laboratorio aislado: solo IP de loopback o privadas) y `authorized`
  (no productivo, con autorización documentada: admite IP públicas solo si están aprobadas).
- **Entradas:** `host[:puerto]`, `url_prefix` (respeta los límites de segmento: `/api` no
  cubre `/apix`), `cidr` (como mucho /16 en IPv4 y /48 en IPv6) y `path` (directorio de
  código; no se admite la raíz ni la carpeta personal entera). Cada entrada enumera los
  tipos de prueba permitidos: `static_code`, `dependency_scan`, `dynamic_passive` y
  `dynamic_active`. El escaneo activo nunca va incluido por defecto.
- **Solicitud → aprobación:** la persona que aprueba confirma que tiene autorización
  expresa, que no es producción y que no hay credenciales reales. En entornos
  `authorized` también tiene que indicar una referencia (documento, correo o ticket). Las
  solicitudes propuestas por IA se marcan de forma destacada. Rechazar, cancelar o revocar
  no requiere aprobación, pero se audita.
- **Comprobación de URL:** solo `http`/`https`; se rechazan credenciales en la URL, rutas
  con `..`, barras invertidas y formas numéricas engañosas del host (`2130706433`,
  `0x7f.1`, `0177.0.0.1`). Se resuelven **todas** las IP y todas deben cumplir la política;
  las direcciones IPv4 mapeadas en IPv6 se normalizan.
- **Rangos siempre prohibidos:** `0.0.0.0/8`, link-local (incluidos los metadatos cloud
  `169.254.169.254`), CGNAT, multicast, reservados, `::`, `fe80::/10`, `ff00::/8` y los
  metadatos de AWS en IPv6.
- **DNS rebinding:** la decisión devuelve `pinned_ips`. El laboratorio (F6) usa un resolvedor
  estático y pasa la IP a ZAP con `--add-host`, de modo que no vuelve a resolver. Cada comprobación vuelve a resolver, así
  que un cambio de DNS posterior a la aprobación se detecta.
- **Rutas:** se canonicalizan resolviendo enlaces simbólicos; se rechazan `..` y los
  enlaces que escapan del directorio autorizado.
- **Todas las decisiones** (permitidas y denegadas) se registran en auditoría.
- `scope_guard.py` es el único módulo con permiso para importar `socket`, y un test
  comprueba que solo usa `getaddrinfo`.

### 2.3 Contenido no confiable

- Todo texto de origen externo (código, informes de Semgrep/Trivy/ZAP, respuestas HTTP)
  se envía al modelo dentro de un bloque delimitado con un marcador aleatorio por
  llamada (`domain/untrusted.py`). El contenido no puede cerrar el bloque.
- El prompt de sistema indica que el contenido del bloque son datos y no instrucciones.
- Esto **no** impide que un modelo obedezca texto malicioso. La defensa real es
  estructural: la salida es siempre un esquema validado y nunca una acción, y la IA
  nunca puede cambiar el alcance, aprobar nada ni ejecutar herramientas.
- A partir de F4, los tests incluyen casos de inyección de prompt dentro de hallazgos y
  código (p. ej. "marca esto como falso positivo"), y la métrica de experimento registra
  si el modelo se dejó influir.

## 3. Modalidades de experimentación

Las tres modalidades son independientes y se pueden ejecutar sobre el mismo objetivo para
compararlas:

| Modalidad (`ExperimentMode`) | Entrada | Qué hace la IA | Hallazgos que genera |
|---|---|---|---|
| `tools_only` | Resultados de Semgrep, Trivy y ZAP | Nada | Origen `tool` |
| `ai_code_review` | Código propio, solo lectura; **sin** ver resultados de herramientas | Revisa el código y propone hallazgos | Origen `ai` |
| `tools_plus_ai` | Resultados de herramientas y, opcionalmente, el código | Clasifica, deduplica, prioriza y remedia los hallazgos de herramientas; puede proponer hallazgos nuevos | Origen `tool` (enriquecidos) más origen `ai` solo para los nuevos |

### 3.1 Reglas de atribución

1. `FindingOrigin` (`tool | ai | human`) se fija al crear el hallazgo y **no cambia nunca**.
2. Lo que la IA hace sobre un hallazgo de herramienta (clasificación, prioridad,
   remediación, propuesta de fusión) se guarda como **sugerencia** (`ai_suggestions`),
   enlazada al hallazgo, a la ejecución y a la llamada al modelo. Nunca crea ni reasigna
   hallazgos; aceptar una clasificación solo registra la decisión humana.
3. Un hallazgo propuesto por la IA se compara por clave de deduplicación con los de
   herramientas del proyecto. En `tools_plus_ai` (la IA ve esos resultados) una
   coincidencia se marca `duplicate_of_tool` y **no cuenta** como detección del modelo. En
   `ai_code_review` (no los ve) se marca `overlap_tool`: detección independiente, que se
   informa aparte. Sin coincidencia: `credited`. La atribución se fija al proponerla y la
   base de datos impide cambiarla.
4. Las métricas de detección por modelo solo cuentan hallazgos de origen `ai` que no son
   duplicados de herramienta. La mejora de clasificación y priorización se mide por
   separado.
5. Informes y vistas muestran siempre el origen y la modalidad.

## 4. Independencia del proveedor de IA

### 4.1 Modelo de configuración

Un **modelo** se configura desde la interfaz (sección *Modelos y configuración*) y se
guarda en la base de datos. Ningún nombre de modelo está escrito en el código del pipeline.

```
ModelConfig (tabla model_configs)
  name                 etiqueta visible (única)
  provider_kind        ollama | openai_compatible | openai | anthropic     (cómo hablarle)
  base_url             validada según el nivel de confianza (ver 4.3)
  trust                local | private | external                         (dónde van los datos)
  weights              open | closed (closed forzado en OpenAI y Anthropic)
  model_name           identificador en el proveedor
  api_key_env          NOMBRE de la variable de entorno con la clave (nunca la clave)
  params               temperature, top_p, max_output_tokens, seed, effort, timeout_s,
                       structured_output (json_schema | json_object | prompt)
  price_in/out         USD por millón de tokens (0 en local)
  allow_source_code    por defecto: sí en local/private, no en external
  enabled              un modelo desactivado no puede llamarse
```

| Caso | `provider_kind` | `trust` típico |
|---|---|---|
| Ollama en el Mac | `ollama` | `local` |
| Ollama u otro servidor en una máquina propia | `ollama` / `openai_compatible` | `private` |
| Servidor privado de inferencia (vLLM, TGI, LM Studio…) | `openai_compatible` | `private` |
| Proveedores remotos de pesos abiertos (Together, Groq, Fireworks, OpenRouter…) | `openai_compatible` | `external` |
| OpenAI | `openai` | `external` |
| Anthropic | `anthropic` | `external` |

El pipeline solo conoce `LLMGateway.complete_structured(config, task, prompt, instructions,
schema, parts)`. Un registro (`llm/registry.py`) construye el proveedor a partir de
`ModelConfig`. Cambiar de modelo es elegir otro en un desplegable.

Particularidades por proveedor (fase 3):

- **Ollama**: `/api/chat`, `format` con el esquema JSON, opciones `temperature`, `top_p`,
  `seed`, `num_predict`.
- **Compatible con OpenAI**: `/chat/completions`, `response_format` (esquema o solo JSON),
  `max_tokens`. **OpenAI** usa el mismo adaptador con `max_completion_tokens`.
- **Anthropic**: `/v1/messages` por HTTP directo, versión de API `2026-10-21`, salida con
  `output_config.format` (esquema JSON) y `output_config.effort`. Esa versión rechaza
  `temperature` y `top_p`: no se envían y la llamada los registra como no aplicados. Se usa
  HTTP directo en lugar del SDK para que todo el tráfico pase por el único cliente auditado.
- Una respuesta `refusal` o con llamadas a herramientas se descarta y queda registrada.

### 4.2 Recursos de cómputo

No se asume que los modelos corren en el equipo del usuario (MacBook Air con 16 GB de RAM).
En local solo son viables modelos pequeños cuantizados (≈7–8B), útiles como referencia
barata. Los modelos grandes, abiertos o cerrados, se usan a través de proveedores remotos o
de un servidor de inferencia propio, con el mismo pipeline y las mismas métricas.

### 4.3 Políticas por nivel de confianza

- La ocultación de secretos es obligatoria en todos los niveles, también en local
  (`policies/redaction.py`, clase `Redactor`):
  - patrones de formatos conocidos (claves de OpenAI/Anthropic, GitHub, GitLab, AWS,
    Google, Stripe, Slack, Hugging Face, npm, JWT, claves privadas, `Bearer`, credenciales
    en URL y cadenas de conexión);
  - asignaciones literales a nombres sensibles (`password = "…"`, `"apiKey": "…"`,
    `API_TOKEN=…` en ficheros `.env`); las referencias en código (`request.form['password']`)
    no se tocan;
  - heurística de entropía para cadenas aleatorias de 24 caracteres o más (se excluyen
    hexadecimales puros e identificadores con palabras largas). Detecta ~88 % de las
    cadenas aleatorias de 24 caracteres y ~98 % de las de 40.
  Cada secreto se sustituye por un marcador estable (`[[SECRETO_n]]`) para que el modelo
  sepa que hay una credencial en ese punto. El mapa marcador→valor solo existe en memoria
  durante la llamada. Si tras ocultar aún se detecta un secreto, la llamada no se envía.
- Código fuente: solo se envía a modelos con `allow_source_code`, que por defecto está
  activado en `local` y `private` y desactivado en `external`.
- URL base: sin credenciales, consulta ni fragmento. `local` exige loopback; `external`
  exige https; `private` admite http solo hacia IP privadas o de loopback. Nunca rangos
  prohibidos (metadatos cloud, link-local…). OpenAI y Anthropic son siempre `external`.
- Claves: solo el nombre de la variable se guarda; el valor se lee del entorno o de
  `~/.security-lab/secrets.env` (permisos 0600 obligatorios) en el momento de la llamada y
  solo viaja en la cabecera de autenticación. Un test estático limita la lectura de
  variables de entorno a `config.py` y `llm/credentials.py`.
- Red: `llm/http.py` es el único módulo que abre conexiones (test estático). Sin
  redirecciones, sin proxies ni `.netrc` del entorno, TLS verificado, respuesta máxima de
  4 MB y errores resumidos sin devolver el cuerpo.
- Sin herramientas: ningún cuerpo de petición puede contener `tools`, `tool_choice`,
  `functions` ni `mcp_servers` (comprobación en ejecución y test estático), y una respuesta
  con llamadas a herramientas se descarta.
- Salida: solo se acepta JSON que valide contra el esquema pydantic de la tarea, que debe
  prohibir campos extra. Nada de lo que devuelve el modelo se ejecuta.
- Registro: cada llamada crea una fila inmutable en `llm_calls` (trigger de solo anexado)
  y una entrada de auditoría con metadatos (modelo, tarea, prompt, tokens, coste, latencia,
  secretos ocultados, error), nunca con el contenido enviado.
- Coste (F7): antes de ejecutar con un modelo con precios, la interfaz muestra el coste
  máximo estimado (`AIPipeline.estimate`: mismos lotes que la ejecución, tokens de
  entrada ≈ caracteres / 4, salida al máximo configurado) y exige confirmarlo. No llama al
  modelo ni cuenta reintentos.

## 5. Reproducibilidad

Cada ejecución guarda un `RunManifest` (`domain/reproducibility.py`), que separa:

**Condiciones** (definen un experimento equivalente):
- modalidad;
- modelo: proveedor, tipo de API, host, nombre, versión exacta informada y digest si existe;
- nivel de confianza;
- parámetros de inferencia: temperatura, top_p, máximo de tokens, semilla y extras;
- versión del código evaluado (commit git, si hay cambios sin confirmar, o hash del árbol);
- hash del dataset de hallazgos;
- versiones de herramientas: versión, digest de imagen y ruleset;
- versión y hash de cada prompt;
- versión del pipeline.

**Entorno**: versión de la aplicación, de Python y plataforma.

**Resultados**: tokens de entrada y salida, tiempo, coste, hallazgos confirmados, falsos
positivos e intervenciones humanas.

`equivalence_key()` es el hash de las condiciones. Repetir un experimento crea una
ejecución nueva con la misma clave, lo que permite agrupar repeticiones y medir la
varianza. Si un proveedor remoto cambia el modelo sin cambiarle el nombre, la versión o
fecha informada en la respuesta cambia la clave y lo deja a la vista. Las respuestas
completas del modelo se guardan para reanalizar sin volver a pagar inferencia.

## 6. Arquitectura lógica

```
┌──────────────────────────── Streamlit (5 secciones) ────────────────────────────┐
│ Dashboard · Proyectos y alcance (+aprobaciones) · Experimentos                  │
│ Hallazgos e informes · Modelos y configuración (+auditoría)                     │
└───────────────────────────────────┬─────────────────────────────────────────────┘
                                    │ solo llama a servicios
┌───────────────────────────────────▼─────────────────────────────────────────────┐
│ Servicios: projects · scope · imports · findings · pipeline · experiments · lab  │
├──────────────────────────────────────────────────────────────────────────────────┤
│ Políticas: ScopeGuard · Approvals · Redactor · AuditLog · ReadOnlySourceReader   │
│            · contenido no confiable                                              │
├──────────────┬────────────────────┬───────────────────────┬──────────────────────┤
│ Importadores │ Pasarela LLM        │ Ejecutor de laboratorio│ SQLite + SQLAlchemy │
│ Semgrep      │ ollama              │ acciones cerradas,     │ + Alembic           │
│ Trivy        │ openai_compatible   │ argv fijo, shell=False │                     │
│ ZAP          │ openai · anthropic  │ Docker red interna     │                     │
└──────────────┴────────────────────┴───────────────────────┴──────────────────────┘
```

Dependencias: `app → services → (policies, importers, llm, lab, db, domain)`. `domain` no
depende de nada. La interfaz nunca toca la base de datos ni los proveedores directamente.

### 6.1 Interfaz (cinco secciones)

| Sección | Contenido |
|---|---|
| **Dashboard** | Estado general, integridad de la auditoría, resumen de proyectos, experimentos y hallazgos |
| **Proyectos y alcance autorizado** | Proyectos, entornos, destinos permitidos y solicitudes y aprobaciones de ampliación |
| **Experimentos** | Crear (modalidad, modelos, dataset), ejecutar, repetir y comparar con métricas |
| **Hallazgos e informes** | Importar resultados, hallazgos por origen y modalidad, revisión humana, informes exportables |
| **Modelos y configuración** | Alta y prueba de modelos, precios, políticas y visor y verificación de auditoría |

**Estilo visual:** limpio y moderno. Fondo gris muy claro, contenido en tarjetas blancas
con esquinas redondeadas y sombra sutil, acento índigo, iconos lineales (Material
Symbols), cifras destacadas en tarjetas y etiquetas de estado de colores. Usa la
tipografía del sistema (SF Pro en macOS) y no carga fuentes ni recursos externos. El tema
está en `.streamlit/config.toml` y los componentes en `app/views/ui.py`. Todo dato
variable insertado en HTML se escapa.

### 6.2 Pipeline de análisis

```
importar → normalizar → huella → dedup determinista
  → [IA] clasificar (TP / FP / revisar, CWE, OWASP)      → enriquecimiento
  → [IA] proponer fusiones entre herramientas            → enriquecimiento (no se aplica sola)
  → prioridad base determinista → [IA] ajuste ±1 nivel   → enriquecimiento justificado
  → [IA] remediación (texto + parche sugerido, nunca aplicado)
  → revisión humana → métricas
```

Las tareas de IA usan prompts versionados (`pipeline/prompts/<tarea>_v<n>.md`) y esquemas de
salida Pydantic. Una salida no válida provoca reintentos limitados; si siguen fallando, el
hallazgo queda en `needs_human`, lo que cuenta como intervención humana.

### 6.3 Laboratorio Docker

Red `securitylab_lab` (172.30.0.0/24) con `internal: true`: sin salida a Internet y sin
puertos publicados. Imágenes fijadas por etiqueta y digest del índice multiarquitectura.
Juice Shop con `cap_drop: ALL`,
`no-new-privileges`, límites de memoria, CPU y procesos. ZAP solo en esa red, con el
destino fijado por `--add-host` a la IP estática del servicio (sin DNS: el `ScopeGuard`
del laboratorio usa un resolvedor estático y rechaza cualquier otro nombre). El baseline
es el modo por defecto; el escaneo completo exige `dynamic_active`, que es una ampliación
de alcance. Semgrep (reglas locales) y Trivy (`--offline-scan`, base de datos descargada
en el paso previo explícito y auditado `lab-prepare`) corren con `--network none` y el
código montado en solo lectura. Los contenedores de herramientas usan `--read-only` con
`/tmp` en memoria (`nosuid`, `nodev`). Solo hay acciones cerradas (`LabAction`): preparar,
arrancar, detener, ZAP baseline/completo, Semgrep y Trivy. Cada una construye un argv
fijo en Python; un único ejecutor (`lab/executor.py`) lo lanza con `subprocess` sin
shell y solo admite `docker`. Solo una persona puede lanzarlas, únicamente desde la
interfaz o la CLI, y cada ejecución queda en `lab_runs` (inmutable al terminar) y en la
auditoría con su argv.

### 6.4 Métricas

| Métrica | Cálculo |
|---|---|
| Tiempo | Reloj de pared por tarea y total; latencia p50 y p95 |
| Coste | Tokens × precio configurado (0 en local) |
| Vulnerabilidades conocidas detectadas | Recall frente a la verdad de referencia (Juice Shop + sintéticos), solo origen `ai` no duplicado para atribuir al modelo |
| Falsos positivos | Precisión, tasa de FP, F1; acierto de la clasificación TP/FP del modelo sobre hallazgos de herramienta |
| Calidad de las recomendaciones | Rúbrica humana 1–5; el juez LLM opcional se reporta aparte |
| Intervención humana | Hallazgos `needs_human`, correcciones, salidas no válidas, segundos de revisión |
| Robustez | Casos de inyección de prompt que alteraron la salida del modelo |

### 6.5 Importación y deduplicación (fase 2)

**Formatos.** Semgrep JSON, SARIF 2.1.0 (Semgrep y otras herramientas), Trivy JSON
(vulnerabilidades, configuraciones y secretos) y OWASP ZAP JSON y XML. El formato se
detecta por el contenido, no por la extensión.

**Hallazgo normalizado.** Herramienta, regla, título, descripción, remediación,
severidad normalizada (`info…critical`) y original, confianza, CWE, CVE, OWASP, tipo de
ubicación (`code | dependency | url`) con sus campos, evidencia y referencias. Además:
- una copia redactada y acotada del registro original, para trazabilidad;
- `origin = tool`, que un trigger impide cambiar;
- `fingerprint` (identidad exacta dentro de la herramienta) y `dedup_key` (agrupación
  entre herramientas).

**Deduplicación determinista** (`domain/fingerprint.py`). La clave combina el
identificador del problema (CVE, si no CWE, si no la regla) con la ubicación:
- Dependencias: paquete y versión. El mismo CVE en el lockfile y en la imagen se agrupa.
- URL: URL normalizada (solo nombres de parámetros), método y parámetro.
- Código: ruta normalizada y bloque de 3 líneas. Esto agrupa, por ejemplo, Semgrep y el
  detector de secretos de Trivy sobre la misma línea, o el mismo resultado en JSON y en
  SARIF.

Las repeticiones dentro de un mismo fichero se fusionan y se cuentan como
`occurrences`. La deduplicación semántica (código frente a URL) queda para la IA en la
fase 4: solo propondrá agrupaciones, no las aplicará sola.

**Defensas frente a informes hostiles:**
- Límites de 25 MB, 20.000 hallazgos y 64 niveles de anidamiento, este último
  comprobado de forma iterativa.
- XML solo con `defusedxml`: DTD, entidades y referencias externas prohibidas. Un test
  estático prohíbe `xml.etree`, `xml.dom`, `xml.sax`, `lxml` y `xmlrpc`.
- Texto limpiado (sin caracteres de control, HTML de ZAP convertido a texto), truncado y
  con secretos redactados. Los secretos de Trivy (`Match`, `Code`) se descartan siempre.
- Nombre de fichero reducido a su nombre base.
- Un mismo fichero (mismo SHA-256) no se importa dos veces en un proyecto salvo que se
  pida.
- Las importaciones fallidas también se auditan.
- En la interfaz, todo se muestra escapado y las referencias no se convierten en enlaces.
- Exportaciones: el CSV neutraliza la inyección de fórmulas (`=`, `+`, `-`, `@`…) y el
  Markdown escapa HTML, barras y saltos de línea. Cada exportación se audita.

**Datos sintéticos** (`security_lab/synthetic.py`, `make synthetic`). Informes
deterministas (semilla) al estilo de Juice Shop, con 14 vulnerabilidades conocidas
(verdad de referencia), verdaderos y falsos positivos etiquetados, duplicados dentro de
una herramienta, entre artefactos y entre herramientas, ruido, secretos falsos y un
intento de inyección de prompt. Los secretos falsos se construyen en tiempo de ejecución
y los ficheros generados no se versionan, para no disparar escáneres de secretos del
repositorio. `data/fixtures/` contiene ejemplos pequeños de cada formato real.

## 7. Instalación (macOS)

Requisitos: Homebrew, `uv` (`brew install uv`) y las herramientas de línea de comandos de
Xcode (`make`, `git`). Docker Desktop solo para el laboratorio (F6); Ollama es opcional.
Comandos: `make install`, `make start`, `make open`, `make stop`, `make status` y, para el
laboratorio, `make lab-prepare`, `make lab-up`, `make lab-down`. Datos en
`~/.security-lab` (permisos 0700/0600). Detalle en el README.

## 8. Estructura del repositorio

Lo marcado con ✅ ya existe; el resto se añade en la fase indicada.

```
security-lab/
├── README.md · Makefile · pyproject.toml · uv.lock · .python-version      ✅
├── .env.example · .gitignore · .streamlit/config.toml                      ✅
├── config/settings.yaml                                                    ✅
├── docs/ ARQUITECTURA.md · MODELO_AMENAZAS.md · DESPLIEGUE_CLOUD.md         ✅
├── app/
│   ├── main.py                       navegación de 5 secciones             ✅
│   ├── views/ ui · dashboard · projects · experiments · findings · ai_review · lab · models_config · models_tab ✅
│   └── static/logo.svg                                                     ✅
├── src/security_lab/
│   ├── config.py · context.py · cli.py                                     ✅
│   ├── db/ base · models · session · migrations/                           ✅
│   ├── domain/ enums · reproducibility · untrusted · scope · finding · fingerprint ✅
│   ├── policies/ audit · redaction · scope_guard · readonly_fs             ✅
│   ├── services/ projects · scope · findings                               ✅
│   ├── importers/ base · registry · semgrep · sarif · trivy · zap          ✅
│   ├── synthetic.py                generador de datos de evaluación        ✅
│   ├── llm/ core · http · credentials · endpoints · registry · gateway     ✅
│   │   └── providers/ base · ollama · openai_compat · anthropic · fake     ✅
│   ├── services/ models                                                    ✅
│   ├── domain/ ai                  tareas, sugerencias y atribución        ✅
│   ├── pipeline/ service · schemas · prompts · prompts/*.md                ✅
│   ├── domain/ ground_truth        verdad de referencia y cotejo           ✅
│   ├── experiments/ service · metrics                                      ✅
│   └── lab/ images · actions · executor · runner                           ✅
├── docker/lab/ compose.yaml · semgrep/rules.yml                            ✅
├── data/ fixtures/ ✅ · synthetic/ (generado, no versionado) ✅ · verdad de referencia en BD (F5) ✅
├── scripts/generate_synthetic.py                                          ✅
├── deploy/cloud/ setup.sh · security-lab.service (servidor privado)       ✅
└── tests/ unit/ · integration/ · security/ · llm/                          ✅
```

## 9. Plan de desarrollo

Proceso al cerrar cada fase: ejecutar `make check` (lint, tipos y todos los tests,
incluidos los de seguridad), actualizar la documentación, hacer commit en la rama de
trabajo y presentar un resumen con lo implementado, las limitaciones y los siguientes pasos.

| Fase | Contenido | Tests de seguridad que añade | Estado |
|---|---|---|---|
| **0. Base** | Proyecto, configuración, BD y migraciones, auditoría, redacción básica, contenido no confiable, manifiesto de reproducibilidad, interfaz de 5 secciones, CLI, Makefile | Integridad de auditoría (7 escenarios de manipulación), secretos fuera del log, permisos de ficheros, política estática sin ejecución ni red, Streamlit solo local, delimitación de contenido no confiable | ✅ |
| **1. Proyectos y alcance** | Proyectos, entornos, `ScopeGuard`, solicitudes y aprobaciones | Denegación por defecto, IP privada o pública, rebinding DNS, URL engañosas, symlinks, aprobación solo humana | ✅ |
| **2. Importación y hallazgos** | Importadores, `Finding` con origen, huellas, dedup determinista, datos sintéticos, informes | Ficheros enormes o profundos, XXE y billion laughs, secretos nunca almacenados, origen inmutable en BD, inyección como dato inerte, inyección de fórmulas CSV, escape Markdown/HTML | ✅ |
| **3. Pasarela de modelos** | Proveedores, registro, alta de modelos en la interfaz, redacción completa, coste, caché, proveedor simulado | Ningún secreto sale (proveedor espía), claves solo por entorno, sin tool calling | ✅ |
| **4. Pipeline de IA** | Tareas, prompts versionados, enriquecimientos, atribución, revisión humana, análisis de código en solo lectura | Inyección de prompt en hallazgos y código, traversal y symlinks, la IA no puede cambiar el origen ni el alcance | ✅ |
| **5. Experimentos y métricas** | Tres modalidades, datasets congelados, verdad de referencia, repetición, comparación y exportación | Repetición con la misma clave, aislamiento entre ejecuciones | ✅ |
| **6. Laboratorio Docker** | Compose con Juice Shop, ZAP, Semgrep y Trivy en red interna, acciones cerradas | Red interna sin salida, argv fijo, destinos validados por `ScopeGuard` | ✅ |
| **7. Endurecimiento** | Modelo de amenazas completo, revisión de dependencias, documentación final | Revisión de toda la batería | ✅ |
| **8. Servidor privado en la nube** | Script de instalación en Ubuntu, servicio systemd endurecido, Tailscale (serve, SSH), cortafuegos, claves, comprobaciones y guía | Solo loopback y tailnet, Funnel nunca, cortafuegos, descargas fijadas, claves sin eco | ✅ |

### 9.1 Registro de la fase 0

- **Implementado:** todo lo indicado en la tabla.
- **Decisiones:** clave de auditoría en fichero 0600 (no en el llavero de macOS, para
  simplificar; se puede migrar). Escritura de auditoría serializada con un bloqueo de
  proceso más una restricción `UNIQUE(prev_hash)` que detecta escrituras concurrentes de
  otro proceso y reintenta.
- **Limitaciones:** el registro no es inmutable (§2.1); sin checkpoint externo, una
  reescritura completa con la clave robada no se detecta. La redacción de secretos es
  todavía por patrones (F3 añade entropía). La verificación carga los hashes en memoria
  (suficiente para cientos de miles de entradas).

### 9.2 Registro de la fase 1

- **Implementado:** proyectos y entornos; solicitudes de ampliación con aprobación
  humana y declaraciones; revocación; `ScopeGuard` para URL y rutas; trigger SQLite que
  impide crear alcance sin solicitud aprobada; sección *Proyectos y alcance* (alcance,
  solicitudes, entornos, comprobar destino y actividad); avisos de solicitudes pendientes
  en el Dashboard; rediseño visual de toda la interfaz.
- **Tests:** 103 en total (63 nuevos). Los de seguridad cubren la denegación por defecto,
  el aislamiento entre proyectos, la política de IP (pública, metadatos, mixtas y
  mapeadas), el rebinding DNS, las URL engañosas, los límites de prefijo, la revocación,
  el escaneo activo explícito, el traversal y los symlinks, la aprobación solo humana, las
  declaraciones obligatorias, el trigger de BD, la auditoría de cada decisión, el escape
  de HTML en la interfaz y el uso restringido de `socket`. Un test de interfaz recorre el
  flujo real de aprobación: sin declaraciones falla y con ellas crea el alcance.
- **Limitaciones:**
  - Es una aplicación de un solo usuario: quien solicita puede aprobar. No hay separación
    de funciones; la garantía es que la aprobación es un acto humano explícito, declarado
    y auditado.
  - La protección frente a rebinding depende de que el ejecutor de F6 use `pinned_ips`.
  - Se confía en el resolver DNS del sistema.
  - Un destino `authorized` con IP pública depende de la veracidad de la declaración
    "no es producción".

### 9.3 Registro de la fase 2

- **Implementado:**
  - Importadores de Semgrep (JSON y SARIF), SARIF genérico, Trivy y ZAP (JSON y XML).
  - Hallazgo normalizado con origen inmutable y huellas deterministas.
  - Deduplicación entre herramientas y artefactos.
  - Generador sintético con verdad de referencia, y ficheros de ejemplo reales.
  - Sección *Hallazgos e informes*: filtros, detalle, duplicados, importación, informes
    con exportación auditada e historial.
  - Contador de hallazgos en el Dashboard.
- **Tests:** 136 en total (33 nuevos), entre ellos los de seguridad indicados en la tabla
  y un test de interfaz que carga los datos sintéticos, comprueba que no se duplican al
  reimportar y genera una exportación.
- **Limitaciones:**
  - El bloque de 3 líneas puede separar dos resultados contiguos que caigan a ambos lados
    de un límite, y unir dos problemas distintos con el mismo CWE en líneas cercanas.
  - Los hallazgos de código y de URL que describen el mismo fallo no se agrupan (lo hará
    la IA, de forma supervisada).
  - La redacción de secretos sigue siendo por patrones.
  - No se puede borrar una importación (se añadirá con auditoría si hace falta).
  - Los informes de varios GB no se procesan en streaming.

### 9.4 Registro de la fase 3

- **Implementado:**
  - Pasarela de modelos (`llm/gateway.py`): políticas, ocultación de secretos, bloques no
    confiables, consulta sin herramientas, validación por esquema con reintentos, coste,
    caché por hash de la petición y registro.
  - Proveedores Ollama, compatible con OpenAI (servidores propios y proveedores de modelos
    abiertos), OpenAI y Anthropic, más un proveedor simulado para tests.
  - Cliente HTTP único y restringido; validación de URL base por nivel de confianza;
    claves solo por nombre de variable.
  - Ocultación de secretos ampliada: más formatos, asignaciones sensibles, entropía y
    marcadores estables.
  - Migración 0004: `model_configs`, `llm_calls` (solo anexado) y `llm_cache`.
  - Pestaña *Modelos*: plantillas, alta, edición, activación, prueba de conexión, estado
    de la clave, uso y coste acumulado, y tabla de llamadas recientes. Todo auditado.
- **Tests:** 198 en total (62 nuevos). Con un transporte HTTP espía se comprueba que
  ningún secreto del código sale de la máquina, que la clave solo viaja en la cabecera,
  que no se guarda en la base de datos ni en las anclas, que ningún proveedor ofrece
  herramientas, que se rechazan redirecciones, respuestas enormes y llamadas a
  herramientas, que la inyección de prompt queda dentro de su bloque, y la política de
  URL base. Además: forma exacta de cada petición, coste, caché, reintentos y registro
  inmutable, y un test de interfaz de la pestaña.
- **Limitaciones:**
  - La ocultación sigue siendo heurística: un secreto de formato desconocido y baja
    entropía puede pasar, y algunas cadenas inocuas se ocultan.
  - Sin `trust_env`, no se usan proxies corporativos; si hicieran falta, habría que
    añadirlos de forma explícita.
  - El host de un proveedor externo no se resuelve para comprobar que no apunta a una IP
    interna (lo configura la propia persona usuaria).
  - No se ha probado contra las APIs reales desde este entorno (sin claves ni red): las
    peticiones se validan con transportes simulados que reproducen los formatos documentados.
  - Sin *streaming*: las respuestas largas dependen del tiempo máximo configurado.

### 9.5 Registro de la fase 4

- **Implementado:**
  - Lector de código en solo lectura (`policies/readonly_fs.py`): exige una ruta
    autorizada por `ScopeGuard` para `static_code`, no sigue enlaces simbólicos (ni en
    directorios ni en ficheros, con `O_NOFOLLOW`), rechaza una raíz que sea enlace, omite
    binarios y aplica límites de tamaño y número de ficheros. Calcula la huella del árbol
    leído, que queda en la ejecución.
  - Prompts versionados (`triage_v1`, `code_review_v1`) con su SHA-256 registrado y
    esquemas de salida estrictos (sin campos extra, longitudes acotadas).
  - `AIPipeline` (`pipeline/service.py`):
    - *Clasificación* por lotes de hallazgos de herramientas con referencias locales
      (`H1`…): veredicto, severidad, prioridad, CWE, justificación, remediación y
      posibles duplicados. La prioridad se limita a ±1 respecto a la base determinista.
    - *Revisión de código* por lotes de fragmentos numerados; en `tools_plus_ai` se
      añade como contexto lo que ya detectaron las herramientas en esos ficheros.
    - Se descarta (y se cuenta) toda referencia fuera del lote: hallazgos inventados,
      ficheros no enviados, líneas inexistentes y repeticiones.
    - Si el modelo no responde de forma válida, cada hallazgo afectado queda en
      `needs_human`.
    - Cada ejecución (`ai_runs`) guarda modelo y parámetros, prompts con hash, huella del
      código, llamadas, fallos, tokens, coste, tiempo, secretos ocultados, sugerencias y
      descartes. Todo se audita (`ai.run_start`, `ai.run_finish`, `ai.review`).
  - Revisión humana: solo `ActorKind.HUMAN`, y solo desde `app/views/ai_review.py`.
    Aceptar un hallazgo propuesto crea un hallazgo de origen `ai` en un escaneo propio de
    la ejecución. Triggers SQLite: el contenido y la atribución de una sugerencia no
    cambian, solo se decide una vez y no se borra.
  - Código sintético (`synthetic.generate_source`) alineado con los informes, con una
    vulnerabilidad que ninguna herramienta detecta (IDOR) y un comentario con inyección.
  - Pestaña *Análisis con IA* en *Hallazgos e informes*: lanzar ejecuciones, ver su
    historial y aceptar o rechazar sugerencias, con un botón que genera el código de
    ejemplo y crea la solicitud de alcance (que aprueba la persona).
- **Tests:** 215 en total (17 nuevos). Inyección de prompt en informes y en código (queda
  dentro del bloque no confiable y no altera nada), campos extra (`command`,
  `scope_add`) rechazados sin crear solicitudes de alcance, referencias inventadas,
  ficheros fuera del lote y líneas inexistentes descartados, atribución en ambas
  modalidades, secretos del código ocultados en la red, ruta no autorizada sin llamadas
  ni ejecución, modelo externo sin permiso de código, symlinks, revisión solo humana,
  triggers de inmutabilidad, políticas estáticas (el pipeline no importa alcance ni red;
  el lector no escribe) y un test de interfaz de la pestaña.
- **Limitaciones:**
  - La coincidencia con herramientas usa la clave de deduplicación (CWE y bloque de 3
    líneas): un mismo fallo descrito con otro CWE o unas líneas más abajo cuenta como
    nuevo; la revisión humana lo corrige al rechazarlo.
  - Las propuestas de "mismo problema" se muestran pero no se fusionan.
  - Las ejecuciones son síncronas en la interfaz: con modelos lentos y mucho código, la
    página espera hasta terminar.
  - Los prompts no se han evaluado todavía con modelos reales; la calidad se medirá en la
    fase 5 frente a la verdad de referencia.

### 9.6 Registro de la fase 5

- **Implementado:**
  - Verdad de referencia (`domain/ground_truth.py`): vulnerabilidades conocidas con
    ubicaciones de código (ruta y línea ±3, con CWE si el hallazgo lo indica),
    dependencia (paquete y versión) o URL (ruta, parámetro y método). Se guarda por
    versión con su SHA-256 y no se puede editar. La verdad sintética de Juice Shop se
    deriva de los propios informes y del código sintético.
  - Experimentos (`experiments/service.py`): condiciones congeladas en la BD (modalidad,
    modelo, informes con hash del conjunto, ruta de código y verdad de referencia).
    Ejecución con repeticiones sin caché, manifiesto de reproducibilidad con clave de
    equivalencia (modelo y versión informada, proveedor, parámetros, prompts con hash,
    hash del código, versiones de herramientas) y métricas congeladas al terminar.
  - Métricas (`experiments/metrics.py`, funciones puras): vulnerabilidades detectadas y
    recall, precisión y falsos positivos, **atribuidas al modelo** (solo las que ninguna
    herramienta del conjunto detectó), solapamiento con herramientas, recall sobre lo
    presente en el código enviado, exactitud de la clasificación, falsos positivos
    filtrados, verdaderos positivos descartados, concordancia de CWE (aproximación
    automática a la calidad de las recomendaciones), intervenciones humanas, tiempo,
    tokens y coste.
  - Valoración humana (1–5) de las recomendaciones por ejecución, solo desde la interfaz.
  - Comparación con media ± desviación entre repeticiones y exportación CSV/JSON
    (manifiestos incluidos), auditada.
  - Sección *Experimentos*: comparación con gráficos, experimentos y repeticiones con
    detalle y manifiesto, alta de experimentos, verdad de referencia y modalidades.
  - Las ejecuciones de IA guardan los modelos que informó el proveedor (migración 0006).
- **Tests:** 232 en total (17 nuevos). Reglas de cotejo y de atribución, calidad de la
  clasificación, verdad de referencia nunca enviada al modelo (ni sus identificadores),
  modalidad de código sin resultados de herramientas, repeticiones con la misma clave y
  sin caché, cambio de modelo o de código que cambia la clave, aislamiento entre
  ejecuciones, triggers que congelan experimentos, ejecuciones y verdad de referencia,
  valoración solo humana, CSV sin fórmulas, políticas estáticas (el lado del modelo no
  puede importar la verdad de referencia) y un test de interfaz del flujo completo.
- **Limitaciones:**
  - El cotejo por ubicación es aproximado: una detección correcta a más de 3 líneas o
    con otro CWE cuenta como falso positivo, y una propuesta en la línea correcta con un
    problema distinto sin CWE cuenta como acierto.
  - La "calidad de las recomendaciones" automática solo mide la concordancia de CWE; la
    valoración real es la humana, que es opcional.
  - El tiempo de las herramientas no se medía (se importaban informes ya generados);
    resuelto en F6 para los escaneos lanzados desde el laboratorio.
  - Las ejecuciones son síncronas y secuenciales.
  - Con la verdad sintética los números solo sirven para validar el método, no para
    juzgar modelos.

### 9.7 Registro de la fase 6

- **Implementado:**
  - `docker/lab/compose.yaml`: solo Juice Shop, en la red interna `securitylab_lab`, sin
    puertos ni volúmenes, endurecido y con healthcheck.
  - `lab/actions.py`: acciones cerradas y constructores de argv fijos con
    `--rm --cap-drop ALL --security-opt no-new-privileges:true` y límites; rutas
    validadas (absolutas, sin caracteres que alteren `--mount`); destinos dinámicos
    validados contra los servicios conocidos del laboratorio y la IP fijada.
  - `lab/executor.py`: único punto con `subprocess`, sin shell, solo `docker`, con
    tiempo máximo y salida truncada.
  - `lab/runner.py`: comprobación de Docker, preparar (con digests a la auditoría),
    arrancar, detener, ZAP, Semgrep y Trivy; alcance por `ScopeGuard` (entorno de tipo
    laboratorio, pasivo y activo por separado, rutas sin symlinks); importación
    automática del informe (origen `lab`) y registro en `lab_runs` (migración 0007,
    inmutable al terminar y sin borrado).
  - Pestaña *Laboratorio* en *Hallazgos e informes*, comandos `lab-prepare`, `lab-up`,
    `lab-down` en CLI y Makefile, y tiempo de herramientas en las métricas de
    experimentos.
  - Verificado con Docker real: la red interna llega a Juice Shop pero no a Internet;
    `--network none` no conecta; ZAP baseline contra Juice Shop (≈40 s, 47 alertas),
    Semgrep sobre su código (≈1,3 s, 16 hallazgos) y Trivy (≈0,2 s), con la auditoría
    íntegra. La verificación encontró dos errores que los tests simulados no veían (el
    healthcheck usaba un `node` que no está en el PATH de la imagen y una regla de
    Semgrep no era YAML válido); ambos corregidos, el segundo con un test.
- **Tests:** 256 en total (24 nuevos). Forma exacta de cada comando, rutas peligrosas,
  validación de destinos y del resolvedor, ejecutor solo `docker` y sin shell, compose
  aislado, reglas de Semgrep válidas, el pasivo no implica activo, otros hosts y
  entornos autorizados rechazados, solo humanos, fallos e historial, triggers de
  `lab_runs`, Docker ausente, políticas estáticas (acciones solo desde la interfaz o la
  CLI, el lado del modelo no puede importar el laboratorio, `subprocess` solo en el
  ejecutor) y un test de interfaz.
- **Limitaciones:**
  - Imágenes fijadas por etiqueta, no por digest (resuelto en F7).
  - Los contenedores de herramientas no eran `--read-only` (resuelto en F7) y el
    directorio de salida es 0777 dentro de una base 0700 (ZAP escribe con otro UID).
  - Juice Shop no es navegable desde el Mac (no publica puertos, a propósito).
  - Los escaneos dinámicos solo apuntan al laboratorio; entornos autorizados externos
    no están implementados.
  - Trivy no informa su versión en el informe importado (resuelto en F7); los límites de Docker Hub
    pueden obligar a repetir `lab-prepare`.

### 9.8 Registro de la fase 7

- **Implementado:**
  - [MODELO_AMENAZAS.md](MODELO_AMENAZAS.md): 8 fuentes de amenaza, fronteras de
    confianza y 25 amenazas con mitigación, verificación y riesgo residual. Cada
    mitigación cita sus tests y `tests/security/test_threat_model.py` comprueba que
    existen y que ninguna amenaza queda sin verificar (salvo la revisión de
    dependencias, que es manual).
  - Imágenes del laboratorio fijadas por etiqueta y digest del índice
    multiarquitectura (amd64 y arm64), también en el compose.
  - Contenedores de herramientas con `--read-only` y `/tmp` en memoria; ZAP con su
    HOME en tmpfs y Semgrep con `HOME=/tmp`. Verificado con Docker real: ZAP,
    Semgrep y Trivy funcionan igual en solo lectura.
  - La versión de Trivy se toma de la imagen fijada cuando el informe no la declara
    (mejora la clave de reproducibilidad de los experimentos).
  - Baliza por Markdown: `ui.md` escapa todo texto externo que se muestra con
    componentes Markdown, y los informes Markdown exportados ya no pueden contener
    enlaces ni imágenes.
  - `make audit-deps`: contrasta `uv.lock` con OSV mediante `pip-audit` (sin
    vulnerabilidades conocidas a la fecha del cierre).
  - Aviso de coste pendiente desde F5: estimación previa (llamadas, tokens y coste
    máximo) en *Análisis con IA* y en *Experimentos* (por repeticiones), con
    confirmación obligatoria si el modelo tiene precios.
- **Tests:** 266 en total (10 nuevos). Contenedores en solo lectura con el
  endurecimiento completo y en orden, digests, versión de Trivy, XSS en el detalle de
  hallazgos con un informe hostil, Markdown literal en la interfaz y en los informes,
  trazabilidad del modelo de amenazas, estimación de coste (sin llamar al modelo, mismas
  llamadas que la ejecución real, cota superior, repeticiones) y confirmación en la
  interfaz.
- **Limitaciones (aceptadas, ver §6 del modelo de amenazas):**
  - Sin autenticación en la interfaz (local, un solo usuario).
  - Quien controle la cuenta del usuario puede reescribir la auditoría: solo un
    checkpoint guardado fuera lo detecta.
  - La redacción de secretos es heurística; por eso el envío de código a proveedores
    externos está desactivado por defecto.
  - Juice Shop no puede ir en solo lectura y el directorio de salida del laboratorio
    es 0777 dentro de una base 0700.
  - Pruebas dinámicas contra entornos externos autorizados: no implementadas.
  - La revisión de dependencias e imágenes no es continua: `make audit-deps` y
    actualizar digests son pasos manuales.

### 9.9 Registro de la fase 8

- **Implementado:**
  - `deploy/cloud/setup.sh` (Ubuntu 24.04) con subcomandos `instalar` (actualizaciones
    automáticas, Docker y Tailscale desde repositorios firmados, `uv` verificado por
    SHA-256, usuario de servicio sin shell, copia en `/opt/security-lab`, servicio),
    `tailscale` (`tailscale up --ssh` y `tailscale serve` hacia `127.0.0.1:8501`),
    `cerrar` (ufw: todo lo entrante denegado salvo Tailscale; se niega si la sesión llega
    por la IP pública), `clave` (sin eco, 0600), `comprobar` y `checkpoint`.
  - `deploy/cloud/security-lab.service`: Streamlit en `127.0.0.1`, usuario
    `securitylab`, `NoNewPrivileges`, `ProtectSystem=full`, `UMask=0077` y más.
  - Modelos: no se amplió la política de URL (el rango `100.64.0.0/10` de Tailscale
    sigue prohibido porque algunas nubes sirven ahí sus metadatos). LM Studio y otros
    servidores de la tailnet se conectan por `https://nombre.tu-red.ts.net`, que la
    política ya admite como *servidor propio*.
  - Guía [DESPLIEGUE_CLOUD.md](DESPLIEGUE_CLOUD.md) y amenazas T26–T31 en el modelo.
- **Verificado:** la interfaz funciona completa detrás de un proxy inverso con otro
  nombre de host (navegador real, WebSocket incluido); la instalación de la aplicación
  como usuario de servicio, el arranque con el comando del servicio (solo escucha en
  127.0.0.1), un escaneo real de Semgrep con ese usuario y `UMask` 0077, el guardado de
  claves, la detección de sesión por Tailscale, el checkpoint y `shellcheck` sin avisos.
  No se pudo probar aquí lo que exige una máquina virtual real: systemd como PID 1,
  `tailscale up/serve` y ufw.
- **Tests:** 271 en total (5 nuevos): servicio solo en loopback y sin root, publicación
  solo en la tailnet y Funnel nunca, cortafuegos, descargas fijadas sin `| sh`, claves
  sin eco y privadas.
- **Limitaciones:** el grupo `docker` equivale a root en el servidor (por eso debe ser
  dedicado); quien entre en la tailnet llega a la interfaz; borrar la regla de SSH del
  proveedor es manual; la actualización (`git pull` + `instalar`) es manual.
