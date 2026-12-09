# Security Lab: arquitectura, estructura y plan de desarrollo (MVP local)

> Estado: **propuesta para revisión**. Todavía no hay nada implementado.

## 1. Objetivo y límites

Security Lab es una herramienta **local** para:

1. Auditar de forma defensiva aplicaciones **propias** o **expresamente autorizadas**.
2. Comparar de forma reproducible qué tal clasifican, deduplican, priorizan y proponen remediaciones distintos modelos de IA sobre los mismos hallazgos.

Fuera del alcance del MVP: despliegue público, multiusuario, pruebas contra hosts que no sean laboratorios locales, explotación activa, ejecución de cualquier acción propuesta por un modelo.

## 2. Principios de seguridad (invariantes del sistema)

| # | Invariante | Cómo se garantiza |
|---|-----------|-------------------|
| S1 | Las pruebas dinámicas solo van contra laboratorios aislados o destinos autorizados | `ScopeGuard`: lista de permitidos por proyecto; resolución DNS y comprobación de IP (loopback, red Docker del laboratorio); denegación por defecto |
| S2 | El modelo nunca ejecuta comandos | Los modelos solo devuelven JSON validado con esquemas Pydantic. No existe ningún camino de código de "salida del LLM → subprocess". Las herramientas se lanzan con plantillas fijas (`argv` en lista, `shell=False`) |
| S3 | Sin acceso a producción ni a credenciales reales | Los destinos de producción no se pueden registrar como destinos dinámicos; el código se monta en solo lectura; el laboratorio usa datos sintéticos; el contenedor de laboratorio no tiene salida a Internet |
| S4 | Ningún secreto llega a un proveedor externo | `Redactor` obligatorio antes de cualquier proveedor marcado como `external`; detecta patrones conocidos, entropía y ficheros sensibles; sustituye por marcadores `[[SECRET_n]]`; el mapeo nunca sale de la máquina |
| S5 | Todo queda registrado | `AuditLog` de solo anexado en SQLite con cadena de hashes (cada entrada incluye el hash de la anterior) para detectar manipulaciones |
| S6 | Ampliar el alcance requiere aprobación humana | `ScopeChangeRequest` con estado `pending → approved/rejected`; el sistema (ni el modelo) nunca puede aprobarla; registro de quién y cuándo |

## 3. Arquitectura lógica

```
┌──────────────────────────── Streamlit (UI) ─────────────────────────────┐
│ Proyectos · Alcance/Aprobaciones · Importar · Hallazgos · Análisis IA   │
│ Experimentos · Comparación · Auditoría · Configuración de modelos       │
└───────────────────────────────┬─────────────────────────────────────────┘
                                │ (solo llama a servicios, sin lógica)
┌───────────────────────────────▼─────────────────────────────────────────┐
│                      Capa de servicios (Python)                          │
│  ProjectService  ScopeService  ImportService  FindingService             │
│  AnalysisPipeline  ExperimentService  MetricsService  LabService         │
├──────────────────────────────────────────────────────────────────────────┤
│                    Capa de políticas (guardarraíles)                      │
│  ScopeGuard · ApprovalPolicy · Redactor · AuditLog · ReadOnlySourceReader │
├───────────────┬──────────────────┬───────────────────┬──────────────────┤
│  Importadores │  Pasarela LLM    │ Ejecutor de lab    │  Persistencia    │
│  Semgrep      │  Ollama          │ (plantillas fijas) │  SQLite +        │
│  Trivy        │  OpenAI-compat.  │ Docker Compose     │  SQLAlchemy 2 +  │
│  ZAP          │  APIs comerciales│ Semgrep/Trivy/ZAP  │  Alembic         │
│  → Finding    │  coste, tokens,  │ red interna        │                  │
│   normalizado │  caché, esquemas │                    │                  │
└───────────────┴──────────────────┴───────────────────┴──────────────────┘
```

Regla de dependencias: `ui → services → (policies, importers, llm, lab, db)`. Las políticas no dependen de la UI; la UI nunca habla directamente con la base de datos ni con los proveedores.

### 3.1 Modelo de dominio normalizado

Todos los escáneres se convierten a un único `Finding`:

```
Finding
  id, project_id, scan_id, source_tool (semgrep|trivy|zap|llm_static)
  rule_id, title, description, severity_raw, severity_norm (info..critical)
  cwe[], cve[], owasp_category
  location: {kind: code|dependency|url, file, line_start, line_end,
             package, version, fixed_version, url, method, param}
  evidence (recortada y redactada)
  fingerprint (determinista)
  raw (JSON original, solo local)
```

### 3.2 Pipeline de análisis

```
importar → normalizar → huella determinista → dedup determinista
        → [IA] clasificación (TP probable / FP probable / revisar + CWE/OWASP)
        → [IA] dedup semántica entre herramientas (propone fusiones, no las aplica)
        → puntuación base determinista + [IA] ajuste de prioridad justificado
        → [IA] recomendación de remediación (texto + parche sugerido, nunca aplicado)
        → revisión humana (aceptar / rechazar / corregir) → métricas
```

- La **dedup determinista** usa huellas por tipo: código (`rule/CWE + fichero + ventana de líneas`), dependencias (`CVE + paquete + versión`), web (`pluginId + URL normalizada + parámetro`).
- Cada paso de IA es una **tarea** con un prompt versionado y un esquema de salida Pydantic. Salida no válida → reintento limitado → marcada `needs_human`.
- La **prioridad base** es reproducible sin IA (severidad, CVSS, exposición, confianza de la herramienta); la IA solo puede ajustarla dentro de ±1 nivel y debe justificarlo. Así se puede medir cuánto aporta cada modelo frente a la línea base.

### 3.3 Pasarela LLM

```
LLMProvider (interfaz)
  ├─ OllamaProvider            (local,  trust=local)
  ├─ OpenAICompatibleProvider  (base_url configurable: vLLM, LM Studio, Together, Groq…)
  └─ Proveedores comerciales   (OpenAI, Anthropic, Gemini…; trust=external)
```

- `complete_structured(task, input, schema) → (objeto_validado, uso)`; registra tokens de entrada/salida, latencia y coste (tabla de precios en `config/pricing.yaml`, editable).
- Antes de un proveedor `external`: `Redactor` obligatorio y política opcional "no enviar código fuente, solo metadatos".
- Caché por `(modelo, versión de prompt, hash de entrada)` para que repetir experimentos no cueste dinero.
- Claves API solo por variables de entorno / `.env` local (fuera de git); nunca en SQLite ni en logs.
- Temperatura y semilla fijadas por experimento para mejorar la reproducibilidad.

### 3.4 Laboratorio Docker

```
docker/lab/compose.yaml
  red "lab_net" (internal: true → sin salida a Internet)
  ├─ juice-shop   (imagen fijada por digest; publicada solo en 127.0.0.1:3000)
  ├─ zap          (solo en lab_net; perfil baseline / API scan contra http://juice-shop:3000)
  ├─ semgrep      (código montado :ro, sin red)
  └─ trivy        (escaneo de imagen/FS; base de datos de vulnerabilidades descargada en un paso previo explícito)
```

- `LabService` solo expone acciones de una lista cerrada (`start_lab`, `stop_lab`, `run_semgrep`, `run_trivy`, `run_zap_baseline`). Cada acción es una plantilla de `argv` fija cuyos únicos parámetros (destino, ruta) pasan por `ScopeGuard`.
- El escaneo activo de ZAP queda desactivado por defecto; habilitarlo para un destino es una ampliación de alcance (S6).
- Los resultados se escriben en un volumen `artifacts/` y se importan con los mismos importadores que los ficheros subidos a mano.

### 3.5 Análisis de código en solo lectura

- `ReadOnlySourceReader`: raíz canónica por proyecto, rechaza rutas fuera de la raíz y enlaces simbólicos que escapan; abre ficheros solo en modo lectura; límites de tamaño y extensiones; excluye `.git`, `node_modules`, binarios.
- Fragmentación por función/bloque con contexto, redacción y envío a la tarea `static_review`, cuyos hallazgos entran al pipeline como `source_tool=llm_static`.

### 3.6 Experimentos y métricas

Un **experimento** = conjunto de datos fijo (snapshot de hallazgos) + configuración de pipeline + N modelos. Cada combinación genera una **ejecución**.

| Métrica | Cálculo |
|---------|---------|
| Tiempo de ejecución | reloj de pared por tarea y total; latencia p50/p95 por llamada |
| Coste de inferencia | tokens × tabla de precios (0 para local, con opción de coste energético estimado) |
| Vulnerabilidades conocidas detectadas | recall frente a la verdad de referencia (retos de Juice Shop asignados a CWE/ubicación + datos sintéticos etiquetados) |
| Falsos positivos | FP marcados por el modelo vs etiqueta; precisión, tasa de FP, F1; precisión de la dedup (pares fusionados correctos) |
| Calidad de las recomendaciones | rúbrica 1–5 (corrección, especificidad, aplicabilidad, seguridad del parche) puntuada por humano; opcional juez LLM, reportado aparte y nunca mezclado con la nota humana |
| Intervención humana | nº de hallazgos `needs_human`, correcciones manuales, salidas no válidas, tiempo de revisión |

La UI de comparación muestra tablas y gráficos lado a lado por modelo y permite exportar a CSV/JSON.

### 3.7 Datos de evaluación

- **OWASP Juice Shop** (versión fijada): código fuente para Semgrep/análisis estático, imagen para Trivy, aplicación en marcha para ZAP baseline.
- **Verdad de referencia** (`data/ground_truth/juice_shop.yaml`): selección de vulnerabilidades conocidas con CWE, ubicación y categoría, construida a mano a partir de la documentación pública de los retos.
- **Datos sintéticos** (`data/synthetic/`): informes de Semgrep/Trivy/ZAP generados con un script determinista (semilla), con TP, FP y duplicados entre herramientas etiquetados, más secretos falsos plantados para probar el `Redactor`.

## 4. Esquema de datos (SQLite)

```
projects(id, name, description, owner, repo_path, created_at)
environments(id, project_id, name, kind[lab|authorized], base_url, notes)
scope_entries(id, project_id, kind[host|cidr|path], value, allowed_tests[], status, approved_by, approved_at)
scope_change_requests(id, project_id, requested_change, reason, status, requested_at, decided_by, decided_at)
model_configs(id, name, provider, model, base_url, trust[local|external], params_json)
scans(id, project_id, tool, tool_version, source[upload|lab], file_hash, imported_at)
findings(id, scan_id, …campos normalizados…, fingerprint)
finding_clusters(id, project_id, method[deterministic|ai|human], status)
cluster_members(cluster_id, finding_id)
datasets(id, name, description, snapshot_json_hash)
experiments(id, name, dataset_id, pipeline_config_json, created_at)
experiment_runs(id, experiment_id, model_config_id, started_at, finished_at, status)
ai_results(id, run_id, finding_id|cluster_id, task, prompt_version, output_json,
           valid, tokens_in, tokens_out, latency_ms, cost_usd, cached)
human_reviews(id, ai_result_id, verdict, correction_json, quality_score, reviewer, reviewed_at, seconds_spent)
ground_truth(id, dataset_id, ref_key, cwe, location_json, label)
audit_log(id, ts, actor, action, target, details_json, prev_hash, hash)
```

## 5. Estructura del repositorio

```
security-lab/
├── README.md
├── pyproject.toml              # dependencias (uv), ruff, mypy, pytest
├── .env.example                # nombres de variables, sin valores reales
├── .gitignore                  # .env, *.db, artifacts/, data/raw/
├── Makefile                    # setup, test, lint, run, lab-up, lab-down
├── config/
│   ├── settings.yaml           # rutas, límites, políticas por defecto
│   ├── models.yaml             # modelos predefinidos
│   └── pricing.yaml            # precios por 1M tokens
├── docs/
│   ├── ARQUITECTURA.md
│   ├── MODELO_DE_AMENAZAS.md
│   └── METRICAS.md
├── docker/
│   ├── lab/compose.yaml        # juice-shop, zap, semgrep, trivy en red interna
│   └── app/Dockerfile          # opcional: la propia app en contenedor
├── src/security_lab/
│   ├── config.py
│   ├── db/            (base.py, models.py, session.py, migrations/)
│   ├── domain/        (finding.py, severity.py, schemas.py)
│   ├── policies/      (scope_guard.py, approvals.py, redactor.py, audit.py, readonly_fs.py)
│   ├── importers/     (base.py, semgrep.py, trivy.py, zap.py, sarif.py)
│   ├── dedup/         (fingerprint.py, deterministic.py)
│   ├── llm/
│   │   ├── base.py, registry.py, cost.py, cache.py
│   │   ├── providers/ (ollama.py, openai_compat.py, anthropic.py, …)
│   │   └── prompts/   (classify_v1.md, dedup_v1.md, prioritize_v1.md, remediate_v1.md, static_review_v1.md)
│   ├── pipeline/      (tasks.py, runner.py, scoring.py)
│   ├── lab/           (actions.py, docker_runner.py)
│   ├── experiments/   (service.py, metrics.py, ground_truth.py)
│   └── services/      (projects.py, scope.py, imports.py, findings.py)
├── app/
│   ├── Home.py
│   └── pages/  (1_Proyectos.py, 2_Alcance.py, 3_Importar.py, 4_Hallazgos.py,
│                5_Analisis_IA.py, 6_Experimentos.py, 7_Comparar.py, 8_Auditoria.py, 9_Modelos.py)
├── data/
│   ├── ground_truth/juice_shop.yaml
│   ├── synthetic/              # generado, con semilla
│   └── fixtures/               # salidas reales pequeñas de cada herramienta para tests
├── scripts/
│   ├── generate_synthetic.py
│   └── seed_demo.py
└── tests/
    ├── unit/   (importers, redactor, scope_guard, fingerprint, audit chain, schemas)
    ├── integration/ (pipeline con proveedor simulado, BD temporal)
    └── security/    (path traversal, SSRF/alcance, inyección de prompt en hallazgos, secretos)
```

## 6. Plan de desarrollo

Cada fase termina con tests en verde y algo usable en la UI.

| Fase | Contenido | Entregable verificable |
|------|-----------|------------------------|
| **0. Base** | pyproject, ruff/mypy/pytest, configuración, SQLAlchemy + Alembic, `AuditLog` con cadena de hashes, esqueleto Streamlit | `make test` y `make run` funcionan; cada acción queda en auditoría |
| **1. Proyectos y alcance** | CRUD de proyectos/entornos, `ScopeGuard`, solicitudes y aprobación de cambios de alcance | No se puede registrar un destino fuera de loopback/red de laboratorio sin aprobación; tests de denegación |
| **2. Importación y hallazgos** | Importadores Semgrep (JSON/SARIF), Trivy (JSON), ZAP (JSON/XML), normalización, dedup determinista, generador sintético, vista de hallazgos con filtros | Importar fixtures → hallazgos normalizados y agrupados |
| **3. Pasarela LLM** | Proveedores Ollama / compatible OpenAI / comercial, `Redactor`, coste, caché, selector de modelos, proveedor simulado para tests | Prueba de que ningún secreto plantado sale hacia un proveedor externo |
| **4. Pipeline IA** | Tareas clasificar, dedup semántica, priorizar, remediar; prompts versionados; salidas validadas; revisión humana en UI | Ejecutar el pipeline con Ollama sobre datos sintéticos y revisar los resultados |
| **5. Laboratorio** | Compose con Juice Shop + ZAP baseline + Semgrep + Trivy en red interna; acciones cerradas desde la UI; análisis estático en solo lectura | Botón "escanear laboratorio" → hallazgos reales de Juice Shop importados |
| **6. Experimentos y métricas** | Datasets congelados, verdad de referencia, ejecuciones por modelo, métricas, comparación y exportación | Comparar ≥2 modelos sobre el mismo dataset con todas las métricas |
| **7. Endurecimiento** | Modelo de amenazas, tests de seguridad (inyección de prompt en contenido de hallazgos, traversal, alcance), documentación de uso | Checklist de seguridad cubierta por tests |

Orden recomendado: 0 → 1 → 2 → 3 → 4 → 6 → 5 → 7. El laboratorio Docker va después de experimentos porque las fases 2–4 y 6 ya se pueden validar con datos sintéticos y fixtures, sin depender de Docker.

## 7. Riesgos y decisiones abiertas

- **Inyección de prompt desde los hallazgos** (p. ej., un comentario malicioso en el código analizado): se mitiga porque la salida del modelo es solo datos validados y nunca acción; además se delimitan los contenidos no confiables en el prompt.
- **Reproducibilidad**: los modelos remotos cambian; se guarda versión del modelo informada por el proveedor, hash del prompt y respuesta completa.
- **Verdad de referencia de Juice Shop**: construirla a mano lleva tiempo; el MVP empieza con un subconjunto (~20–30 vulnerabilidades bien localizadas).
- **Trivy sin red**: la base de datos de vulnerabilidades necesita una descarga explícita previa (paso separado y auditado).
