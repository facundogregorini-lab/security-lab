# Security Lab: modelo de amenazas

Este documento complementa [ARQUITECTURA.md](ARQUITECTURA.md) (invariantes S1–S8 en §2).
Cada mitigación cita los tests que la verifican con el formato `fichero::test`; el test
`tests/security/test_threat_model.py` comprueba que todos existen, de modo que el
documento no puede quedar desfasado respecto al código sin que falle `make check`.

## 1. Alcance y supuestos

- Aplicación **de un solo usuario**, sin despliegue público. La interfaz solo escucha en
  `127.0.0.1`. Se ejecuta en un Mac o en un **servidor privado en la nube**
  ([DESPLIEGUE_CLOUD.md](DESPLIEGUE_CLOUD.md)) al que solo se llega por Tailscale.
- En el servidor, la cuenta de Tailscale del usuario y sus dispositivos son de
  confianza: quien entre en la tailnet llega a la interfaz.
- La cuenta de usuario del sistema operativo es de confianza. Quien la controle puede
  leer la base de datos y la clave de auditoría: frente a ese adversario el registro de
  auditoría solo **detecta** reescrituras si se contrasta con un checkpoint guardado
  fuera del equipo (§2.1 de la arquitectura).
- Docker Desktop y el núcleo de su máquina virtual son de confianza: el aislamiento del
  laboratorio se apoya en ellos.
- Los modelos pueden ejecutarse fuera del equipo (proveedores remotos o servidores
  privados); un Mac de 16 GB no es suficiente para muchos modelos locales.

## 2. Activos

| Activo | Por qué importa |
|---|---|
| Código y secretos de los proyectos analizados | Su fuga a un proveedor externo es el daño más probable |
| Claves de API de los proveedores | Permiten gastar dinero en nombre del usuario |
| Alcance autorizado | Define contra qué se puede lanzar una prueba dinámica |
| Registro de auditoría | Prueba de qué se hizo, quién y cuándo |
| Hallazgos, sugerencias, verdad de referencia y métricas | Su manipulación falsearía las conclusiones de los experimentos |
| Equipo y red del usuario | No deben recibir tráfico de ataque ni código hostil |

## 3. Fuentes de amenaza

| ID | Fuente | Ejemplo |
|---|---|---|
| A1 | Contenido no confiable | Un informe o un fichero de código con instrucciones para el modelo, HTML, fórmulas CSV o XML hostil |
| A2 | El modelo de IA | Respuesta manipulada por A1, alucinada o que intenta pedir herramientas o comandos |
| A3 | Proveedor externo de IA | Retiene o expone lo que se le envía |
| A4 | Aplicación objetivo | Juice Shop es deliberadamente vulnerable; una aplicación real puede ser hostil |
| A5 | Cadena de suministro | Una imagen Docker o una dependencia de Python sustituida o vulnerable |
| A6 | Otro proceso local | Lee ficheros con permisos laxos o reescribe la base de datos |
| A7 | Error humano | Aprobar por error un destino de producción o una prueba activa |
| A8 | Red local | Otro equipo intenta abrir la interfaz |
| A9 | Internet (servidor en la nube) | Escaneo masivo de IP públicas en busca de servicios abiertos, fuerza bruta contra SSH |

## 4. Fronteras de confianza

```
 [Informes, código]  ──(A1: dato no confiable)──►  Importadores / lector de código
                                                        │ normaliza, redacta, delimita
                                                        ▼
 [Persona] ──UI (127.0.0.1)──► Servicios ──► Pasarela de modelos ──(A3)──► Proveedor IA
     │                           │   ▲                 │ solo JSON validado
     │ aprueba alcance           │   └─────────────────┘ (sin herramientas ni comandos)
     ▼                           ▼
 ScopeGuard ──► Laboratorio (argv fijo, solo docker) ──► Red interna sin salida ──► Juice Shop (A4)
                                 │
                                 ▼
                     SQLite + registro de auditoría (A6)
```

El modelo está en la frontera más externa: su salida es un dato que una persona revisa;
no hay ningún camino desde ella hacia la terminal, la red, el alcance o el laboratorio.

## 5. Amenazas y mitigaciones

| ID | Amenaza | Fuente | Mitigación | Verificación | Riesgo residual |
|---|---|---|---|---|---|
| T01 | Inyección de prompt desde informes o código que cambia el comportamiento del modelo | A1, A2 | El contenido va delimitado con marcadores únicos por llamada que no puede cerrar; la salida solo puede ser JSON con un esquema cerrado; nada de lo que diga el modelo se ejecuta | `tests/security/test_untrusted.py::test_content_cannot_close_the_fence`, `tests/llm/test_llm_security.py::test_prompt_injection_is_fenced_and_cannot_close_block`, `tests/llm/test_pipeline.py::test_report_injection_is_fenced_as_data`, `tests/llm/test_pipeline.py::test_extra_fields_from_model_are_rejected` | El modelo puede ser engañado y proponer una clasificación errónea: por eso toda sugerencia requiere revisión humana |
| T02 | El modelo ejecuta comandos, usa herramientas o accede a la red | A2 | No se ofrecen herramientas; las respuestas con llamadas a herramientas se rechazan; política estática (AST) que prohíbe `subprocess`, `eval`, red, etc. fuera de módulos revisados; el lado del modelo no puede importar el laboratorio | `tests/llm/test_llm_security.py::test_no_tools_are_offered`, `tests/llm/test_llm_security.py::test_tool_call_responses_are_rejected`, `tests/security/test_static_policies.py::test_no_command_execution_or_network_outside_allowlist`, `tests/security/test_static_policies.py::test_model_side_cannot_reach_lab`, `tests/security/test_static_policies.py::test_pipeline_cannot_touch_scope_or_network` | Ninguno conocido mientras la política estática se mantenga |
| T03 | La IA modifica hallazgos, el alcance o su propia atribución | A2 | Las sugerencias son inmutables (triggers SQLite); solo una persona las acepta desde la interfaz; el origen de cada hallazgo es inmutable | `tests/llm/test_pipeline.py::test_triage_only_suggests_and_never_changes_findings`, `tests/llm/test_pipeline.py::test_suggestions_are_immutable_in_db`, `tests/security/test_static_policies.py::test_ai_review_only_from_human_ui`, `tests/security/test_import_security.py::test_origin_is_immutable_in_db` | — |
| T04 | Se atribuyen al modelo vulnerabilidades que ya detectaron las herramientas | A2 | Atribución explícita (acreditada, solapada, duplicada) y métricas que solo acreditan al modelo lo que ninguna herramienta del conjunto detectó | `tests/llm/test_pipeline.py::test_code_review_attribution`, `tests/llm/test_experiments.py::test_tools_plus_ai_credits_only_new_vulns` | El cotejo por ubicación (±3 líneas) es aproximado |
| T05 | Fuga de secretos a un proveedor externo | A1, A3 | Redacción obligatoria antes de cualquier proveedor; el mapa de marcadores no sale del equipo; el código no se envía a modelos externos salvo permiso explícito | `tests/llm/test_llm_security.py::test_no_secret_leaves_the_machine`, `tests/llm/test_pipeline.py::test_code_review_redacts_secrets_and_fences_code`, `tests/llm/test_llm_security.py::test_source_code_blocked_for_external_by_default` | La redacción se basa en patrones y entropía: un secreto con formato desconocido puede escapar. Por eso el envío de código a externos está desactivado por defecto |
| T06 | La verdad de referencia llega al modelo y falsea el experimento | A2 | La verdad nunca se incluye en prompts; política estática que impide al lado del modelo importarla | `tests/llm/test_experiments.py::test_ground_truth_is_never_sent`, `tests/security/test_static_policies.py::test_ground_truth_unreachable_from_model_side` | — |
| T07 | Robo o exposición de claves de API | A6, A3 | Las claves solo se leen de variables de entorno o de un fichero 0600; nunca se guardan en la BD ni en la auditoría; solo viajan en la cabecera de autenticación; los errores del proveedor no se reflejan | `tests/llm/test_llm_security.py::test_keys_never_stored`, `tests/llm/test_llm_security.py::test_api_key_only_in_auth_header`, `tests/llm/test_llm_security.py::test_secrets_file_requires_private_permissions`, `tests/llm/test_llm_security.py::test_error_bodies_are_not_echoed` | Un proceso con la misma cuenta de usuario puede leer el entorno |
| T08 | Un proveedor o servidor privado malicioso responde con redirecciones o respuestas enormes | A3 | Cliente HTTP sin redirecciones, con límite de tamaño y política de URL base | `tests/llm/test_llm_security.py::test_http_client_refuses_redirects`, `tests/llm/test_llm_security.py::test_http_client_limits_response_size`, `tests/llm/test_llm_security.py::test_base_url_policy_rejects` | — |
| T09 | Pruebas dinámicas contra destinos no autorizados o de producción | A7 | `ScopeGuard`: denegación por defecto, alcance por proyecto y tipo de prueba, IP de metadatos siempre denegadas, URL engañosas rechazadas | `tests/security/test_scope_guard.py::test_default_deny`, `tests/security/test_scope_guard.py::test_tricky_urls_denied`, `tests/security/test_scope_guard.py::test_metadata_ip_denied_even_in_authorized_env`, `tests/security/test_lab.py::test_dynamic_scan_requires_lab_scope` | Una persona puede aprobar un destino equivocado: las tres declaraciones obligatorias lo dificultan, no lo impiden |
| T10 | Ampliación del alcance sin aprobación humana (por la IA o por código) | A2, A7 | Las entradas solo nacen al aprobar una solicitud (también lo impone un trigger); solo humanos aprueban, solo desde la interfaz; la prueba pasiva no implica la activa | `tests/security/test_scope_guard.py::test_only_humans_approve`, `tests/security/test_scope_guard.py::test_db_refuses_entries_without_approved_request`, `tests/security/test_static_policies.py::test_scope_approval_only_from_human_ui`, `tests/security/test_scope_guard.py::test_active_scan_requires_explicit_grant` | — |
| T11 | DNS rebinding: el destino aprobado pasa a resolver a otra IP | A4 | Todas las IP se comprueban en cada decisión; el laboratorio usa un resolvedor estático y fija la IP con `--add-host` | `tests/security/test_scope_guard.py::test_lab_host_resolving_outside_lab_is_denied`, `tests/security/test_lab.py::test_lab_resolver_never_uses_dns`, `tests/security/test_lab.py::test_lab_target_validation` | — |
| T12 | Recorrido de rutas o enlaces simbólicos para leer fuera del código autorizado | A1 | Rutas canonicalizadas; enlaces que escapan rechazados; el lector nunca escribe | `tests/security/test_scope_guard.py::test_paths`, `tests/llm/test_pipeline.py::test_symlinks_are_not_followed`, `tests/security/test_static_policies.py::test_source_reader_never_writes`, `tests/security/test_lab.py::test_code_scans_require_path_scope` | — |
| T13 | Comandos arbitrarios en el laboratorio | A2, A1 | Solo acciones cerradas con argv construido en Python; un único ejecutor sin shell que solo admite `docker`; las rutas no pueden alterar `--mount`; solo humanos, solo desde la interfaz o la CLI | `tests/security/test_lab.py::test_command_shapes`, `tests/security/test_lab.py::test_executor_only_runs_docker`, `tests/security/test_lab.py::test_unsafe_host_paths_rejected`, `tests/security/test_static_policies.py::test_lab_commands_only_built_from_fixed_actions`, `tests/security/test_static_policies.py::test_lab_actions_only_from_human_ui`, `tests/security/test_lab.py::test_only_humans_launch_actions` | — |
| T14 | La aplicación objetivo o una herramienta comprometida alcanza Internet o la red del usuario | A4, A5 | Red Docker interna sin salida ni puertos publicados; Semgrep y Trivy sin red; contenedores sin capacidades, sin nuevos privilegios, con límites y en solo lectura | `tests/security/test_lab.py::test_compose_is_isolated`, `tests/security/test_lab.py::test_tool_containers_are_read_only` | Un escape del contenedor (fallo del núcleo o de Docker) quedaría fuera de estas defensas. Juice Shop no puede ir en solo lectura porque reescribe sus ficheros al arrancar |
| T15 | Imagen Docker sustituida en el registro | A5 | Imágenes fijadas por etiqueta y digest del índice; `lab-prepare` registra los digests en la auditoría | `tests/security/test_lab.py::test_images_are_pinned_by_digest` | Si el editor publica una imagen maliciosa con ese digest antes de fijarlo, el digest no protege |
| T16 | Dependencia de Python vulnerable | A5 | `uv.lock` con versiones exactas; `make audit-deps` contrasta con OSV | Manual (`make audit-deps`) | La revisión no es automática ni continua |
| T17 | Ficheros hostiles en la importación (XXE, billion laughs, tamaño, profundidad) | A1 | Parser XML endurecido y límites de tamaño, profundidad y número de hallazgos | `tests/security/test_import_security.py::test_hostile_xml_rejected`, `tests/security/test_import_security.py::test_size_limit`, `tests/security/test_import_security.py::test_depth_limit`, `tests/security/test_import_security.py::test_findings_limit` | — |
| T18 | XSS en la interfaz con contenido de informes o del modelo | A1, A2 | Todo texto variable insertado en HTML pasa por `html.escape`; las referencias de los informes no se enlazan | `tests/integration/test_cli_and_app.py::test_finding_detail_escapes_report_content`, `tests/integration/test_cli_and_app.py::test_ai_review_tab_flow` | Un futuro `st.html` sin escape: el test de la interfaz cubre las vistas principales, no todas |
| T19 | Inyección de fórmulas en exportaciones CSV o de Markdown en informes | A1 | Celdas neutralizadas y Markdown escapado | `tests/security/test_import_security.py::test_csv_formula_injection_neutralized`, `tests/security/test_import_security.py::test_markdown_escaping` | — |
| T20 | Manipulación o borrado del registro de auditoría | A6 | Solo anexado (triggers), HMAC encadenado con clave fuera de la BD, anclas en fichero aparte, checkpoint externo | `tests/security/test_audit_integrity.py::test_detects_content_modification`, `tests/security/test_audit_integrity.py::test_detects_tail_truncation_via_anchors`, `tests/security/test_audit_integrity.py::test_rewrite_with_stolen_key_only_detected_by_external_checkpoint` | Quien controle la cuenta puede reescribirlo todo; solo un checkpoint guardado fuera lo delata |
| T21 | Secretos en el registro de auditoría o en la BD | A1 | Redacción antes de auditar y de almacenar hallazgos; salida de herramientas redactada | `tests/security/test_audit_integrity.py::test_secrets_never_reach_the_log`, `tests/security/test_import_security.py::test_secrets_never_stored` | Igual que T05: redacción por patrones |
| T22 | Lectura de la BD o de la clave por otros usuarios locales | A6 | Directorio 0700, ficheros 0600; se rechaza una clave con permisos laxos | `tests/security/test_audit_integrity.py::test_db_file_is_private`, `tests/security/test_audit_integrity.py::test_insecure_key_permissions_refused` | El directorio de salida de cada ejecución del laboratorio es 0777 (ZAP escribe con otro UID), dentro de la base 0700 |
| T23 | Acceso a la interfaz desde la red local | A8 | Streamlit en `127.0.0.1`, XSRF activo, sin telemetría | `tests/security/test_static_policies.py::test_streamlit_only_listens_locally` | Otro proceso local puede abrir la interfaz: no hay autenticación (supuesto de un solo usuario) |
| T24 | Resultados de experimentos alterados después de medirlos | A6, A7 | Experimentos, ejecuciones, verdad de referencia e historial del laboratorio congelados por triggers | `tests/llm/test_experiments.py::test_results_are_frozen_in_db`, `tests/security/test_lab.py::test_failures_and_history_are_recorded` | Los triggers detienen errores y código, no a quien edite la BD a mano (ver T20) |
| T25 | Baliza: una imagen remota en Markdown (`![](http://…)`) dentro de un título, un error de herramienta o una respuesta del modelo hace que la interfaz o el visor del informe exportado contacte con un servidor externo | A1, A2 | Todo texto variable que se muestra con componentes Markdown pasa por `ui.md` (escapa la sintaxis); los informes Markdown exportados escapan corchetes, barras y HTML | `tests/security/test_import_security.py::test_ui_markdown_text_is_literal`, `tests/security/test_import_security.py::test_markdown_escaping` | Un componente Markdown nuevo con texto externo sin `ui.md` |
| T26 | La interfaz del servidor queda accesible desde internet (no tiene login) | A9 | Escucha solo en `127.0.0.1`; se publica con `tailscale serve` (solo tailnet); Funnel nunca se activa y `setup.sh comprobar` lo vigila | `tests/security/test_cloud_deploy.py::test_service_listens_only_on_loopback_and_not_as_root`, `tests/security/test_cloud_deploy.py::test_interface_is_published_only_inside_the_tailnet` | Quien acceda a la cuenta de Tailscale o a un dispositivo de la tailnet llega a la interfaz |
| T27 | Compromiso del servidor desde internet (SSH, servicios expuestos) | A9 | Cortafuegos que deniega todo lo entrante salvo Tailscale; SSH por Tailscale; reglas del proveedor eliminadas; actualizaciones de seguridad automáticas; el cierre no deja fuera a quien entra por IP pública | `tests/security/test_cloud_deploy.py::test_firewall_denies_all_incoming_except_tailscale` | Vulnerabilidades del propio Tailscale o del núcleo; eliminar la regla del proveedor es un paso manual |
| T28 | Binarios alterados durante la instalación del servidor | A5 | `uv` fijado por versión y SHA-256; Docker y Tailscale desde sus repositorios apt firmados; nada se canaliza a una shell | `tests/security/test_cloud_deploy.py::test_downloads_are_pinned_and_nothing_is_piped_to_a_shell` | Se confía en las claves de firma de Docker y Tailscale |
| T29 | Robo o abuso de las claves de API guardadas en el servidor | A6, A9 | Se introducen sin eco ni argumentos (no quedan en el historial ni en `ps`), se guardan 0600 para el usuario de servicio; claves dedicadas con límite de gasto | `tests/security/test_cloud_deploy.py::test_api_keys_are_read_without_echo_and_stored_private` | Quien sea root en el servidor puede leerlas |
| T30 | Escalada a root a través de Docker | A2, A1 | La aplicación solo puede lanzar las acciones fijas del laboratorio; servicio sin privilegios con systemd endurecido; servidor dedicado | `tests/security/test_lab.py::test_executor_only_runs_docker`, `tests/security/test_static_policies.py::test_lab_commands_only_built_from_fixed_actions`, `tests/security/test_cloud_deploy.py::test_service_listens_only_on_loopback_and_not_as_root` | El grupo `docker` equivale a root: una ejecución remota de código en la aplicación daría control del servidor |
| T31 | LM Studio del Mac expuesto a la red al conectarlo con el servidor | A8, A9 | LM Studio sigue en `127.0.0.1` y se publica con `tailscale serve` solo en la tailnet, en lugar de "Serve on Local Network" | Manual (guía de despliegue, §7) | Los demás dispositivos de la tailnet también llegan a él salvo que se limite con las ACL de Tailscale |

## 6. Riesgos aceptados

- **Sin autenticación en la interfaz**: es de un solo usuario y solo se llega a ella
  desde el propio equipo o, en el servidor, desde la tailnet (T23, T26).
- **Grupo `docker` en el servidor**: equivale a root; por eso el servidor es dedicado
  (T30).
- **El adversario con la cuenta del usuario** puede hacer casi todo; la defensa es la
  detección con checkpoints externos (T20).
- **Redacción heurística**: el envío de código a proveedores externos está desactivado
  por defecto y requiere una decisión consciente (T05).
- **Juice Shop sin `read_only`** y directorio de salida 0777 (T14, T22).

## 7. Fuera de alcance

- Pruebas dinámicas contra entornos externos autorizados (no implementadas: el
  laboratorio solo apunta a sus propios servicios).
- Despliegue multiusuario o público en internet.
- Defensa frente a escapes de contenedor o vulnerabilidades del propio Docker.
