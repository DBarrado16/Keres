# Motor de IA compatible con OpenAI · plan de implementación

> **Para quien lo ejecute:** usa superpowers:subagent-driven-development (recomendado) o superpowers:executing-plans, tarea a tarea. Los pasos llevan casilla (`- [ ]`).

**Objetivo:** que la priorización y la detección de versión hablen con cualquier servidor compatible con OpenAI (`/v1/chat/completions`), local o externo, con la clave en una variable de entorno y el externo solo activado a conciencia.

**Arquitectura:** `dedalo/modelo.py` sustituye la API propia de Ollama (`/api/generate`, `/api/tags`) por un cliente `/v1` con la comprobación local/externo; el portal guarda un ajuste global en la tabla `config` (sin migración) y lo usan el análisis y la detección; la interfaz gana un bloque «IA»; Claude se queda, ahora también sujeto a `--sin-internet`.

**Tecnología:** Python ≥ 3.12, solo librería estándar (`urllib`); `unittest`.

**Spec:** `docs/superpowers/specs/2026-11-12-motor-openai-design.md` (léelo antes: aquí solo están las decisiones de plan).

## Restricciones globales

- Sin paquetes de pip. Sin migración de esquema (`config` ya existe: `auditoria.get_config` / `set_config`).
- Código y comentarios en español. En Windows el checkout es CRLF: edita con la herramienta de edición, nunca `sed -i`.
- «Contrato = código»: `docs/CONTRATOS.md` se corrige en el mismo cambio (tarea 6).
- Pocos tests, solo de las reglas del proyecto y de fallos posibles; sin red real ni navegador. `python -m unittest discover -s tests` termina en `OK` (hoy 705).
- No se abren `portal_datos/`, `salida/`, `pruebas_locales/`, `RESUMEN.md`, `*.sqlite3` ni capturas.
- Commits que terminan con `Co-Authored-By: Claude Sonnet 5.5 <noreply@anthropic.com>`.
- Valores fijos: variable de la clave `DEDALO_IA_CLAVE`; URL por defecto `http://127.0.0.1:11434/v1`; tiempo máximo 120 s; `temperature` 0; sin `max_tokens`; local = loopback (`targets.is_local_host`); externo = el resto, solo `https`; URL sin usuario, contraseña, parámetros ni fragmento.

## Enfoque de revisión (lo que el spec implica y ninguna tarea lista)

Cada línea tiene su test en la tarea dueña del código.

1. **URL con credenciales** (`https://usuario:clave@host/v1`) o nombres que parecen locales (`127.0.0.1.example.com`, `localhost.example.com`): son externos o se rechazan; nunca se tratan como loopback (tarea 2).
2. **URL sin `/v1`** (`http://127.0.0.1:8080`): el servidor contesta 404; el error debe decir «¿falta `/v1` en la URL?» en vez de un «HTTP 404» pelado (tarea 2).
3. **Respuesta sin texto** (`content: null`, lista vacía, `choices` ausente): `ValueError` claro, no un `TypeError` que tumbe el hilo (tarea 2).
4. **El servidor devuelve la clave en el cuerpo de un error**: ningún mensaje del portal la contiene (tarea 2).
5. **El operador cambia de servidor a mitad de un análisis**: la pregunta siguiente no se envía y el análisis acaba en error (tarea 3).

---

### Tarea 1: Medir el `/v1` de Ollama (sin código del repo)

Decide un detalle de la tarea 2 antes de escribirla. Lo hace quien ejecuta, a mano, con el Ollama de Doro (`%LOCALAPPDATA%\Programs\Ollama\ollama.exe`, hoy parado).

**Archivos:** un script suelto en el directorio de trabajo temporal; nada en el repo.

- [ ] **Paso 1:** arrancar Ollama con `OLLAMA_NO_CLOUD=1` y mirar `GET http://127.0.0.1:11434/v1/models`; elegir un modelo pequeño que no sea de razonamiento y, si Doro tiene alguno, uno de razonamiento (`ollama list`).
- [ ] **Paso 2:** con el script, enviar a cada modelo el mismo prompt de `prioridad.py` (un host de `ejemplos/`) por `/v1/chat/completions` con `response_format` de tipo `json_schema` (`prioridad.ESQUEMA`) y `temperature: 0`. Anotar si la respuesta cumple el esquema y los segundos.
- [ ] **Paso 3:** con el de razonamiento, repetir con y sin `"reasoning_effort": "none"`. Comparar con los 35 s de la API propia con `think: false`.
- [ ] **Paso 4:** escribir el resultado en una línea en la sección «Resultado de la medición» al final de este plan y fijar la regla para la tarea 2: o bien `reasoning_effort: "none"` se envía solo a destinos locales, o bien no se envía. Si ni así se acerca a los 35 s, **parar y avisar a Doro** antes de seguir: el diseño prevé conservar la API propia de Ollama como segundo camino y eso cambia el plan.
- [ ] **Paso 5:** commit del plan con el resultado.

---

### Tarea 2: Cliente OpenAI y comprobación de destino en `modelo.py`

**Archivos:**
- Modificar: `dedalo/modelo.py`
- Modificar: `tests/test_modelo.py` (sale lo de `/api/generate` y `/api/tags`; entra el servidor falso `/v1`), `tests/test_modelo_claude.py`

**Interfaces:**
- Produce (las usan las tareas 3 y 4):
  - `IA_URL = "http://127.0.0.1:11434/v1"`; `CLAVE_IA_ENV = "DEDALO_IA_CLAVE"`. `OLLAMA = "http://127.0.0.1:11434"` se queda (alias `--ollama` y `ensure_running`).
  - `check_url(url: str, sin_internet: bool = False) -> tuple[str, bool]`: devuelve la URL sin barra final y si es externa. `ValueError` si no es `http`/`https`, si lleva usuario, contraseña, parámetros o fragmento, si es externa y no es `https`, o si es externa con `sin_internet`.
  - `host_de(url: str) -> str`: `netloc` en minúsculas; es lo que se acepta.
  - `check_model(name: str, externo: bool = False) -> str`: misma forma de nombre; los `cloud` / `…-cloud` solo se rechazan si no es externo.
  - `generate(prompt: str, model: str, url: str = IA_URL, timeout: int = 120, schema: dict | None = None, *, aceptado: str = "", sin_internet: bool = False) -> str`
  - `list_models(url: str = IA_URL, timeout: int = 5, *, aceptado: str = "", sin_internet: bool = False) -> list[dict]`: `[{"nombre": id}]` ordenado sin distinguir mayúsculas; en local sin los `cloud`.
  - `answers(url: str = IA_URL, timeout: int = 2) -> bool` (solo local, como hoy).
  - `generate_claude(..., sin_internet: bool = False)`: con `sin_internet`, `ValueError` antes de conectar.
- Se eliminan: el `generate` y el `list_models` de la API propia de Ollama y `generador` (la elección de motor pasa a `web.py`).
- `ensure_running(host, wait)` conserva su contrato (recibe la base de Ollama, sin `/v1`) y por dentro pregunta con `host + "/v1"`.

**Reglas de `generate` y `list_models`:** si el destino es externo y `host_de(url) != aceptado`, `ValueError` que dice que hay que aceptarlo en el portal, **antes** de abrir ninguna conexión. Sin proxy del sistema ni redirecciones (se conserva `_OPENER`). La clave sale de `os.environ[CLAVE_IA_ENV]` y se envía como `Authorization: Bearer`; sin variable, ninguna cabecera. Los errores no incluyen la clave ni el cuerpo de la respuesta.

**Petición:** `POST {url}/chat/completions` con `model`, `messages` (un mensaje de usuario con el prompt), `temperature` 0, `stream` falso y `response_format`: `{"type": "json_schema", "json_schema": {"name": "respuesta", "schema": schema}}` o `{"type": "json_object"}` sin esquema. Si responde 400 o 422, **un** reintento con solo `model` y `messages`. Si responde 404, el error pregunta si falta `/v1`. Aplicar la regla de la tarea 1 sobre `reasoning_effort`.

- [ ] **Paso 1: tests que fallan** en `tests/test_modelo.py`, con un `FakeOpenAI` (`BaseHTTPRequestHandler` en `127.0.0.1` que anota ruta, cabeceras y cuerpo y contesta `{"choices": [{"message": {"content": "ok"}}]}`) y el `serving()` de siempre:
  - `test_pide_una_respuesta_entera_a_chat_completions`: ruta `/v1/chat/completions`; cuerpo con `model`, un único mensaje `user`, `temperature == 0`, `stream is False` y `response_format["json_schema"]["schema"] == schema`; devuelve `"ok"`.
  - `test_la_clave_va_como_bearer_y_sin_clave_no_hay_cabecera`: con `patch.dict(os.environ, {"DEDALO_IA_CLAVE": "secreta"})` la cabecera es `Bearer secreta`; sin variable, `Authorization` es `None`.
  - `test_un_400_se_repite_una_vez_sin_response_format`: el falso contesta 400 si el cuerpo trae `response_format` y 200 si no; resultado `"ok"`, dos peticiones.
  - `test_un_404_pregunta_por_el_v1`: el error contiene `/v1`.
  - `test_una_respuesta_sin_texto_es_un_error`: para `content: null`, `choices: []` y cuerpo `{}`, `assertRaises(ValueError)`.
  - `test_ningun_error_contiene_la_clave`: el falso contesta 500 y 401 con la clave en el cuerpo; `str(exc)` no la contiene.
  - `test_externo_exige_https_y_la_aceptacion_de_ese_host` (con `patch.object(modelo._OPENER, "open")` y `assert_not_called`): `https://openrouter.ai/api/v1` con `aceptado=""` y con `aceptado="otro.example"` → `ValueError`; con `aceptado="openrouter.ai"` conecta; `http://10.0.0.5:8080/v1` → `ValueError` de https; con `sin_internet=True` el externo aceptado también se rechaza.
  - `test_check_url`: `http://127.0.0.1:8080/v1/` → `("http://127.0.0.1:8080/v1", False)`; `https://usuario:clave@example.com/v1`, `https://example.com/v1?x=1` y `ftp://127.0.0.1/v1` → `ValueError`; `http://127.0.0.1.example.com/v1` y `http://localhost.example.com/v1` → `ValueError` por http externo.
  - `test_un_modelo_cloud_se_rechaza_en_local_y_no_en_externo`: `check_model("gpt-oss:120b-cloud")` falla (mensaje con «nube»); `check_model("anthropic/claude-sonnet-4.5", externo=True)` y `check_model("meta-llama/llama-3.3-70b-instruct:free", externo=True)` valen.
  - `test_lista_los_modelos_de_v1_models`: `{"data": [{"id": "b"}, {"id": "A"}, {"id": "x:cloud"}, 5]}` → `[{"nombre": "A"}, {"nombre": "b"}]`; un fallo de red es `ValueError`.
  - Conservar, adaptados a `/v1`: sin proxy del sistema, redirección no seguida, solo loopback para `answers`, y los de `ensure_running`.
  - En `test_modelo_claude.py`: `test_con_sin_internet_no_conecta` (`generate_claude(..., sin_internet=True)` → `ValueError`, sin abrir conexión).
- [ ] **Paso 2:** `python -m unittest tests.test_modelo tests.test_modelo_claude -v` → fallan.
- [ ] **Paso 3:** implementar lo de «Interfaces», borrar el cliente de Ollama y `generador`, y actualizar el docstring del módulo (ahora dice «Ollama»).
- [ ] **Paso 4:** mismo comando → pasan.
- [ ] **Paso 5: commit** `feat(modelo): cliente compatible con OpenAI y comprobación local/externo`. (El portal aún usa el cliente viejo: la suite entera no pasa hasta la tarea 3, así que el commit queda en la rama sin fusionar.)

---

### Tarea 3: El ajuste global y su uso en `web.py`

**Archivos:**
- Modificar: `dedalo/web.py` (`PortalStore.__init__`, `models`, `analyze`, `_analyse`, `version_config`, `set_version_config`, `_maybe_queue_version`, `_detect`, rutas GET/POST)
- Crear: `tests/test_web_ia.py`
- Modificar: `tests/test_web.py` (los que parchean `dedalo.web.modelo.generate`, el que pasa `modelo=` a `/analizar` y el `Namespace` de `serve_portal`, línea ~2384), `tests/test_web_version.py`

**Interfaces:**
- Consume: lo de la tarea 2.
- Produce (las usa la tarea 5):
  - `PortalStore(..., model=modelo.DEFAULT_MODEL, ia_url=modelo.IA_URL, ...)` en lugar de `ollama=`; guarda `self.model_option` y `self.url_option` (los valores iniciales).
  - Ajuste en `config`: `ia_url`, `ia_modelo`, `ia_acepta` (el `host_de` aceptado, o vacío). Mandan sobre `self.url_option` / `self.model_option` en cuanto hay algo guardado.
  - `PortalStore.ia_config() -> dict`: `{"url", "modelo", "host", "externo", "aceptado", "clave_definida", "sin_internet", "aviso"}`. `aviso` está vacío en local y, en externo, es la constante `IA_AVISO` (nombra lo que sale: IP, nombres, puertos, producto y versión, CPE, vulnerabilidades y un trozo del HTML, cabeceras y TLS de las webs capturadas; y el host).
  - `PortalStore.set_ia_config(payload) -> dict` (igual que `ia_config`): `payload` puede traer `url`, `modelo` y `acepta` (bool). Valida con `check_url(url, self.sin_internet)` y `check_model`. Cambiar de host borra la aceptación; `acepta: true` guarda el host solo si es externo; `acepta: false` la borra. Rechaza (`ValueError`) lo que no sea objeto.
  - `GET` y `POST /api/ia-config` devuelven `ia_config()`. `GET /api/modelos` devuelve `{"modelos": [...], "error": str}` sobre el ajuste vigente (el error incluye «acepta primero» si es externo sin aceptar).
  - `POST /api/jobs/<id>/analizar` ya no lee `modelo` del cuerpo.
  - `version_config()` / `set_version_config()`: motores `"openai"` y `"claude"`; un `"ollama"` guardado o recibido se lee y se guarda como `"openai"`. El modelo del motor `openai` es el del ajuste IA (el `model` recibido se ignora); el de Claude, `modelo.CLAUDE_DEFAULT`. Con `"openai"` externo, `aviso` es `IA_AVISO`; con `"claude"`, `VERSION_AVISO`.
  - Cada ejecución guarda en sus parámetros `{"modelo", "servidor", "externo"}` (análisis) y `{"engine", "model", "servidor", "externo"}` (detección), con la URL ya sin credenciales.
  - Una función interna `_ia_args(schema) -> dict` relee el ajuste **en cada pregunta** (alcance del «justo antes», como §0.3) y devuelve los argumentos de `modelo.generate`; `ValueError` si falta el modelo.

- [ ] **Paso 1: tests que fallan** en `tests/test_web_ia.py` (portal con `PortalStore` sobre un directorio temporal, `modelo.generate` y `list_models` parcheados salvo donde se dice):
  - `test_por_defecto_es_local_y_no_pide_aceptar`: `ia_config()` → `externo False`, `aviso ""`.
  - `test_un_servidor_externo_no_se_usa_hasta_aceptar_ese_host`: tras `set_ia_config({"url": "https://openrouter.ai/api/v1", "modelo": "openai/gpt-4o"})`, `externo True`, `aceptado False`, `analyze` → `ValueError`; tras `{"acepta": True}`, encola; tras cambiar a `https://api.openai.com/v1`, `aceptado` vuelve a `False`.
  - `test_con_sin_internet_se_rechaza_el_externo`: `PortalStore(..., sin_internet=True)`; `set_ia_config` con URL externa → `ValueError`.
  - `test_la_clave_no_sale_en_ninguna_respuesta`: con `DEDALO_IA_CLAVE=secreta-xyz` en el entorno, `json.dumps` de `ia_config()`, `models()`, `version_config()` y de lo que devuelve `analyze` no contiene `secreta-xyz`; `clave_definida` es `True`.
  - `test_cambiar_de_servidor_a_mitad_de_un_analisis_corta_el_envio`: el `generate` parcheado, en su primera llamada, hace `set_ia_config` a otra URL externa sin aceptar; la segunda pregunta no llega al `generate` real y el análisis acaba en `error` (usar `modelo.generate` real contra `patch.object(modelo._OPENER, "open")` con `assert_called` solo la primera vez).
  - `test_el_analisis_guarda_a_quien_se_mando`: los parámetros del análisis llevan `servidor` y `externo`.
  - `test_un_motor_ollama_guardado_se_lee_como_openai`: `auditoria.set_config(con, "version_engine", "ollama")` → `version_config()["engine"] == "openai"`.
  - `test_la_deteccion_con_claude_y_sin_internet_no_conecta`: portal con `sin_internet=True` y `engine="claude"` → la detección acaba en error sin llamar a la API.
  - Adaptar los de `test_web.py` y `test_web_version.py` que fallen por los cambios de interfaz.
- [ ] **Paso 2:** `python -m unittest tests.test_web_ia tests.test_web tests.test_web_version -v` → fallan.
- [ ] **Paso 3:** implementar. El generador de la detección se arma en `web.py` (`openai` → `modelo.generate(prompt, **self._ia_args(esquema))`; `claude` → `modelo.generate_claude(prompt, modelo_claude, schema=…, sin_internet=self.sin_internet)`).
- [ ] **Paso 4:** mismo comando → pasan; después `python -m unittest discover -s tests` → `OK`.
- [ ] **Paso 5: commit** `feat(web): ajuste global del motor de IA y su uso en análisis y detección`.

---

### Tarea 4: Línea de comandos

**Archivos:**
- Modificar: `dedalo/cli.py` (`build_parser`, líneas ~90-99 y ~437), `dedalo/web.py` (`serve_portal`)
- Modificar: `tests/test_dedalo.py` (cerca de la línea 812), `tests/test_web.py` (`Namespace`)

**Interfaces:**
- Consume: `modelo.check_url`, `modelo.IA_URL`, `modelo.OLLAMA`.
- Produce: `--ia-url` (por defecto `modelo.IA_URL`); `--ollama HOST` sigue siendo alias (solo loopback, por defecto `None`) y equivale a `--ia-url HOST/v1`; `--modelo` y `DEDALO_MODELO` sin cambios; `--arrancar-ollama` sin cambios de nombre.
- `serve_portal` resuelve la URL inicial así: `args.ollama` si se dio, si no `args.ia_url`; la valida con `check_url(url, args.sin_internet)` (con `--sin-internet` y URL externa: `ValueError` «con --sin-internet el servidor de IA tiene que estar en este equipo»). Arranca Ollama (`modelo.ensure_running`) solo con `--arrancar-ollama` y solo si la URL es local y su puerto es el de Ollama (11434) o se dio `--ollama`; si no, no arranca nada y no avisa.

- [ ] **Paso 1: tests que fallan:** `test_ia_url_por_defecto_y_ollama_como_alias` (`parse_args(["web"]).ia_url == modelo.IA_URL`; `["web", "--ollama", "http://127.0.0.1:11500"].ollama == "http://127.0.0.1:11500"`; `--ollama http://10.0.0.5:11434` → `SystemExit`); `test_sin_internet_rechaza_una_url_de_ia_externa` (`serve_portal` con `ia_url="https://openrouter.ai/api/v1"` y `sin_internet=True` → `ValueError`, sin construir el portal).
- [ ] **Paso 2:** `python -m unittest tests.test_dedalo tests.test_web -v` → fallan los nuevos.
- [ ] **Paso 3:** implementar y pasar el `Namespace` del test existente a `ia_url=…, ollama=None`.
- [ ] **Paso 4:** `python -m unittest discover -s tests` → `OK`.
- [ ] **Paso 5: commit** `feat(cli): --ia-url y --ollama como alias`.

---

### Tarea 5: Interfaz

**Archivos:**
- Modificar: `dedalo/static/index.html` (bloque de la detección, línea ~54; selector de modelo de Priorización), `dedalo/static/app.js` (`renderModels` y `loadModels` ~422-448, `saveVersionConfig` ~859-884, el botón `analyze-job` ~344-350 y ~886), la hoja de estilos en `dedalo/static/` y `DESIGN.md` solo si añade un patrón nuevo.

**Interfaces:**
- Consume: `GET`/`POST /api/ia-config`, `GET /api/modelos`, `POST /api/jobs/<id>/analizar` (sin cuerpo), `GET`/`POST /api/version-config` (motores `openai` | `claude`), tal como los fija la tarea 3.
- Comportamiento que fija el spec: en Priorización, el desplegable «Modelo» pasa a un bloque **IA** con URL, modelo (texto con `<datalist>` alimentado por `/api/modelos`; escribir a mano siempre vale), estado, botón **Probar** (llama a `/api/modelos` y enseña el error o cuántos modelos hay) y «Clave: definida en `DEDALO_IA_CLAVE`» o «sin clave». En local: «Servidor en este equipo». En externo: el `aviso` del portal y la casilla «Entiendo que los datos del cliente salen de este equipo hacia *host*»; sin ella, «Analizar con IA» queda desactivado con el motivo en su `title`. En Detección de versión, el selector pasa a «Compatible con OpenAI (el de Priorización)» / «Claude (API)». Se deja de usar `localStorage["dedalo-modelo"]`. Fuera todos los textos que digan «Ollama» salvo el aviso de que arrancar Ollama sigue siendo opcional.

- [ ] **Paso 1:** cargar las skills del proyecto para interfaz: `frontend-design` → `avoid-ai-design` (reutilizar los componentes de `version-setting`: nada de tarjetas ni adornos nuevos) → `webapp-testing`.
- [ ] **Paso 2:** implementar el bloque y los cambios de `app.js`. Todo lo que venga del servidor (URL, modelos, aviso) pasa por `escapeHtml` o `textContent`.
- [ ] **Paso 3: verificación** (`webapp-testing`): arrancar el portal con una ficha de `ejemplos/` y un servidor falso `/v1` en `127.0.0.1`; comprobar a mano y con capturas: (a) local: se puede analizar sin casilla; (b) cambiar a `https://openrouter.ai/api/v1`: aparece el aviso, «Analizar» desactivado, la casilla lo activa y cambiar a otro host la desmarca; (c) «Probar» con un servidor caído enseña el error; (d) el motor de detección con `claude` sigue avisando; (e) ancho de móvil sin desbordes.
- [ ] **Paso 4:** si se tocó algún color, `python design/check-contrast.py`.
- [ ] **Paso 5:** `python -m unittest discover -s tests` → `OK`.
- [ ] **Paso 6: commit** `feat(ui): bloque IA con servidor, modelo y aceptación de destinos externos`.

---

### Tarea 6: Contrato y documentación

**Archivos:** `docs/CONTRATOS.md`, `README.md`, `docs/SEGURIDAD.md`.

- [ ] **Paso 1:** `docs/CONTRATOS.md`: §0.1 (bloque 5: «un modelo local (Ollama)» → servidor compatible con OpenAI, local o, si el operador lo activa, externo); §0.4, filas `analisis` y `version` (columna «¿Conecta con objetivos?»: solo habla con el servidor de IA del ajuste; en local, loopback sin proxy ni redirecciones y sin modelos `cloud`; en externo, https, aceptación del host recomprobada antes de cada pregunta, prohibido con `--sin-internet`, y la lista de lo que sale) y los dos párrafos que siguen a la tabla (sustituir `/api/tags`, `OLLAMA_NO_CLOUD` se queda para `--arrancar-ollama`; añadir la clave y que Claude también respeta `--sin-internet`).
- [ ] **Paso 2:** `README.md`: requisito de la línea 21 (cualquier servidor compatible con OpenAI; Ollama es una opción), lanzador y `--arrancar-ollama` (líneas ~69-71), sección «Priorización» (~156-169: bloque IA, `--ia-url`, `--ollama` como alias, túnel SSH para otra máquina, `DEDALO_IA_CLAVE`, qué cuenta como externo) y «Detección de versión» (~180: motores `openai` y `claude`).
- [ ] **Paso 3:** `docs/SEGURIDAD.md`: lo que mencione Ollama o Claude, con la clave, el aviso y el recorte de lo que sale (queda para después).
- [ ] **Paso 4:** releer el contrato contra el código: cada regla de la tabla del spec («Qué es local y qué es externo») tiene su línea y su test (tareas 2-4).
- [ ] **Paso 5: commit** `docs: contrato, README y seguridad del motor compatible con OpenAI`.

---

### Tarea 7: Cierre

- [ ] **Paso 1:** `python -m unittest discover -s tests` → `OK` (anota el número de tests).
- [ ] **Paso 2: a mano**, con el Ollama de Doro por su `/v1`: analizar una ficha de `ejemplos/` con un modelo normal y con uno de razonamiento; con la detección de versión encendida, una captura de la prueba local. Anotar tiempos y resultados. Si hay `llama-server`, repetir.
- [ ] **Paso 3:** `/simplify` y después `/code-review`; además, por tocar red, clave y entrada de usuario: `differential-review`, `insecure-defaults` y `sharp-edges`.
- [ ] **Paso 4:** abrir la PR (descripción: qué cambia, qué se probó a mano y qué no, y que Ollama nativo desaparece como vía propia).

---

## Resultado de la medición

Medido el 2026-11-12 con Ollama 0.32.1 (`OLLAMA_NO_CLOUD=1`), el prompt real de `prioridad.build_prompt` (un controlador de dominio de ejemplo) y `response_format` con `prioridad.ESQUEMA`:

| Modelo | Sin `reasoning_effort` | Con `"reasoning_effort": "none"` |
| --- | --- | --- |
| `qwen2.5-coder:7b` (sin razonamiento) | 14,3 s (incluye cargar el modelo) | 3,4 s |
| `qwen3:8b` (razonamiento) | 28,5 s | 3,1 s |

Las cuatro respuestas cumplieron el esquema (nivel `alta`). **Regla para la tarea 2:** `reasoning_effort: "none"` se envía **solo a destinos locales** y va en la petición completa, de modo que el reintento mínimo tras un 400 lo quita; a un destino externo no se envía nunca. No hace falta conservar la API propia de Ollama.
