# Motor de IA compatible con OpenAI · diseño

Fecha: 2026-11-12. Origen: petición de Doro del 2026-11-11 («que sea con OpenAI o con OpenRouter, para poder usar IA local con llama.cpp o lo que sea, y la clave por si se quiere un modelo en la nube») y propuesta de un betatester (`generate_openai()` paralelo a `generate_claude()`, con la restricción de loopback relajada y aviso). Doro aprobó la dirección el 2026-11-12 («continúa con lo que me has dicho»). Lo marcado **(decisión del agente)** no lo decidió Doro: es una propuesta que puede corregir.

## Por qué

Hoy la priorización solo habla con Ollama, por su API propia, y solo si está en este equipo. Quien usa llama.cpp, LM Studio, vLLM u otro servidor local no puede usarla, y quien quiera un modelo grande en la nube tampoco (salvo la detección de versión, que sí admite Claude). Casi todos esos servidores, y OpenRouter y OpenAI, hablan el mismo protocolo: `POST /v1/chat/completions`. Un solo motor sobre ese protocolo los cubre a todos.

## Objetivos

1. Un motor **compatible con OpenAI**: URL base, modelo y clave opcional. Sirve para Ollama (por su `/v1`), llama.cpp (`llama-server`), LM Studio, vLLM, OpenRouter, OpenAI y cualquier otro que hable ese protocolo.
2. Lo usan la **priorización** y la **detección de versión**, con un único ajuste global del portal.
3. En **local** (loopback) se comporta como hoy: sin avisos, sin pasar por el proxy del sistema, sin seguir redirecciones y sin modelos que corran en la nube.
4. En **externo** (cualquier otro destino), el operador lo activa a conciencia, con aviso de lo que sale del equipo.
5. El contrato (`docs/CONTRATOS.md` §0.4) y el código dicen lo mismo.

## No objetivos (esta versión)

- Streaming, llamadas a herramientas, agentes o varias preguntas encadenadas: una petición, una respuesta entera.
- Un motor distinto por ficha: el ajuste es global, como el de la detección de versión.
- Guardar claves: no hay almacén ni pantalla para introducirlas.
- Proxy corporativo para el motor externo (hoy tampoco lo hay para Claude).
- Cambiar el prompt ni la validación de las respuestas.
- Recortar lo que sale a un motor externo (ver «Lo que viaja»).

## Anti-objetivos (fracaso aunque funcione)

- Que un servidor de fuera reciba datos del cliente sin que el operador lo haya pedido y visto en pantalla.
- Que la clave acabe en la base, en el repo, en un log, en un mensaje de error o en una respuesta de la API del portal.
- Que la clave viaje en claro por la red.
- Que un servidor «local» saque los datos del equipo sin decirlo (los modelos `…-cloud` de Ollama).

## Qué es «local» y qué es «externo»

Local es solo loopback (`127.0.0.1`, `::1`, `localhost`: `targets.is_local_host`). **Todo lo demás es externo**, también un servidor de la red del laboratorio: los datos salen de este equipo. Un servidor de otra máquina se usa con un túnel (`ssh -L 8080:127.0.0.1:8080 equipo`), que vuelve a ser local.

| | Local | Externo |
| --- | --- | --- |
| Esquema | `http` o `https` | solo `https` |
| Activación | ninguna | el operador marca que entiende que los datos salen, en el portal; la aceptación guarda el **host** y cambiar de host la anula |
| Comprobación | al guardar | al guardar **y justo antes de cada pregunta** (como el alcance, §0.3) |
| Aviso en el portal | no | sí, con lo que viaja y a qué host |
| Con `--sin-internet` | permitido | **rechazado** (también Claude, que hoy se salta el interruptor) |
| Modelos `cloud` / `…-cloud` | rechazados por nombre | n/d |
| Proxy del sistema y redirecciones | ni uno ni otras | ni uno ni otras |

La URL no puede llevar usuario, contraseña, parámetros ni fragmento.

## La clave

- Variable de entorno **`DEDALO_IA_CLAVE`**, y se envía como `Authorization: Bearer …`. Sin variable, no se envía cabecera: los servidores locales no la piden.
- **(decisión del agente)** No se lee `OPENAI_API_KEY` ni `OPENROUTER_API_KEY`: una clave pensada para otro servicio no debe poder salir hacia el que se configure aquí por descuido. La de Claude sigue siendo `ANTHROPIC_API_KEY`.
- Solo viaja por `https` o por loopback. La API del portal solo dice si está definida (`clave_definida: true/false`), nunca su valor, y el valor no aparece en ningún texto de error.

## La petición

`POST {url}/chat/completions` con `model`, un solo mensaje de usuario (el mismo prompt de hoy), `temperature: 0`, `stream: false` y `response_format` con el esquema JSON de cada análisis. La respuesta es `choices[0].message.content`; si no es texto, error.

- Si el servidor contesta **400 o 422** (no admite `response_format` o `temperature`, como pasa con algunos modelos de razonamiento), se repite **una vez** con solo `model` y `messages`: el prompt ya pide JSON y cada análisis valida lo que recibe.
- No se manda `max_tokens`: el tope lo pone el tiempo máximo de respuesta (120 s). Es **(decisión del agente)**: el nombre del parámetro cambia según el servidor y el modelo.
- Los errores de red, HTTP, JSON y tiempo agotado se convierten en `ValueError` con un texto que el portal ya sabe enseñar, sin la clave.

## Modelos

`GET {url}/models` → `data[].id`. Sirve para sugerir nombres y para el botón «Probar»; **no es obligatorio**: si el servidor no lo ofrece, el operador escribe el nombre del modelo. En local se quitan los `cloud` y `…-cloud`. Se pierde el tamaño del modelo en el desplegable, porque `/v1/models` no lo da. Con OpenRouter la lista tiene cientos de entradas: el campo es un texto con sugerencias, no un desplegable.

## Qué ve el operador

- En **Priorización**, el desplegable «Modelo» pasa a un bloque **IA**: servidor (URL), modelo (texto con sugerencias), estado y un botón **Probar**.
  - Local: «Servidor en este equipo».
  - Externo: aviso con el host y la lista de lo que sale, y la casilla «Entiendo que los datos del cliente salen de este equipo hacia *host*». Sin ella, «Analizar con IA» queda desactivado y dice por qué.
  - Clave: «definida en `DEDALO_IA_CLAVE`» o «sin clave».
- En **Detección de versión**, el selector de motor pasa a «Compatible con OpenAI (el de Priorización)» o «Claude (API)». Un `version_engine = "ollama"` ya guardado se lee como el primero.
- El modelo elegido deja de recordarse en el navegador (`localStorage`) y pasa al ajuste global.
- La interfaz sigue `DESIGN.md` y reutiliza los componentes de la detección de versión; el constructor pasa `frontend-design`, `avoid-ai-design` y `webapp-testing`.

## Línea de comandos y portal

- Nuevo **`--ia-url`** (por defecto `http://127.0.0.1:11434/v1`, el `/v1` de Ollama). `--modelo` y `DEDALO_MODELO` siguen.
- **(decisión del agente)** `--ollama HOST` sigue funcionando como alias de `--ia-url HOST/v1`, solo loopback, para no romper lo que ya lo usa.
- `--arrancar-ollama` y `iniciar_portal.cmd` no cambian: arrancan Ollama (con `OLLAMA_NO_CLOUD=1`) si la URL es de este equipo y no responde.
- Una `--ia-url` externa es el valor inicial, pero **no se usa hasta que el operador la acepta en el portal**. Con `--sin-internet`, una URL externa se rechaza al arrancar.
- El ajuste va en la tabla `config` (`ia_url`, `ia_modelo`, `ia_acepta`), sin migración de esquema. **(decisión del agente)** Manda lo guardado desde el portal; `--ia-url` y `--modelo` solo valen mientras no haya nada guardado. `POST /api/jobs/<id>/analizar` deja de recibir el modelo del navegador: el servidor usa el ajuste.
- API nueva: `GET` y `POST /api/ia-config` (como `/api/version-config`). `GET /api/modelos` sigue, sobre el ajuste vigente.

## Lo que viaja

Es lo mismo que ya va al modelo local, y desde la PR #25 incluye más de lo que parece: IP, nombres, puertos, producto, versión, CPE, vulnerabilidades y, por servicio web, código HTTP, cabeceras que delatan producto, tecnologías, TLS y **un trozo del HTML** (sin cookies ni credenciales de las cabeceras). El aviso de un motor externo lo nombra con esas palabras. Solo viaja lo que está **en alcance** en ese momento; la exclusión gana.

**(decisión del agente)** A un motor externo le llega lo mismo que a uno local. Recortarlo (por ejemplo, sin HTML) queda para después y es decisión de Doro.

## Trazabilidad

Cada análisis y cada detección guardan, como hoy, el modelo y el servidor (la URL sin credenciales), y ahora también si era externo. Así una auditoría puede decir a quién se mandaron los datos.

## Pruebas

Pocas, solo de las reglas y de los fallos posibles; el servidor falso `/v1` sustituye a `FakeOllama`. Sin red real ni navegador.

1. La petición: ruta `/chat/completions`, `temperature` 0, `Bearer` si hay clave y ninguna cabecera si no la hay.
2. La clave no sale por `http` a un destino que no sea loopback; un destino externo por `http` se rechaza.
3. Un motor externo no conecta sin la aceptación **de ese host** (ni al analizar ni al detectar), ni con la aceptación de otro host, ni con `--sin-internet`; sí al aceptarlo.
4. En local, un modelo `cloud` o `…-cloud` se rechaza (se conserva el test de hoy).
5. Sin proxy y sin redirecciones (se conservan, contra `/v1`).
6. Un 400 con `response_format` se repite una vez sin él.
7. `/models`: lista, lo que no encaja no tapa al resto, y su fallo no impide analizar.
8. Ninguna respuesta de la API del portal contiene el valor de la clave.
9. `version_engine = "ollama"` se lee como el motor compatible con OpenAI.

Salen los tests de `/api/generate` y `/api/tags`. Además, **a mano** y antes de dar el cambio por bueno: priorizar contra el Ollama de Doro por su `/v1` y contra un `llama-server` si lo hay, y medir el tiempo con un modelo de razonamiento.

## Documentación

- `docs/CONTRATOS.md`: §0.1 (bloque 5), §0.4 (filas `analisis` y `version` y los dos párrafos de debajo), que hoy dicen «solo Ollama en este equipo» y «Claude a conciencia».
- `README.md`: requisitos, «Priorización» y «Detección de versión».
- `docs/SEGURIDAD.md`: lo que mencione a Ollama o a Claude.

## Riesgos y lo que no se sabe

- **[sin verificar]** Que el `/v1` de Ollama respete `response_format` con esquema y que, sin `think: false`, un modelo de razonamiento no tarde varias veces más (con la API propia, 142 s frente a 35 s). Si tarda, para loopback se prueba `reasoning_effort: "none"`; si no basta, se mantiene la API propia de Ollama como segundo camino. Esto es lo primero que mide el constructor.
- **[sin verificar]** Que opencode sirva `/v1/chat/completions`: es un cliente que consume servidores compatibles. Si no lo sirve, se apunta Dédalo al servidor que usa por debajo (llama.cpp, LM Studio u Ollama).
- Los servidores externos cambian lo que aceptan sin avisar (`temperature` en modelos de razonamiento, nombres de parámetros): por eso el reintento mínimo.

## Fuera de este diseño

`__version__` a `1.0.0` y el §0.1 con la v1 ampliada van en cambios aparte, después de este.

## Lo que queda al constructor

Nombres internos de funciones y claves de la API, el texto exacto de los avisos, el diseño de la casilla y del bloque IA, cómo se parsea la lista de `/models` de cada servidor, y qué hacer con `--arrancar-ollama` cuando la URL local no es la de Ollama (por ejemplo, un `llama-server` en el 8080: lo razonable es no arrancar nada).
