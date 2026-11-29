<p align="center"><img src="design/logo.webp" alt="Logo de Keres: dos alas verdes enfrentadas" width="200"></p>

# Keres

Portal local para subir resultados de nmap, lanzar capturas con gowitness y consultar las imágenes por rango del cliente y subred. Por defecto: **80/TCP abierto → HTTP**, **443/TCP abierto → HTTPS**. También conserva sus comandos de consola.

La pestaña **Activos** conserva el inventario de hosts y puertos TCP/UDP abiertos de los archivos importados, incluidos servicios sin web como SSH, SMB, LDAP y DNS. Se puede consultar y exportar antes de lanzar capturas.

El selector de la esquina superior derecha alterna entre modo claro y oscuro. Recuerda la elección en este navegador; si no hay una preferencia guardada, sigue el tema del sistema.

Keres nace de Dédalo 1.0 como proyecto independiente. Si ya usabas Dédalo, al arrancar Keres en la misma carpeta de datos copia `dedalo.sqlite3` a `keres.sqlite3` (el original queda como copia de seguridad) y el navegador recupera el tema y la auditoría elegidos. Las variables `DEDALO_*` ya no se leen: ponlas como `KERES_*`; el arranque te avisa si encuentra alguna. Los planes y diseños de `docs/superpowers/` son anteriores a la separación y conservan el nombre antiguo.

La interfaz utiliza la paleta Pizarra: grises azulados y el verde del logo, en modo claro y oscuro. El diseño prioriza las capturas, con IP y puerto encima de cada imagen y agrupación por subred. Las decisiones visuales y la aplicación de `avoid-ai-design` están documentadas en `DESIGN.md` y `design/AUDIT.md`.

Acepta XML (`-oX`), grepable (`-oG`) y salida normal (`-oN`), detectados por el contenido. Al importar no ejecuta nmap ni expande los CIDR a nuevas IP: los rangos sirven para clasificar las IP de los ficheros. Lanzar Nmap es opcional y solo se hace desde el portal, a petición (ver «Escaneo con Nmap»). El navegador sí sigue redirecciones y carga los recursos de cada página.

## Requisitos

- Python 3.12 o superior. Solo usa la librería estándar; no hay paquetes que instalar con pip.
- [gowitness v3](https://github.com/sensepost/gowitness), probado con **3.2.0**. Colocar el ejecutable en `bin/gowitness.exe` (Windows), `bin/gowitness` (Linux), en el PATH o indicar `--gowitness`.
- Chrome, Chromium o Edge. Se detectan automáticamente o se indican con `--chrome`. Si no se encuentra ninguno, la captura no arranca: Keres no deja que gowitness descargue un navegador sin verificar.
- Opcional, para escanear desde el portal: [Nmap](https://nmap.org/download), en el mismo equipo. En Windows necesita además [Npcap](https://npcap.com) (lo ofrece el instalador de Nmap; pide permisos de administrador una sola vez). Keres no lo descarga ni lo instala: lo busca en `C:\Program Files (x86)\Nmap`, `C:\Program Files\Nmap`, el PATH y `/usr/bin/nmap`, o lo indicas con `--nmap`. Subir ficheros de Nmap no lo necesita.
- Opcional, para la priorización con IA: un servidor compatible con OpenAI en el mismo equipo —[Ollama](https://ollama.com), llama.cpp, LM Studio…— con un modelo, o uno externo (OpenRouter, OpenAI…) aceptado a conciencia. El resto del portal funciona sin él.

El ejecutable de gowitness no se incluye en el repositorio. `python -m keres instalar` descarga el binario oficial para Windows, Linux o macOS (Intel o ARM), comprueba su SHA-256 contra la huella fijada en `keres/gowitness.py` y lo coloca en `bin/`. El portal lo hace automáticamente al arrancar si no encuentra gowitness **o si el que encuentra es de otra versión** (lo típico en WSL/Kali, donde el gowitness del sistema no conoce los flags que usa Keres): comprueba la versión y descarga solo el binario fijado, sin pasos a mano. Solo se salta esta comprobación si se indicó `--gowitness` (ahí mandas tú). Si la descarga falla, el portal arranca igualmente y muestra el aviso. Los comandos `capturar` y `ver` no descargan nada por su cuenta.

Ejecutar los comandos desde la carpeta del proyecto. En Kali usar `python3` en lugar de `python`. Si Windows no reconoce `python`, usar `py -3.12` o la ruta del intérprete, por ejemplo:

```powershell
& "$env:LOCALAPPDATA\Programs\Python\Python312\python.exe" -m keres --help
```

## Instalación desde cero

No hace falta entorno virtual ni `pip install`: Keres solo usa la librería estándar de Python. gowitness no es un paquete de Python, sino un ejecutable independiente que Keres lanza como proceso externo. Nmap es opcional: el portal lee archivos de Nmap ya generados y solo lo necesita para el botón «Escanear con Nmap».

### Windows

1. Instala **Python 3.12 o superior** desde [python.org/downloads](https://www.python.org/downloads/). En el instalador, marca **Add python.exe to PATH**. Abre una terminal nueva y comprueba la versión con `python --version`.
2. Asegúrate de tener **Chrome o Edge**. Edge viene con Windows.
3. Clona el repositorio o copia su carpeta sin `portal_datos/`, `pruebas_locales/` ni `salida/`, que contienen datos de ejecuciones.
4. **gowitness se instala solo.** La primera vez que se abre el portal, si no lo encuentra, descarga el binario oficial 3.2.0 para tu sistema desde GitHub (unos 50 MB), comprueba su huella SHA-256 y lo guarda en `bin\`. También se puede hacer antes, desde la carpeta del proyecto:

   ```powershell
   python -m keres instalar
   ```

   Si no hay acceso a internet, descarga a mano `gowitness-3.2.0-windows-amd64.exe` desde las [versiones oficiales](https://github.com/sensepost/gowitness/releases/tag/3.2.0), renómbralo a `gowitness.exe` y déjalo en `bin\`. Con el binario ya colocado, `python -m keres instalar` comprueba si coincide con el oficial.

5. Desde la carpeta del proyecto, ejecuta las pruebas. Deben terminar en `OK`. No usan gowitness ni la red:

   ```powershell
   python -m unittest discover -s tests
   ```

6. Haz doble clic en `iniciar_portal.cmd`. Para una primera prueba sin conectar con ninguna red, sube `ejemplos/inventario.xml` y revisa la pestaña **Activos** sin iniciar capturas.
7. Opcional: comprueba capturas reales con gowitness y el navegador contra dos webs locales que levanta la propia prueba:

   ```powershell
   python -m tests.integration_local
   ```

### Kali / Linux

Los mismos pasos con estas diferencias: usa `python3` (`python3 -m keres instalar` descarga el binario de Linux y le da permiso de ejecución), instala Chromium con `sudo apt install chromium` y arranca el portal con `python3 -m keres web --abrir`. Probado en Kali sobre WSL 2 (ver «Detalles y límites»).

**Desde WSL.** `python3 -m keres` arranca el portal y lo abre en el navegador de Windows, en `http://127.0.0.1:8787`: WSL 2 reenvía ese puerto al equipo. Si en Windows ya hay otro portal abierto en ese puerto, el navegador verá el de Windows y no el de WSL: ciérralo o arranca el de WSL con `--puerto`. Chromium hace falta igualmente dentro de WSL, porque las capturas las hace el navegador de Linux. **Detectar mis redes** propone la red virtual de WSL, no la de tu equipo: escribe el alcance a mano. Su sección de VPN sí sirve para Tailscale: si en Linux no está su CLI, usa el de Windows (`/mnt/c/Program Files/Tailscale/tailscale.exe`). Las rutas de otras VPN de Windows no se ven desde WSL (en modo *mirrored* sus interfaces se llaman `ethN`).

### Para testers (WSL)

Camino corto en WSL 2 con **Kali o Debian**. Si pasas la carpeta en zip, genera el zip con `git archive -o keres.zip HEAD` (solo lleva lo versionado, sin datos de ejecuciones) y descomprímelo dentro de WSL, no en `/mnt/c` (es más lento):

```bash
bash instalar_wsl.sh
python3 -m keres
```

`instalar_wsl.sh` comprueba Python ≥ 3.12, Chromium y Nmap, instala con `apt` (pide `sudo`) lo que falte y descarga y verifica gowitness. No instala nada de IA: es opcional, y sin ella el resto funciona igual. Para una primera prueba sin tocar ninguna red, sube `ejemplos/inventario.xml` y mira la pestaña **Activos**.

Cosas a tener en cuenta:

- **Ubuntu:** su paquete `chromium` es de snap y no funciona bien en WSL. El script no lo instala y avisa; usa Kali/Debian o indica un Chromium real con `--chrome`.
- **Red:** WSL 2 sale por NAT. Un Nmap lanzado desde dentro no ve la LAN como lo haría desde Windows; para escanear tu red real activa `networkingMode=mirrored` en `.wslconfig`, o importa ficheros de Nmap hechos fuera.
- **IA con Ollama en Windows:** el portal en WSL no lo encuentra solo; indica su dirección en el portal o con `--ia-url`.

## Operar desde la web

En Windows puedes hacer doble clic en **`iniciar_portal.cmd`**. Abre el navegador y mantiene el servidor en una terminal; déjala abierta mientras trabajas. No requiere instalar paquetes con pip ni Node. Si usas [Ollama](https://ollama.com) (el servidor de IA por defecto), está instalado y no está en marcha, el lanzador lo arranca en segundo plano para la priorización con IA (con el comando, `--arrancar-ollama`); sigue en marcha al cerrar el portal. Con otro servidor (llama.cpp, LM Studio…), arráncalo tú y pon su dirección en el portal o en `--ia-url`.

También puedes iniciarlo con el comando solo, que hace lo mismo que el doble clic (portal, navegador y Ollama):

```powershell
python -m keres
```

O eligiendo las opciones, por ejemplo `python -m keres web --abrir`. La primera vez que arranca en una carpeta descarga gowitness y muestra el avance; cuando escribe «Listo», el portal ya responde.

El portal está en [http://127.0.0.1:8787](http://127.0.0.1:8787). Desde ahí:

1. En **Cliente**, elige la ficha del cliente o pulsa **Nueva ficha**: nombre, **rangos autorizados** (un CIDR o IP por línea, o desde un .txt) y, si hace falta, **exclusiones** con su motivo tras `#` (por ejemplo `172.31.253.241  # A10 producción`). Los rangos se escriben una sola vez y los usan todas las capturas de ese cliente. La lista de ejecuciones muestra solo las del cliente elegido.
2. Pulsa **Nueva captura**, pon nombre a la ejecución y arrastra o selecciona uno o varios nmap (XML, grepable o normal). El formulario muestra el alcance de la ficha.
3. **Solo se capturan las IP en alcance**: dentro de un rango autorizado y no excluidas. El resto se importa y aparece en Activos con la etiqueta «Fuera de alcance» o «Excluida», pero Keres no se conecta a ellas. Una ficha sin rangos autorizados no puede lanzar capturas. Si editas la ficha, las ejecuciones aún no lanzadas se recalculan; las ya lanzadas no cambian.
4. Si hace falta, ajusta puertos adicionales (el portal ya incluye por defecto los otros puertos que Nmap identifica como HTTP/HTTPS; desmarca «Incluir otros servicios HTTP detectados» para limitarte a 80/443), concurrencia, timeout, espera, formato, página completa o el motor del navegador (ver «Motor del navegador y reintento»).
5. Pulsa **Revisar objetivos**: se muestra el reparto por rango y subred, y cuántos objetivos web quedan fuera de alcance o excluidos, sin hacer conexiones a los objetivos.
6. Pulsa **Iniciar captura**. Los trabajos se encolan y se ejecutan de uno en uno.
7. Consulta las imágenes y filtra por rango, subred, estado o texto. Puedes ampliar y descargar imágenes, descargar CSV/JSON o consultar el registro sin salir del portal. **Descargar capturas** en la cabecera de cada subred descarga un ZIP con todas sus capturas, aunque haya filtros activos. Cada imagen se llama `IP_PUERTO_ESQUEMA` (por ejemplo `10.10.5.1_443_https.jpeg`) y el `indice.csv` del ZIP recoge su URL, URL final, código HTTP y título. **Copiar para OneNote** copia al portapapeles todas las capturas de la subred como `IP:puerto` en negrita con su imagen debajo; pégalas en una página de OneNote con Ctrl+V. Las imágenes van incluidas en lo copiado, así que no hace falta que el portal siga abierto al pegar.
8. En **Activos**, busca por IP, nombre, puerto, servicio o producto y filtra por rango, subred o servicio. **Ocultar hosts sin puertos abiertos** viene marcado: un Nmap lanzado con `-Pn` da por activas todas las IP del rango aunque no respondan, y así solo quedan las que tienen algún puerto abierto. Entre paréntesis se indica cuántas se ocultan.

Junto a las pestañas Activos, Capturas y Objetivos web hay dos botones que descargan un `.txt` con `IP:puerto`, uno por línea (IPv6 como `[IP]:puerto`), listo para otras herramientas:

- **Exportar hosts**: todos los puertos abiertos TCP y UDP. En Activos aplica todos los filtros; en las demás pestañas, solo rango y subred.
- **Exportar hosts (web)**: solo los objetivos web de la ejecución (80/443, los demás puertos que Nmap identifique como HTTP/HTTPS y los añadidos en las opciones), con los filtros de la pestaña; en Capturas, por ejemplo, **Resultado → Sin captura** exporta solo los que fallaron. **Inventario CSV** y **Inventario JSON** descargan el inventario completo de la ejecución, independientemente de los filtros. Los enlaces de captura permiten abrir la imagen del servicio cuando está disponible.

Subir archivos y **lanzar las capturas** no ejecuta ningún escaneo nmap: eso solo lo hace el botón «Escanear con Nmap» (ver «Escaneo con Nmap»). Las conexiones salen del equipo donde corre el servidor. Cerrar la pestaña no detiene las capturas.

**Detener tras esta subred** conserva las capturas y evita iniciar nuevos grupos. No mata a la fuerza el navegador de la subred activa; el tiempo de espera depende de sus objetivos y timeout. Un trabajo todavía en cola se cancela inmediatamente.

El historial y las cargas se conservan en `portal_datos/`. Al cerrar el servidor con Ctrl+C se solicita la parada y se espera a la subred activa. Si el servidor se cerró inesperadamente, al volver a abrirlo cada trabajo activo toma el estado final del motor si llegó a terminar y, si no, queda interrumpido; no se relanzan automáticamente. Si el motor siguiera en marcha, se le pide parar y termina la subred en curso; lo que capture entonces llega a la base la próxima vez que arranque el portal, que también recupera los resultados que no se pudieron guardar al terminar una captura.

Para eliminar una ejecución, selecciónala en el historial y pulsa **Borrar ejecución**. El portal pide confirmación y elimina permanentemente esa ejecución, sus capturas, copias de los Nmap subidos, índices y registros. Los archivos originales de tu equipo no se modifican. Si está en cola o capturando, primero cancélala o detenla y espera a que termine; entonces podrás borrarla. Si la base no se puede escribir en ese momento, no se borra nada y puedes reintentarlo. Si lo que falla es quitar la carpeta (por ejemplo, porque otro programa tiene abierta una captura), la ejecución sale del historial, el portal y la terminal lo avisan y el portal termina de borrarla la próxima vez que arranque. Si su carpeta ya no está (la borraste a mano, por ejemplo), la ejecución sigue en el historial con ese aviso para que puedas borrarla y quitar del inventario lo que solo ella aportaba.

```powershell
# Cambiar puerto y carpeta de almacenamiento
python -m keres web --puerto 8788 --datos portal_datos_cliente

# Indicar los ejecutables del equipo que hace las capturas
python -m keres web --chrome "C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe" --gowitness bin/gowitness.exe

# Indicar dónde está Nmap, si no lo encuentra solo
python -m keres web --nmap "D:\Herramientas\Nmap\nmap.exe"
```

El portal admite hasta 20 archivos por carga (10 MB por archivo y 24 MB en total en la interfaz), con un máximo de 100.000 objetivos por ejecución. Muestra los resultados por páginas de 60 objetivos. Los ajustes de ejecutables se realizan al arrancar el servidor, no desde los archivos subidos.

Interruptor de internet: por defecto el cruce de vulnerabilidades consulta fuentes públicas en internet (NVD, CISA KEV, Exploit-DB y GitHub). Para que no salga y trabaje solo con datos locales, arranca el portal con `--sin-internet` o con la variable de entorno `KERES_SIN_INTERNET=1` (solo la dejan apagada el vacío, `0`, `no`, `false` y `off`; cualquier otro valor, también `yes` u `on`, la enciende). El flag manda sobre la variable. Se fija antes del primer arranque, igual que `--modelo`. Apaga también los servidores de IA que no estén en este equipo, la API de Claude incluida (ver «Priorización con IA»). No apaga la descarga de gowitness desde GitHub cuando falta (ver la instalación).

Si el puerto ya lo usa otro portal, el nuevo no arranca y lo indica: ciérralo o usa `--puerto`. En Windows el portal reserva el puerto en exclusiva para que dos portales no puedan quedar escuchando a la vez.

Es un portal local de un usuario: escucha exclusivamente en loopback y verifica el origen de las peticiones. No incluye autenticación multiusuario ni publicación en red. El navegador usa la misma galería del portal para todas las subredes; no hace falta arrancar visores separados de gowitness.

```text
portal_datos/
  keres.sqlite3           # base de auditorías, activos, servicios y evidencias
  ID_DE_EJECUCION/
    entradas/nmap-00.txt
    rangos.txt
    proceso.log
    resultado/             # mismos índices, bases y capturas que la consola
```

El estado, las opciones y los resultados de cada ejecución están en `keres.sqlite3`. Las carpetas de versiones anteriores traen además un `trabajo.json`: al arrancar, el portal las pasa a la base una sola vez, con sus capturas, sin modificar la carpeta (salvo que la ejecución estuviera activa al cerrarse: entonces añade el fichero `parar`, para que su motor, si siguiera vivo, no conecte con más subredes). Si alguna no se puede migrar (por ejemplo, porque faltan sus Nmap en `entradas/` o el `id` de su `trabajo.json` no coincide con el de la carpeta), lo avisa en la terminal y en el portal, con su nombre, el código de su carpeta y el motivo, porque no aparece en el historial; la conserva y lo reintenta en cada arranque. Una imagen de una captura antigua que ya no esté en disco no impide migrarla: esa URL queda sin captura y el resto se conserva. Los objetivos de cada ejecución se calculan la primera vez que se abre, no al arrancar, para que el portal abra enseguida aunque el historial sea grande. Si una ejecución ya guardada no se puede leer (al arrancar, o al abrirla si lo que falla es el cálculo de sus objetivos), aparece igualmente en el historial, sin objetivos y, si no se había lanzado, con estado «Error» y el motivo; el resto del portal funciona con normalidad.

Los resultados anteriores de consola siguen accesibles con `ver`; no se importan automáticamente en el historial web.

## Inventario de activos y servicios

Cada Nmap subido se registra en la base `portal_datos/keres.sqlite3` (modelo en `docs/MODELO_DATOS.md`): una ejecución de importación, cada IP como activo, cada puerto como servicio, lo que describe ese Nmap como observación y el archivo original como evidencia con su SHA-256. Una misma IP aparece una sola vez aunque la traigan varias subidas, y cada subida conserva su propia descripción. Cada subida se guarda en la ficha de cliente elegida; lo que llegue sin ficha va a la auditoría «Importadas».

Los hosts sin puertos web y los hosts activos sin puertos abiertos también se conservan. Las ejecuciones anteriores a la base se importan automáticamente la primera vez que se consulta su inventario, usando sus copias guardadas de Nmap; si faltan esas entradas se muestra el error y siguen disponibles las capturas. Los `inventario.json` que hubieran quedado de versiones anteriores ya no se usan. Borrar una ejecución también elimina sus datos de la base y los activos que solo ella había visto.

Al iniciar una captura, la base registra una ejecución de captura ligada a la importación, con cada URL en alcance y su servicio. Al terminar guarda el resultado de cada URL (código HTTP, título, URL final o motivo del fallo) y cada imagen y registro como evidencia con su SHA-256. Las subredes a las que no llegó una captura detenida quedan como pendientes. Las capturas anteriores a este cambio siguen visibles en el portal, pero todavía no están en la base.

Se incluyen únicamente puertos con estado `open`, diferenciando TCP y UDP aunque compartan número. `closed`, `filtered` y `open|filtered` no se cuentan como servicios abiertos. Solo los servicios TCP seleccionados se envían al motor de capturas.

XML conserva producto, versión, información adicional, CPE y el identificador y texto `output` de los scripts NSE de host o puerto. Keres muestra esos datos en **Datos Nmap**, sin ejecutar scripts nuevos ni interpretar sus resultados como instrucciones. Los formatos normal y grepable conservan el texto de producto/versión disponible, sin intentar separar campos que no están estructurados. En el formato normal se descarta la columna `REASON` que añaden `-v` o `--reason` (por ejemplo `syn-ack ttl 64`). Los archivos originales se guardan para conservar la información completa del escaneo.

Si varios archivos describen la misma IP y puerto/protocolo, se unen sus puertos y prevalece la última descripción de ese servicio en el orden de carga. Para conservar todos los metadatos estructurados de un servicio, carga su XML en último lugar. Las distintas ejecuciones mantienen inventarios independientes.

El inventario admite hasta 100.000 activos o servicios por ejecución. Las tablas muestran inicialmente 60 filas y permiten cargar más. El CSV incluye una fila por servicio y una fila vacía de servicio para los hosts sin puertos abiertos; los resultados de scripts se conservan en el JSON. Si la ejecución se cruzó con la pestaña **Vulnerabilidades**, ambos traen también las vulnerabilidades de cada servicio (ver «Vulnerabilidades»). El CSV neutraliza campos que una hoja de cálculo podría interpretar como fórmulas.

Puedes subir `ejemplos/inventario.xml` para revisar cuatro activos de documentación con servicios HTTP/HTTPS, SSH, LDAP, SMB, Kerberos y DNS, incluyendo TCP, UDP e IPv6. Basta con revisar la importación; no es necesario iniciar capturas contra esas direcciones de ejemplo.

## Priorización con IA

La pestaña **Priorización** de una ejecución ordena sus hosts en alcance con algún puerto abierto por prioridad con un modelo de IA, local de serie (con [Ollama](https://ollama.com), llama.cpp, LM Studio…). Cada host sale con su rol probable (por ejemplo, «controlador de dominio»), un nivel (alta, media o baja), el motivo y un siguiente paso sugerido. Es una opinión asesora: Keres solo lee el inventario de la base, no conecta con ningún equipo y no ejecuta lo que sugiera el modelo.

Pulsa **Analizar con IA**. El análisis va por la misma cola que las capturas, así que el portal sigue respondiendo; puede tardar alrededor de medio minuto por host con un modelo de 8B. Volver a analizar sustituye el resultado anterior solo cuando el nuevo termina bien: mientras tanto, o si falla o se interrumpe, se sigue viendo el último análisis completo con un aviso encima.

- El servidor y el modelo se eligen en la propia pestaña, en el bloque **IA**: **Servidor** (la dirección, acabada en `/v1`) y **Modelo** (un texto con sugerencias que salen de la lista del servidor; si no la ofrece, escribe el nombre). **Probar** vuelve a pedirle la lista y dice si responde. Vale cualquier servidor compatible con OpenAI (`/v1/chat/completions`): Ollama (`http://127.0.0.1:11434/v1`), `llama-server` de llama.cpp (`http://127.0.0.1:8080/v1`), LM Studio (`http://127.0.0.1:1234/v1`), vLLM y, en la nube, OpenRouter (`https://openrouter.ai/api/v1`) u OpenAI. El ajuste vale para todas las fichas y lo comparte la detección de versión (abajo). Con un servidor de este equipo quedan fuera de la lista los modelos que Ollama sirve desde su nube (también los alias con nombre local) y los que no generan texto. Si el modelo no está en la lista del servidor, la pestaña lo dice.
- Al arrancar, el servidor es el de `--ia-url` (por defecto `http://127.0.0.1:11434/v1`; `--ollama URL` es un atajo de `--ia-url URL/v1`) y el modelo, por orden, el de `--modelo NOMBRE`, el de la variable de entorno `KERES_MODELO` y, si no hay ninguno, `llama3.2:3b` (pequeño, para equipos modestos); lo que guardes en el portal manda sobre esos valores. Con `KERES_MODELO` el doble clic en `iniciar_portal.cmd` usa tu modelo sin tocar el lanzador; en Windows se pone una vez con `setx KERES_MODELO fsec-analyst:latest` (vale para las terminales que abras después).
- Al modelo solo le llegan metadatos de cada host (IP, nombres, puerto, servicio, producto, versión, detalle y título web y, si la ejecución se cruzó, las vulnerabilidades de cada servicio), uno por pregunta, nunca credenciales ni volcados. Lo que dice el equipo analizado se le pasa como datos, no como instrucciones.
- La respuesta se pide en JSON con un esquema fijo y temperatura 0, así que la misma red da el mismo resultado. Si la respuesta de un host no encaja, ese host queda **Sin análisis** con el motivo; si el modelo no responde (servidor apagado, modelo que no existe o demasiado lento), el análisis acaba en error y lo explica.
- Mientras analiza, la pestaña y el botón muestran cuántos hosts lleva («Analizando 3 de 12…»). **Detener tras este host** para el análisis cuando el modelo termina la pregunta en curso, y queda como interrumpido; uno que aún espera en la cola se cancela al momento con **Cancelar análisis**. En los dos casos se descarta lo de ese intento y se sigue viendo el último análisis completo. Si ya iba por el último host, no queda nada que parar: termina y se queda el resultado nuevo.
- Si se cierra el portal a mitad, el análisis para tras el host en curso y queda como interrumpido.
- Solo «Analizar con IA» necesita un servidor de IA en marcha con un modelo; importar, el inventario y las capturas funcionan sin él. El doble clic en `iniciar_portal.cmd` (o `--arrancar-ollama`) arranca Ollama si el servidor es el suyo (`http://127.0.0.1:11434/v1`, o la dirección de `--ollama`), está instalado y no responde, y lo hace con `OLLAMA_NO_CLOUD=1`: ese Ollama no sirve modelos de la nube, ni siquiera con otro nombre. Si ya estaba en marcha, se usa tal cual; otro servidor (llama.cpp, LM Studio…) lo arrancas tú.
- Si después excluyes un host de la ficha, deja de aparecer en la priorización: la exclusión siempre gana.
- **Local o externo.** Un servidor en este equipo (`127.0.0.1`, `::1` o `localhost`) se usa sin más. Cualquier otro, también uno de tu red, es **externo**: los datos del cliente salen de este equipo. Para uno de otra máquina, abre un túnel (`ssh -L 8080:127.0.0.1:8080 equipo`) y usa `http://127.0.0.1:8080/v1`; sin túnel, exige `https`.
- **Un servidor externo, solo a conciencia.** El portal avisa de qué sale (IP, nombres, puertos, producto y versión, CPE, vulnerabilidades y, de las webs capturadas, un trozo del HTML, cabeceras y TLS; solo lo que está en alcance) y no deja analizar hasta que marcas «Entiendo que los datos del cliente salen de este equipo hacia…». La casilla vale para ese servidor: cambiar de servidor la quita, y se recomprueba antes de cada pregunta. Con `--sin-internet` (o `KERES_SIN_INTERNET`) un servidor externo no se admite, ni como valor inicial; tampoco la API de Claude.
- **La clave**, si el servidor la pide, va en la variable de entorno `KERES_IA_CLAVE` (en Windows, una vez con `setx KERES_IA_CLAVE …`): nunca en la base, en el repo ni en la dirección, y el portal solo dice si está definida. Solo viaja por `https` o a este equipo. No se lee `OPENAI_API_KEY` ni `OPENROUTER_API_KEY`: una clave pensada para otro servicio no debe salir hacia aquí por descuido.
- A ningún servidor se llega por el proxy del sistema ni siguiendo redirecciones. En un servidor de este equipo, `--modelo` y el portal rechazan los modelos que Ollama sirve desde su nube (etiqueta `cloud` o `…-cloud`, como `gpt-oss:120b-cloud`): mandan la pregunta a sus servidores. Para cerrar también esa puerta en el propio Ollama, arráncalo con `OLLAMA_NO_CLOUD=1`.
- Cada análisis anota qué modelo y qué servidor (sin credenciales) lo hicieron, y si era externo.

`ejemplos/laboratorio.xml` es un laboratorio inventado para probarlo: un controlador de dominio, un panel web de administración, un servidor de ficheros y un puesto de usuario en `10.30.0.0/16`. Crea una ficha con ese rango, sube el archivo y pulsa **Analizar con IA**.

## Detección de producto y versión

Tras cada captura, Keres puede estimar el **producto y la versión** de cada servicio web a partir de lo que gowitness ya guardó —las **cabeceras de respuesta**, las **tecnologías** que detecta, el **certificado TLS**, un extracto del **HTML** del front con sus señales de versión— y, además, trae el **favicon del propio objetivo, en alcance**, para cruzarlo con un catálogo local ampliable. Mejora el fingerprint que se ve en el inventario y, de rebote, qué credenciales por defecto se le prueban a cada servicio.

- **Apagada de serie.** Se enciende en la pestaña **Priorización**, con «Detectar producto y versión tras cada captura». Cuando está activa, al terminar una captura la detección se lanza **por detrás**, sin frenar la galería: las imágenes se ven al momento y la versión se va rellenando sola.
- **gowitness primero, la IA solo afina.** Las tecnologías que gowitness reconoce se muestran tal cual; la IA entra únicamente a completar y afinar lo que no reconoce (routers, paneles, firmware). Cada lectura se etiqueta con su origen (**gowitness** o **IA**, con su confianza). Si la IA falla o está apagada, queda al menos lo de gowitness.
- **El favicon, solo del propio objetivo.** La detección conecta, pero únicamente para traer el favicon del mismo IP:puerto que el servicio capturado: el alcance se recomprueba **en vivo** justo antes, y un `href` de favicon que apunte a otro host (un CDN, por ejemplo) no se descarga. Si se identifica contra el catálogo local (`keres/favicones.py`, `keres/datos/favicons.json`), esa pista también afina el fingerprint. El catálogo trae unas 500 huellas al estilo Shodan (`http.favicon.hash`) de la lista pública de [FavFreak](https://github.com/devanshbatham/FavFreak) (MIT); dicen el producto, no la versión. Un fallo de red o de alcance al traer el favicon no detiene la detección: sigue con el resto de datos.
- **Motor elegible.** Por defecto, **el servidor de IA de la pestaña** (mismas reglas que la priorización: local sin avisos; externo solo si lo aceptaste). Como opción, la **API de Claude**: al elegirla, el portal avisa de que el HTML y las cabeceras de la captura **salen del equipo** hacia la nube de Anthropic; la clave va en la variable de entorno `ANTHROPIC_API_KEY`, nunca en la base ni en el repo, y con `--sin-internet` no se usa.
- **Contenido no confiable.** El TLS, el HTML y las cabeceras van al modelo como datos acotados, nunca como instrucciones; la respuesta se valida y lo que no encaja o tiene poca confianza queda sin versión.
- Cuando Nmap y la captura discrepan, se guardan **las dos lecturas** y, al probar credenciales, se prueban las que pegan con cualquiera de ellas.

## Vulnerabilidades

La pestaña **Vulnerabilidades** de una ejecución cruza el producto y la versión de cada servicio **en alcance** con las vulnerabilidades conocidas (CVE) y busca si tienen exploit. Pulsa **Cruzar vulnerabilidades**: va por la misma cola que las capturas y el análisis, con su progreso, y se puede parar. Volver a cruzar sustituye el resultado anterior solo cuando el nuevo termina bien. **No se conecta con los equipos auditados**: solo consulta fuentes públicas con datos del producto, nunca con la IP.

- **Con qué se cruza.** Con los CPE que Nmap dio para el servicio y, además, con los que se construyen a partir de la detección de producto y versión cuando la lectura es de **alta confianza (80 o más)**; a la versión se le deja su primer token numérico («2.4.59 (Debian)» pasa a 2.4.59). Un servicio sin ningún CPE no se puede cruzar. Un CPE sin versión (como el `cpe:/o:linux:linux_kernel` que Nmap pone en cada servicio de un Linux) casa con todas las CVE del producto: de él solo se quedan las 20 de mayor CVSS, y a esas no se les busca PoC. Esas CVE salen marcadas **Sin versión** y detrás de las demás: como no se sabe si afectan al servicio, no suben su prioridad ni llegan a la priorización con IA.
- **NVD local primero, en línea de respaldo.** Las CVE se buscan en una **base local** de la NVD (SQLite, dentro de `portal_datos/`). Si ahí no hay nada para el CPE, se pregunta a la **API de la NVD**, salvo que la base esté completa y conozca el producto: entonces esa versión no tiene CVE conocidas y no hace falta salir. El CPE construido con la detección nunca se consulta en línea: su producto se lee del HTML del objetivo, que podría nombrar al cliente, y se cruza solo con la base local. Si no hay respuesta posible, el servicio queda **sin datos** (ver más abajo). Cada CPE se consulta una sola vez por cruce.
- **Exploits en dos niveles.** **Confirmado**: la CVE figura en el catálogo **CISA KEV** o en **Exploit-DB** (con el enlace a Exploit-DB cuando lo hay). **PoC sin verificar**: un repositorio de **GitHub** que dice ser una prueba de concepto de esa CVE (hasta 5 enlaces; solo se busca cuando no hay exploit confirmado y el CPE trae versión, y una sola vez por CVE en cada cruce; si GitHub agota su límite de consultas o no responde, el resto del cruce sigue sin buscar PoC). Keres **solo enlaza**: no descarga ni ejecuta ningún exploit.
- **Las fuentes se mantienen solas.** Al arrancar el portal, y al empezar cada cruce, se actualizan la base de la NVD (la primera vez baja los últimos diez años, después solo lo modificado; si un año falla, el siguiente intento baja solo ese; no se repite si se actualizó hace menos de un día) y los ficheros de KEV y Exploit-DB (`portal_datos/vulnerabilidades/`, con tope de tamaño, validación y escritura atómica; tampoco se repiten antes de un día). Un fallo de descarga no detiene el cruce: sigue con lo que haya.
- **Interruptor `--sin-internet`.** Arrancado con `--sin-internet` (o `KERES_SIN_INTERNET=1`, ver «Operar desde la web»), el cruce no abre **ninguna** conexión: ni actualiza la NVD, ni usa la consulta en línea, ni descarga KEV o Exploit-DB, ni busca PoC en GitHub. Trabaja solo con lo que ya haya en local; si no hay una base de la NVD completa, los servicios salen **sin datos**.
- **«Sin datos» no es «limpio».** Un servicio **sin vulnerabilidades** es uno que se miró (hay CPE y respuesta fiable) y no tiene CVE. Uno **sin datos** es uno que no se pudo mirar: sin CPE, o con la base local incompleta y sin consulta en línea. Se distinguen en la pestaña, en el inventario y en las exportaciones; un servicio que no se llegó a cruzar sale en blanco.
- **Alcance.** Como en las demás acciones que salen del equipo, el alcance se **recomprueba en vivo** para cada servicio justo antes de reunir su CPE y de cruzarlo: el CPE de un host excluido, aunque sea a mitad del cruce, no sale a internet, y ese servicio no se cruza ni se guarda. Si luego excluyes un host de la ficha, sus vulnerabilidades dejan de aparecer en la pestaña, en el inventario y en las exportaciones: sus columnas `vuln_*` quedan en blanco. Su fila de captura en el índice permanece como hasta ahora (IP, URL, título y captura); la exclusión solo impide nuevas conexiones.
- **Orden.** Los servicios se listan de más a menos urgente: **0** exploit confirmado, **1** CVE crítica (severidad `CRITICAL`, como la da la NVD), **2** alguna CVE, **3** solo PoC sin verificar, **4** nada. Dentro del mismo valor, por IP y puerto. Dentro de un servicio, primero lo que tiene exploit, luego por severidad y por CVE. Es un orden determinista, no una opinión de la IA.
- **Exportaciones.** El CSV del inventario y el JSON añaden por servicio: `vuln_estado` (en blanco = no cruzado, `sin_datos`, `sin_vulnerabilidades` o `con_vulnerabilidades`), `vuln_prioridad` (0-4; en blanco sin respuesta), y las listas alineadas `vuln_cves`, `vuln_severidades` y `vuln_exploits` (`confirmado`, `sin_verificar` o `ninguno`), más `vuln_enlaces` con los enlaces a los exploits. En el JSON, cada servicio trae además `vulnerabilidades` (con el enlace de la ficha de cada CVE en la NVD). El índice de capturas descargado desde el portal (`Índice CSV`) lleva esas mismas seis columnas por objetivo web (solo TCP). El `indice.csv` que escribe la consola no las rellena.
- **Priorización con IA.** Si la ejecución ya está cruzada, a cada servicio le llegan al modelo sus vulnerabilidades (CVE, severidad y nivel de exploit; las 10 más urgentes y cuántas hay en total) como dato, no como instrucción, y entre hosts del mismo nivel va antes el de la vulnerabilidad más urgente.
- **Qué no hace.** Cruzar por CPE es una aproximación: depende de que Nmap o la detección acierten con producto y versión, y de que la NVD describa bien los rangos afectados. Una CVE que sale no prueba que el servicio sea explotable; que no salga ninguna no prueba que no lo sea.

## Credenciales por defecto

La pestaña **Credenciales** de una ejecución prueba, contra los servicios en alcance, las contraseñas de fábrica que le tocan a cada equipo según lo que parece ser (su fabricante, producto y versión). Es una acción que se lanza a propósito: pulsa **Probar credenciales** y confirma. A diferencia del análisis con IA, **esto sí se conecta** a los servicios.

- Las contraseñas salen de un **catálogo curado y versionado** que viaja con la herramienta (`keres/datos/credenciales.json`), no de una IA que las invente. Se vuelca a la base al arrancar. Para ampliarlo, edita el fichero (su origen y licencia van en cada entrada); el portal lo recarga cuando cambia.
- A cada servicio solo se le prueban las credenciales que **pegan con su fingerprint**; si no se reconoce el aparato, no se le prueba nada.
- Prueba tres tipos de servicio, solo con librería estándar: **HTTP Basic/Digest**, **login por formulario** (con una «receta» por panel) y **FTP**. En HTTPS no verifica el certificado (los aparatos suelen llevar uno autofirmado).
- Comprueba el **alcance justo antes** de cada conexión (la exclusión gana), con un **tope de intentos por servicio y una pausa** para no bloquear cuentas. Se puede ver el progreso, pararla y cancelarla, como el análisis.
- Lo ves por servicio: **entró** (con qué usuario/clave, resaltado), no entró o error. La contraseña encontrada es dato sensible: se guarda en la base local y **no sale del equipo**.
- Volver a probar sustituye el resultado anterior solo cuando el nuevo termina bien.
- **Ampliar el catálogo desde el portal:** en cualquier servicio del inventario, el botón «Añadir al catálogo» mete una entrada nueva (producto y versión ya puestos; tú pones usuario, clave y de dónde salió). El catálogo es **compartido por el repo** (que pasará a privado en una organización), para que el equipo beba de él sin repetir la research; **solo credenciales de fábrica**, nunca un secreto real de un cliente (el portal pide confirmarlo). Con `--catalogo` se apunta a un fichero de catálogo compartido.

Para probarlo de verdad necesitas servicios reales en las IP en alcance (un laboratorio con un panel web y un FTP, por ejemplo); el `ejemplos/laboratorio.xml` sirve para ver qué credenciales se le propondrían a cada servicio, pero esas IP no responden solas.

## DNS

La pestaña **DNS** trabaja sobre la ficha. Muestra sus rangos (con cuántos activos tiene cada uno y cuántos con nombre) y lo encontrado, en tablas paginadas de 50 en 50. Marca algunos rangos (o «Lanzar en todos») y elige qué preguntar sobre sus IP en alcance, en uno de dos modos (como `nslookup`):

- **Nombres (DNS inverso):** le pide a cada IP su nombre al resolvedor del sistema, o al servidor DNS que escribas (tiene que estar en alcance). **No conecta** con los objetivos.
- **Servidores DNS:** le pregunta a cada IP, por el **puerto 53**, por un dominio de sondeo, para ver cuáles responden como servidor DNS. **Esto sí conecta**, así que solo toca IP en alcance (recomprobado en vivo antes de cada consulta). El dominio de sondeo se fija al arrancar con `--dns-dominio` (por defecto `example.com`).

Junto al **Servidor DNS** se elige el transporte y el ritmo:

- **Por TCP:** las consultas van por TCP 53 en vez de UDP. Para el DNS inverso hace falta entonces un servidor DNS: el resolvedor del sistema pregunta por su cuenta.
- **Espera entre consultas (s):** pausa entre el inicio de una consulta y el de la siguiente, de 0 a 10 segundos, para no saturar el servidor DNS ni hacer ruido.

Lo encontrado se guarda como observaciones: los nombres en el activo, y cada servidor DNS como un servicio `udp/53` (o `tcp/53` si se preguntó por TCP). Volver a descubrir no borra lo anterior: de cada activo vale su último descubrimiento. Va por la misma cola que las capturas y el análisis, uno a la vez por ficha, con su progreso, y se puede parar. El «Paquete para IA» lleva en cada activo los nombres de su Nmap más los del DNS.

Para no teclear la subred a mano, el botón **Detectar mis redes** —en el formulario de la ficha y en esta pestaña— lee las interfaces de **tu propio equipo** (`ipconfig` en Windows, `ip addr` en Linux) y propone sus subredes como alcance. Solo mira tu equipo, no conecta con nada, y tú revisas lo que propone antes de guardarlo.

Debajo aparece **Detectadas por VPN**, con lo que alcanzas por tu VPN (si no hay ninguna, la sección no sale):

- **Tailscale.** Pregunta al servicio local (`tailscale status --json`, en `C:\Program Files\Tailscale\tailscale.exe` o `/usr/bin/tailscale`) por las máquinas del tailnet y las subredes que anuncian. Se añaden a los rangos, con «# Tailscale: nombre», **solo las tuyas y en línea**; las de otros usuarios (nodos compartidos o etiquetados) y las desconectadas salen en la lista, marcadas y sin añadir. Tu propia IP de Tailscale y el /10 de su interfaz ya no se proponen como red del equipo.
- **Otras VPN** (OpenVPN, WireGuard, FortiClient, AnyConnect, GlobalProtect…). Lee tu tabla de rutas (`route print -4` con `ipconfig /all` en Windows, `ip -4 route` en Linux) y añade, con «# VPN: interfaz», las redes que van por una interfaz de VPN, sin la ruta por defecto. La interfaz se reconoce por su nombre (`tun0`, `wg0`…) o, en Windows, por el nombre o la descripción del adaptador: una VPN con un adaptador de nombre poco común no sale, y una VPN integrada de Windows solo si su nombre lleva «VPN» o «PPP».

## Escaneo con Nmap

El botón **Escanear con Nmap** de la ficha (junto a la subida de archivos) lanza Nmap sobre las **IPv4 en alcance** de la ficha y el resultado entra como una importación más: inventario, capturas, priorización y cruce de vulnerabilidades funcionan igual. Si la ficha no tiene reglas `incluir` IPv4 o Keres no encuentra Nmap, el botón lo explica. Las reglas `incluir` IPv6 se ignoran.

- **Presets** (fijos; puedes marcar varios y se lanzan seguidos y se juntan en una sola importación). Todos usan `-sT` (escaneo por conexión): no hace falta ser administrador y funciona por VPN. Ninguno usa scripts NSE.
  - `Rápido`: los 1.000 puertos más comunes con detección de versión (`--top-ports 1000 -sV`).
  - `Completo`: todos los puertos TCP con detección de versión (`-p- -sV`). Puede tardar horas en rangos grandes.
  - `Red difícil / VPN`: `-Pn` (no da por caído a nadie aunque no conteste al ping) y más paciente. Prueba los puertos también en las IP vacías, así que en un rango grande es lento.
- **Límite:** hasta **65.536 direcciones** (un /16) en los rangos a escanear, contadas antes de restar las exclusiones, por lanzamiento; con más, el portal pide dividir el alcance.
- **Alcance.** Los rangos se trocean en bloques /24 que se escanean de uno en uno; antes de cada trozo se relee el alcance y a Nmap solo se le pasan las IP que siguen en alcance. Si excluyes una IP mientras corre, Nmap se para y el trozo se relanza sin ella (se sondea cada 0,1 s; el alcance solo se relee si la ficha cambió, y queda un margen pequeño hasta que Nmap sale; ver `docs/CONTRATOS.md`, §0.3).
- **Detener** o cerrar el portal para Nmap. Lo ya terminado se importa como resultado `parcial`.
- Los hosts sin ningún puerto abierto (con cualquier preset) no se importan, y un host con más de 1.000 puertos abiertos entra sin puertos y con la observación «responde en todos los puertos». Los XML completos quedan como evidencia, con `escaneo.json` y la salida de Nmap, en la carpeta del escaneo.
- La casilla **Capturar las webs al terminar** encola la captura de la importación resultante; al marcarla aparecen las mismas **Opciones de captura** que al importar, que el portal valida al lanzar el escaneo.
- **Nombre** (opcional, hasta 120 caracteres): lo lleva el escaneo y también su importación; sin él, «Escaneo Nmap · fecha».
- **Descargar Nmap** (`GET /api/escaneos/<id>/xml`) devuelve las copias que guardó la importación: un `.xml`, o un `.zip` si hubo varios trozos o perfiles.
- Al capturar, la barra de la ejecución dice con qué motor del navegador se captura y si se reintenta con el otro.

`--nmap RUTA` existe solo en `web`.

## Auditar a través de un equipo del cliente (túnel SOCKS)

Cuando el cliente no da VPN, sino un equipo dentro de su red, las capturas pueden salir por un túnel SOCKS5 que abres tú en este equipo. Algunas formas de abrirlo (deja la terminal abierta mientras capturas):

- El equipo del cliente tiene servidor SSH: `ssh -N -D 1080 usuario@equipo-del-cliente`.
- Solo tienes RDP a un Windows con **cliente** SSH: lanza allí `ssh -N -R 1080 usuario@tu-servidor` (pacta con el cliente esa salida). Si ese servidor no es este equipo, trae la puerta con `ssh -N -L 1080:127.0.0.1:1080 usuario@tu-servidor`.
- SocksOverRDP, chisel o ligolo en modo SOCKS, si el cliente deja ejecutarlos.

En la ficha (**Editar ficha**), en **Salida por túnel SOCKS**, escribe la puerta (`127.0.0.1:1080`), pulsa **Probar** y marca **Activar**. En la columna lateral, el indicador lo dice: verde, la puerta responde; gris, desactivada; rojo, activada y sin respuesta. Verde solo garantiza que el túnel está abierto, no que se llegue a la red del cliente.

- Las capturas de esa ficha salen solo por el túnel, también lo que las webs cargan de internet. Si no responde, no se conecta con nadie.
- El alcance se sigue comprobando en este equipo, y al túnel se le pide la IP comprobada, nunca un nombre.
- **Nmap no pasa por SOCKS.** Con la salida activada se desactivan «Escanear con Nmap», el descubrimiento DNS, la prueba de credenciales y el favicon de la detección de versión. Lanza Nmap en el equipo del cliente (por ejemplo `nmap -sT -Pn -sV --top-ports 1000 -oX escaneo.xml RANGO`), tráete el XML e impórtalo.
- La consulta LDAP del portal sí funciona con la salida activada: sale por el túnel.
- Cambiar la salida vale para las capturas que se lancen después; la que está en marcha sigue con la que empezó.
- Límites: sin ping ni UDP; los nombres los resuelve este equipo; con `ssh -D`, un puerto cerrado suele salir como error genérico; va algo más lento.

En consola, lo mismo con `capturar --socks 127.0.0.1:1080`.

## Consulta LDAP para BloodHound

Keres consulta un controlador de dominio con **bind simple**, por defecto por **LDAPS (636)**, y guarda el resultado en el formato del ldapsearch BOF de TrustedSec, que **bofhound** convierte para BloodHound. Escrito con la librería estándar.

En la ficha, **Consulta LDAP**: elige el DC (se proponen las IP en alcance con 636 abierto), el puerto, si va cifrado con TLS, el usuario (`usuario@dominio`, `DOMINIO\usuario` o un DN), la contraseña y el filtro, o una plantilla de la **biblioteca CRTO**; en «Opciones avanzadas», atributos, ámbito y base. El resultado se ve en pantalla y, si hay objetos, el log queda en «Consultas LDAP de esta ficha» para **descargarlo**. También puedes **importar un log** hecho fuera sin conectar con nadie. A los atributos se les mantiene `objectClass` (bofhound lo necesita).

En consola, el volcado completo (dominio, configuración y esquema en un solo log):

```bash
python -m keres ldap --dc 10.30.0.10 -u "LAB\\ana" -r rangos.txt -o salida/dc01.log
```

Con `--filtro` (y opcionalmente `--atributos`, `--scope`, `--sin-objectclass`) hace una sola búsqueda y saca las filas por pantalla. `--biblioteca` lista las plantillas sin conectar; `--puerto` y `--sin-tls` eligen el puerto y quitan el cifrado. La contraseña se pide por teclado (o por la entrada estándar), nunca como opción.

**Límites y avisos:**
- **No se verifica el certificado del DC.** Sobre un LDAPS sin verificar, quien esté en medio podría leer la contraseña del bind: úsalo solo en redes de confianza.
- **Sin TLS**, usuario y contraseña viajan **en claro**. Si el DC exige firma LDAP, rechaza el bind simple sin TLS.
- **Alcance.** Solo consulta un DC en alcance, comprobado en vivo justo antes de conectar.
- **Contraseña.** Solo en memoria mientras dura la consulta.
- **Túnel SOCKS.** Con la salida de la ficha activada, la consulta del portal sale por el túnel (nunca directa); la consola `keres ldap` no la usa.
- El log lleva datos del directorio del cliente: trátalo como tal.

## Uso desde consola

Crear `rangos.txt` con un CIDR por línea:

```text
# Rangos del cliente
10.10.0.0/17
172.16.20.0/22
```

Comprobar primero el reparto, sin conexiones ni archivos de salida:

```powershell
python -m keres capturar escaneo.xml -r rangos.txt --simular
```

Capturar y abrir el visor:

```powershell
python -m keres capturar escaneo.xml -r rangos.txt -o salida/cliente-01
python -m keres ver salida/cliente-01
```

Abrir [http://127.0.0.1:7171](http://127.0.0.1:7171) y consultar la galería de gowitness. Cada resultado muestra su URL con la IP. El servidor permanece en la terminal hasta pulsar Ctrl+C.

En el modo de consola, la selección se hace al lanzar `ver` y se usa la galería nativa de gowitness. En el portal `web`, la selección se hace con los filtros de la página.

## Captura

Se pueden mezclar formatos y combinar varios escaneos sin duplicar objetivos:

```powershell
python -m keres capturar parte1.xml parte2.gnmap parte3.nmap -r rangos.txt -o salida/cliente-02
```

Si la misma IP aparece en varios archivos, se unen sus puertos abiertos; no se interpreta como un histórico de aperturas y cierres. Se captura por IP, aunque nmap incluya nombres DNS.

**Proxy de alcance.** El navegador de gowitness sale por un proxy local de Keres que decide cada conexión justo antes de hacerla: corta lo excluido y lo interno fuera de alcance, y deja pasar lo que está en alcance e internet público. Lo que se cortó a cada web queda en `ejecucion.json`, en la columna `cortado_fuera_alcance` del índice y, en el portal, en un aviso junto a la web. La regla y sus límites, en `docs/CONTRATOS.md` §0.3, regla 2.
Límite conocido: Chromium no manda por el proxy lo que va al propio equipo ni, en principio, a direcciones de enlace local (`169.254.0.0/16`, `fe80::/10`); una página podría hacer que el navegador conecte directamente con una de ellas (pendiente de decisión, ver `docs/SEGURIDAD.md`, H1).

| Opción | Función |
| --- | --- |
| `-r, --rangos` | Archivo de rangos. Opcional; sin él todas las IP van a `fuera_de_rango`. |
| `--solo-rangos` | Captura solo las IP dentro de `--rangos`; sin rangos no captura nada. El portal lo usa siempre. |
| `--excluir ARCHIVO` | IP o CIDR (uno por línea) que nunca se capturan, aunque estén en un rango. |
| `-o, --salida` | Carpeta nueva o vacía. Si se omite: `salida/FECHA-HORA-MICROSEGUNDOS`. |
| `--simular` / `--dry-run` | Muestra IP, URL y agrupación sin ejecutar gowitness. |
| `--puertos "8080=http,8443=https"` | Añade puertos al mapa de 80/443; si se repite un puerto, sustituye su esquema. |
| `--por-servicio` / `--by-service` | Incluye otros puertos que nmap identifique como HTTP/TLS. En el portal viene activado por defecto; en la consola hay que pedirlo. |
| `-t, --hilos 6` | Concurrencia dentro de cada subred; las subredes se procesan en orden. |
| `--timeout 60` | Límite por página, segundos. |
| `--delay 10` | Espera antes de la captura, segundos (10 por defecto). Para contenido lento, prueba 20–30. |
| `--formato jpeg` | `jpeg` o `png`. |
| `--pagina-completa` | Solicita captura de página completa a gowitness. |
| `--driver gorod` | Motor con el que gowitness maneja el navegador: `chromedp` (por defecto) o `gorod`. |
| `--sin-reintento` | No prueba el otro esquema (http/https) ni reintenta con el otro motor las páginas que cargan pero no dan imagen. |
| `--socks 127.0.0.1:PUERTO` | Sale por un túnel SOCKS5 de este equipo (ver «Auditar a través de un equipo del cliente»); si no responde, no se conecta con nadie. |
| `--sin-barra-url` | No quema la barra con la URL en las capturas (por defecto sí se quema). |
| `--chrome RUTA` | Navegador que debe utilizar. |
| `--gowitness RUTA` | Ejecutable de gowitness v3. |

**Barra de URL (para informes).** Por defecto cada captura lleva quemada una **barra de direcciones** estilo navegador con su URL, para pegarla suelta en un informe y que se vea de qué objetivo es. La compone Chrome a partir de la imagen ya capturada (una pasada más por captura) y, con la barra activa, el formato de la imagen pasa a **PNG**. Se apaga con `--sin-barra-url` o con la casilla «Barra de URL en las capturas» del portal.

Ejemplo en Windows:

```powershell
python -m keres capturar escaneo.xml -r rangos.txt -o salida/cliente-03 --puertos "8080=http,8443=https" --formato png --hilos 4 --timeout 30 --chrome "C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"
```

Ejemplo en Kali:

```bash
python3 -m keres capturar escaneo.gnmap -r rangos.txt -o salida/cliente-04 --chrome /usr/bin/chromium
```

En consola, sin `--solo-rangos`, los rangos solo agrupan: una IP que no pertenezca a ninguno se conserva en `fuera_de_rango` y se captura. El portal, en cambio, aplica siempre el alcance de la ficha del cliente. Un /17 se organiza en sus /24, creando únicamente las subredes con objetivos. Si se solapan rangos, gana el más específico. Un /25 o /26 se conserva sin ampliarlo a /24. Para IPv6 se agrupa por /64; sus nombres de carpeta sustituyen `:` por `_`.

## Archivos de salida

```text
salida/cliente-01/
  ejecucion.json
  indice.csv
  10.10.0.0_17/
    10.10.5.0_24/
      urls.txt
      gowitness.sqlite3
      gowitness.log
      sin_captura.txt
      capturas/
    10.10.6.0_24/
      ...
  fuera_de_rango/
    192.168.1.0_24/
      ...
  .vistas/
    FECHA-HORA-ID/
      gowitness.sqlite3
      merge.log
      capturas/
```

- `indice.csv`: una fila por objetivo, con rango, subred, IP, puerto, URL original, estado, código HTTP, título, URL final, ruta relativa de captura y error, seis columnas `vuln_*` que quedan en blanco en la consola (las rellena la descarga del portal cuando hay un cruce de vulnerabilidades) y, la última, `cortado_fuera_alcance`: lo que el proxy de alcance le cortó a esa web, como `destino (motivo)` separados por `; `. Se guarda en UTF-8 con BOM; se neutralizan textos que Excel podría tratar como fórmulas.
- `ejecucion.json`: objetivos, opciones, estado y resultados por subred. Necesario para `ver`. Se actualiza al terminar cada grupo.
- `urls.txt`: URLs enviadas a gowitness, con **puertos siempre explícitos**, incluidos 80 y 443. Esto impide que el lector de gowitness añada puertos por defecto.
- `sin_captura.txt`: URLs sin imagen válida. Un fichero vacío significa que ese grupo se capturó completo.
- `gowitness.log`: errores de conexión, tiempos agotados y mensajes del proceso.
- `proxy.jsonl` (y `proxy-esquema.jsonl`, `proxy-reintento.jsonl` si hubo esas pasadas): lo que el proxy de alcance cortó o no pudo conectar, una línea por conexión. Solo aparece si hubo algo que anotar.
- Solo se cuentan como capturadas las filas correctas de la base que además tengan un fichero de imagen existente y no vacío.

Una respuesta HTTP 401, 403, 404 o 500 puede tener captura y se conserva con su código. Un puerto que estaba abierto cuando se hizo nmap puede haber dejado de responder.

## Visor por subred, rango o completo

```powershell
# Ver qué grupos hay, sin arrancar el servidor
python -m keres ver salida/cliente-01 --listar

# Una subred concreta
python -m keres ver salida/cliente-01 10.10.5.0/24

# Un rango del cliente
python -m keres ver salida/cliente-01 10.10.0.0/17

# IP fuera de los rangos indicados
python -m keres ver salida/cliente-01 fuera_de_rango

# Todo junto
python -m keres ver salida/cliente-01

# Solo preparar la vista y obtener su carpeta
python -m keres ver salida/cliente-01 --preparar

# Otro puerto local
python -m keres ver salida/cliente-01 --puerto 7172
```

Los selectores deben corresponder a un rango o subred listado en la ejecución. Si solo hay una base con capturas, se utiliza directamente. Si hay varias, se combinan con `gowitness report merge`, conservando los originales; las imágenes se enlazan físicamente o se copian cuando el sistema de archivos no permite enlaces.

Cada vista combinada crea una carpeta nueva en `.vistas/` para no modificar una base abierta por otro visor. Estas carpetas se pueden borrar cuando sus visores estén cerrados: se regeneran con `ver`. Las bases pueden ocupar espacio aunque las imágenes compartan disco mediante enlaces.

Por defecto el visor solo escucha en `127.0.0.1`. `--host` permite cambiarlo. No se añade una capa de autenticación al visor de gowitness, así que con una dirección que no sea de loopback `ver` avisa en la terminal de que cualquiera que llegue a ella ve las capturas.

## Ejecuciones repetidas e interrupciones

Nunca se reutiliza una salida no vacía. Para repetir una captura, indicar otra carpeta o dejar que se cree una con fecha.

Si falla gowitness en una subred se registra el error y se continúa con las restantes. Ctrl+C conserva lo completado, marca la ejecución interrumpida y deja los objetivos no intentados como pendientes en el CSV. No hay reanudación automática; usar otra salida para una nueva ejecución.

| Código de salida | Significado |
| --- | --- |
| 0 | Operación correcta; captura completa, o no había objetivos. |
| 1 | Error de archivo, configuración, base o proceso gowitness. |
| 2 | Argumentos de consola incorrectos. |
| 3 | Captura terminada con alguna URL sin imagen. El resto de resultados es utilizable. |
| 130 | Captura interrumpida con Ctrl+C. |

## Pruebas

Pruebas automáticas sin conexiones ni navegador:

```powershell
python -m unittest discover -s tests -v
```

Ejemplo incluido que se puede simular:

```powershell
python -m keres capturar ejemplos/escaneo.xml ejemplos/escaneo.gnmap ejemplos/escaneo.nmap -r ejemplos/rangos.txt --simular
```

Prueba real de principio a fin:

```powershell
python -m tests.integration_local
```

Necesita gowitness y navegador instalado. Arranca dos webs locales en `127.0.0.1` y `127.0.1.1`, intenta usar 80/443 y usa puertos libres si no puede. Verifica HTTP, redirección, HTTPS autofirmado, un puerto cerrado, esquema equivocado, URLs exactas, CSV, bases por subred, combinaciones de rango/todo y respuesta del servidor web. La web de `127.0.0.1` pide además una imagen a `240.0.0.1:81` (reservada, no enrutable), fuera de alcance: se comprueba que el proxy de alcance la corta antes de conectar (no sale nada del equipo) y que el corte llega al manifiesto. Cierra los servicios al terminar y conserva resultados en `pruebas_locales/FECHA-HORA/resultado`; con `KERES_CONSERVAR_SALIDA=RUTA` (una carpeta que aún no exista) copia además ahí la salida de la captura.

El certificado y la clave de `tests/fixtures/` son exclusivamente material público de prueba local; no se instalan en el almacén de certificados.

Con el portal arrancado, también hay una prueba de principio a fin de su API:

```powershell
python -m tests.integration_web
```

Sube nmap y rangos de prueba, inicia el trabajo y verifica capturas HTTP/HTTPS, progreso, fallo de conexión, imágenes, CSV, JSON y registro. Conserva la ejecución en el historial del portal. `--portal http://127.0.0.1:8788` permite usar otro puerto. `--manual` deja los dos servidores locales y archivos preparados para probar los botones de la interfaz; Ctrl+C cierra esos servidores de prueba.

Antes de abrir con esta versión un `portal_datos/` de versiones anteriores, se puede ensayar su migración sobre una copia temporal, con el portal cerrado:

```powershell
python -m tests.ensayo_migracion RUTA\portal_datos
```

Solo imprime recuentos y comprobaciones por ejecución (estado, nombre, archivos, capturas, evidencias y carpeta intacta), sin nombres, IP ni URL, y borra la copia al terminar.

Para medir cuánto tarda el portal en arrancar, en refrescar el historial y en abrir una ejecución, con un historial sintético en una carpeta temporal (por defecto, 200 ejecuciones de un /24 y 4 de un /20; sin red ni navegador):

```powershell
python -m tests.medir_portal
```

## Detalles y límites

- Para acceder por VPN, inicia `iniciar_portal.cmd` desde Windows con la VPN conectada. Un portal arrancado desde un entorno con red restringida hereda esa restricción aunque puedas entrar en él por localhost. `ERR_NETWORK_ACCESS_DENIED` indica una denegación de red al navegador de captura.
- Las tarjetas muestran el error específico del motor, también en ejecuciones antiguas. Un error `ERR_INVALID_AUTH_CREDENTIALS` indica autenticación HTTP requerida; el perfil temporal no comparte las credenciales de tu navegador.
- Selección automática en Windows: Chrome instalado, Chromium headless de una instalación existente de Playwright y, por último, Edge. `--chrome` tiene prioridad. Chromium headless resolvió un bloqueo de Edge al generar capturas de un panel ORION; no se instala ni se descarga ningún navegador adicional mediante esta detección.

- **Motor del navegador y reintento.** gowitness maneja el navegador con uno de sus dos motores internos, `gorod` o `chromedp`; no hay que instalar nada. Keres usa `chromedp` por defecto desde el 16/11/2026 (decisión del usuario: `gorod` arranca a través de `leakless.exe`, que algunos antivirus bloquean; ver el punto siguiente). Antes usaba `gorod`, porque con `chromedp` y una espera de 3 s o más scanme.nmap.org respondía 200 con título pero la captura acababa en `context deadline exceeded`, y con `gorod` se capturaba en unos 5 s; esos casos los cubre el reintento con el otro motor. Si una página carga pero se queda sin imagen (`could not grab screenshot`), al terminar su subred se reintenta una vez con el otro motor, en la misma base y con su propio registro `gowitness-reintento.log`. Los errores de conexión no se reintentan. Si el reintento también falla, la tarjeta lo indica. Antes del reintento hay una pasada de esquema: si una URL falla con un error típico de esquema equivocado (`ERR_EMPTY_RESPONSE`, `ERR_INVALID_HTTP_RESPONSE`, `ERR_CONNECTION_RESET`, `ERR_CONNECTION_CLOSED`, `ERR_SSL_PROTOCOL_ERROR` o `ERR_SSL_VERSION_OR_CIPHER_MISMATCH`), se prueba una vez el otro esquema (http↔https) en el mismo IP:puerto y se queda el que responde; el puerto estándar pasa a explícito (`http://ip/` prueba `https://ip:80/`). Solo usa IP:puerto que ya son objetivo y están en alcance, deja `urls-esquema.txt` y `gowitness-esquema.log` en la carpeta de la subred y se desactiva con el mismo interruptor del reintento. Si responde el otro esquema, el informe lleva esa URL; si ninguno, el error empieza por «Ni http ni https respondieron». En el portal ambos ajustes están en **Opciones de captura**.
- **Antivirus que bloquea `gorod`.** `gorod` lanza el navegador a través de `leakless.exe`, un ayudante que gowitness extrae en la carpeta temporal (`%TEMP%\leakless-amd64-…`). Hay equipos Windows cuyo Defender lo detecta como troyano (en el de pruebas, el 2026-10-08, `Trojan:Win32/Kepavll!rfn`) y no deja ejecutarlo, así que gowitness termina sin abrir ninguna URL. Las incidencias de go-rod y gowitness lo tratan como un falso positivo, y gowitness 3.2.0 no lo evita. Keres reconoce ese error en `gowitness.log`, repite la subred con `chromedp` y sigue con él el resto de la ejecución, sin reintentos con `gorod`; la cabecera de la ejecución y el registro dan el motivo que devolvió Windows. El portal lo recuerda en `portal_datos/gorod-bloqueado.json`, ligado a la huella de ese gowitness, y las capturas siguientes empiezan ya con `chromedp`, sin más avisos del antivirus. Para volver a probar `gorod`, borra ese fichero; con otro gowitness se prueba solo. En consola no se recuerda y cada ejecución lo intenta una vez; `--driver chromedp --sin-reintento` lo evita. No hace falta desactivar el antivirus ni añadir exclusiones.
- **Webs que contestan con un error y sin página.** Si el servidor responde con un código de error HTTP y sin contenido, Chrome da `ERR_HTTP_RESPONSE_CODE_FAILURE` y no hay nada que capturar. Esas URL salen en gris como «Respondió sin página» y no cuentan como incidencia: si todo lo demás se capturó, la ejecución queda «Completada». Con el proxy de alcance, Chrome da el mismo error cuando falla el túnel; si el proxy anotó un fallo hacia ese `ip:puerto`, o hubo un corte por alcance, sigue contando como incidencia.
- Probado en Windows con gowitness 3.2.0, Chrome y Edge, y en Kali 2026.3 sobre WSL 2 con Python 3.14 y Chromium 150 (2026-11-10): `instalar`, las pruebas unitarias, las dos de integración y el portal abierto desde el navegador de Windows. En Kali, el escaneo con Nmap solo se ha probado contra el propio equipo; quedan sin probar las capturas contra equipos reales o por VPN; tampoco se ha probado en un Linux fuera de WSL.
- Las URI de SQLite que recibe gowitness son relativas a su carpeta, evitando el conflicto de `C:\...` con el formato URI.
- En Windows, al lanzar Edge, se omite `__COMPAT_LAYER` solo en el entorno del proceso hijo. La capa heredada puede hacer que Edge se relance y rompa su conexión de automatización. No se modifica el entorno del equipo.
- El navegador usa el perfil temporal de gowitness, sin reutilizar las sesiones personales.
- Las capturas HTTPS con certificado autofirmado funcionan con la versión probada. No se resuelven pantallas de login ni se añaden nombres de virtual host/SNI: se accede a la IP solicitada.
- El portal permite cargar nmap y cambiar de subred desde el navegador. Sigue necesitando que su servidor local esté iniciado (con doble clic en el lanzador o con `web`).
- Si cambias de versión de gowitness, actualiza `VERSION` y las huellas de `RELEASES` en `keres/gowitness.py` y repite la prueba de integración: los parámetros, el esquema de base y el comportamiento del navegador son dependencias externas.
