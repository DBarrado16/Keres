"""Portal local: cargas, cola persistente y galería sobre el motor CLI existente."""

from __future__ import annotations

from contextlib import closing
import csv
from datetime import datetime, timezone
import errno
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import ipaddress
import json
import math
import mimetypes
import os
from pathlib import Path
import platform
import queue
import re
import secrets
import shutil
import socket
import sqlite3
import subprocess
import sys
import threading
import time
from urllib.parse import parse_qs, urlsplit
import uuid
import webbrowser
from xml.etree.ElementTree import ParseError
import zipfile

from . import __version__
from . import (auditoria, catalogo, cli, credenciales, cve, db, descubrimiento, escaneo, exploits, favicones,
               fingerprint, gowitness, inventory, ldap, ldap_biblioteca, modelo, parser, prioridad, probador, redes,
               report, socks, targets, vulnerabilidades)

VERSION_AVISO = ("Con la API de Claude, el HTML y las cabeceras de cada captura salen de tu equipo "
                 "hacia la nube de Anthropic. La clave va en la variable de entorno ANTHROPIC_API_KEY.")
# Lo que sale hacia un servidor de IA que no está en este equipo: lo mismo que ve el modelo local (prioridad.py).
IA_AVISO = ("Con un servidor de IA fuera de este equipo, lo que se analiza sale de él hacia {host}: IP, nombres, "
            "puertos, producto y versión, CPE, vulnerabilidades y, de las webs capturadas, un trozo del HTML, "
            "cabeceras y TLS. Solo sale lo que está en alcance. La clave va en la variable de entorno "
            + modelo.CLAVE_IA_ENV + ".")


def sin_internet_activo(pedido=None) -> bool:
    """Si las salidas a internet están apagadas: lo pedido (--sin-internet) y, si no se pidió nada, KERES_SIN_INTERNET.

    Quien pone la variable no quiere salidas: solo la apagan el vacío, 0, no, false y off; cualquier otro valor la enciende.
    """
    if pedido is not None:
        return bool(pedido)
    return os.environ.get("KERES_SIN_INTERNET", "").strip().lower() not in ("", "0", "no", "false", "off")


def _motor_version(valor) -> str:
    """El motor que el navegador pide para la detección de versión: `claude` o `openai` (el servidor de IA del
    ajuste). «ollama» era el nombre del segundo antes de que fuera el compatible con OpenAI: se guarda como
    `openai`. Cualquier otro valor, ValueError."""
    if valor in ("openai", "ollama"):
        return "openai"
    if valor == "claude":
        return "claude"
    raise ValueError(f"Motor de IA no válido: {valor!r}")


def ollama_de(ia_url: str) -> str | None:
    """La base de un Ollama de este equipo si la URL es la suya (su puerto, 11434, y /v1); si no, None.

    Es lo único que --arrancar-ollama sabe arrancar: un llama-server en otro puerto o un servidor externo no.
    """
    parts = urlsplit(ia_url)
    if targets.is_local_host(parts.hostname or "") and parts.port == 11434 and parts.path == "/v1":
        return ia_url[:-len("/v1")]
    return None

AVISO_CERT_LDAP = ("Keres NO verifica el certificado del DC (los DC de laboratorio rara vez tienen uno de "
                   "confianza): con un LDAPS sin verificar, quien esté en medio podría leer la contraseña del bind.")
STATIC = Path(__file__).parent / "static"
STATIC_FILES = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/app.js": ("app.js", "text/javascript; charset=utf-8"),
    "/style.css": ("style.css", "text/css; charset=utf-8"),
    "/logo.png": ("logo.png", "image/png"),
    "/favicon.png": ("favicon.png", "image/png"),
}
MAX_BODY = 32 * 1024 * 1024
ACTIVE = {"en_cola", "en_curso", "deteniendo"}
DNS_PAGINA = 50  # filas por página en las tablas de la pestaña DNS
# Datos del cruce de vulnerabilidades, dentro de la carpeta de datos del portal: los feeds de la NVD
# (temporales), y los ficheros públicos de exploits ya descargados (exploits.KEV_FICHERO y EXPLOITDB_FICHERO).
CARPETA_VULNS = "vulnerabilidades"


class Conflict(ValueError):
    pass


def now():
    return datetime.now(timezone.utc).isoformat()


def _has_capture_options(raw):
    """Una importación ya migrada guarda las opciones de captura del portal (ver auditoria.portal_options)."""
    try:
        return "captura" in json.loads(raw)
    except (TypeError, ValueError):
        return False


def write_scope_files(directory, scope):
    """Alcance que usará el motor de capturas: rangos incluidos y exclusiones."""
    (directory / "rangos.txt").write_text("".join(f"{net}\n" for net in scope.include), encoding="utf-8")
    (directory / "excluir.txt").write_text("".join(f"{net}\n" for net in scope.exclude), encoding="utf-8")


LIVE_SCOPE = "alcance-vivo.json"

MAX_ESPERA_DNS = 10.0  # segundos entre consultas DNS, como mucho


def _espera_dns(valor) -> float:
    """La pausa entre consultas DNS en segundos (0 a MAX_ESPERA_DNS); ValueError si no es un número de ese tramo."""
    if isinstance(valor, bool) or not isinstance(valor, (int, float)) or not math.isfinite(valor) \
            or not 0 <= valor <= MAX_ESPERA_DNS:
        raise ValueError(f"La espera entre consultas va de 0 a {MAX_ESPERA_DNS:g} segundos")
    return float(valor)


def write_live_scope(directory, scope):
    """Alcance vigente para una captura ya lanzada, que el motor relee antes de cada pasada (regla 0.3.4)."""
    temporary = directory / (LIVE_SCOPE + ".tmp")
    temporary.write_text(json.dumps({"incluir": [str(n) for n in scope.include],
                                     "excluir": [str(n) for n in scope.exclude]}), encoding="utf-8")
    report.replace(temporary, directory / LIVE_SCOPE)


# Subredes cuya galería se recuerda a la vez (PortalStore._group): las que se están mirando.
GALLERY_GROUPS = 8


def _signature(*paths):
    """Fecha y tamaño de cada fichero (None si no está): cambia cuando cambia alguno."""
    marks = []
    for path in paths:
        try:
            state = os.stat(path)
            # st_ino: un fichero reemplazado con el mismo tamaño y la misma fecha es otro.
            marks.append((state.st_mtime_ns, state.st_size, state.st_ino))
        except OSError:
            marks.append(None)
    return tuple(marks)


def text_field(value, label, maximum):
    if not isinstance(value, str) or len(value) > maximum:
        raise ValueError(f"{label}: texto inválido o demasiado largo")
    return value


_ATTR_VALIDO = re.compile(r"^[A-Za-z0-9.;*-]{1,128}$")   # nombre de atributo LDAP (o «*»); sin espacios ni control


def _atributos_consulta(raw) -> list[str]:
    """Normaliza los atributos de una consulta interactiva: lista o cadena separada por comas/espacios. Vacío = []
    (`ldap.buscar` pedirá «*»). ValueError si algún atributo tiene caracteres raros o hay demasiados."""
    if raw in (None, ""):
        return []
    if isinstance(raw, str):
        nombres = [t for t in re.split(r"[\s,]+", raw.strip()) if t]
    elif isinstance(raw, list):
        nombres = [t.strip() for t in raw if isinstance(t, str) and t.strip()]
    else:
        raise ValueError("Atributos: indica una lista o una cadena separada por comas.")
    if len(nombres) > 100:
        raise ValueError("Atributos: demasiados (máximo 100).")
    for n in nombres:
        if not _ATTR_VALIDO.match(n):
            raise ValueError(f"Atributo inválido: {n!r}")
    return nombres


def options_from(raw):
    if not isinstance(raw, dict):
        raise ValueError("Opciones inválidas")
    result = {}
    for key, default, lower, upper in (("hilos", 6, 1, 32), ("timeout", 60, 1, 300), ("delay", 10, 0, 30)):
        value = raw.get(key, default)
        if type(value) is not int or not lower <= value <= upper:
            raise ValueError(f"{key}: indica un número entre {lower} y {upper}")
        result[key] = value
    result["formato"] = raw.get("formato", "jpeg")
    if result["formato"] not in ("jpeg", "png"):
        raise ValueError("Formato de captura inválido")
    result["puertos"] = text_field(raw.get("puertos", ""), "Puertos", 2000)
    from .targets import parse_port_map
    parse_port_map(result["puertos"])
    for key, default in (("por_servicio", True), ("pagina_completa", False), ("reintentar", True), ("barra_url", True)):
        result[key] = raw.get(key, default)
        if type(result[key]) is not bool:
            raise ValueError(f"{key}: valor inválido")
    result["driver"] = raw.get("driver", gowitness.DRIVERS[0])
    if result["driver"] not in gowitness.DRIVERS:
        raise ValueError("Motor del navegador inválido")
    return result


# Salida por túnel SOCKS de la ficha (docs/CONTRATOS.md 0.3): solo las capturas pasan por él. Lo demás saldría
# desde este equipo, que puede tener una red con los mismos rangos que la del cliente.
SOCKS_BLOQUEA_NMAP = ("Esta ficha sale por un túnel SOCKS y Nmap no pasa por él. "
                      "Lanza Nmap en el equipo del cliente e importa el XML.")
SOCKS_BLOQUEA_DNS = ("Esta ficha sale por un túnel SOCKS y el descubrimiento DNS no pasa por él: "
                     "preguntaría desde este equipo, no desde la red del cliente.")
SOCKS_BLOQUEA_CREDENCIALES = ("Esta ficha sale por un túnel SOCKS y la prueba de credenciales no pasa por él: "
                              "probaría desde este equipo, no desde la red del cliente.")
SOCKS_BLOQUEOS = {"nmap": SOCKS_BLOQUEA_NMAP, "dns": SOCKS_BLOQUEA_DNS, "credenciales": SOCKS_BLOQUEA_CREDENCIALES}
SOCKS_CAIDO = "El túnel SOCKS de la ficha no responde: la captura no se lanzó y no se contactó con nadie."
SOCKS_CAIDO_LDAP = "El túnel SOCKS de la ficha no responde: la consulta LDAP no se lanzó y no se contactó con nadie."
SOCKS_CAMBIO_LDAP = "La salida por túnel de la ficha cambió: no se conectó. Vuelve a lanzar la consulta."
SOCKS_ILEGIBLE = ("No se pudo leer la salida por túnel de la ficha: la captura no se lanzó y no se contactó con nadie. "
                  "Consulta la terminal del portal.")


def _bloqueo_socks(con, audit_id, herramienta) -> str | None:
    """Por qué `herramienta` (clave de SOCKS_BLOQUEOS) no se lanza en la ficha: su salida por túnel está activada."""
    return SOCKS_BLOQUEOS[herramienta] if audit_id and auditoria.socks(con, audit_id)[1] else None


def _con_bloqueos(ficha: dict) -> dict:
    """La ficha con lo que su salida por túnel no deja lanzar, con el mismo texto que el 409."""
    ficha["bloqueos"] = SOCKS_BLOQUEOS if ficha["socks_activo"] else {}
    return ficha


def _socks_saludo(texto: str) -> str:
    """'conectada' si la puerta escrita responde y habla SOCKS5; 'sin_conexion' si no. Solo el saludo."""
    try:
        socks.saludar(socks.direccion(texto))
    except (socks.TunelCaido, ValueError):
        return "sin_conexion"
    return "conectada"


def _capturada_por_tunel(root: Path) -> bool:
    """¿La captura de esta carpeta salió por un túnel SOCKS? Lo dice su manifiesto."""
    try:
        return bool(json.loads((root / report.MANIFEST).read_text(encoding="utf-8"))["opciones"].get("socks"))
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return False


class _AlcanceVivo:
    """status(ip) con el alcance VIGENTE de la ficha; relee solo cuando cambia store.scope_changes.

    `sweep` lo consulta desde varios hilos; un cerrojo serializa la relectura, que solo ocurre
    cuando el alcance cambió (el caso normal usa la copia cacheada).
    """

    def __init__(self, store, audit_id):
        self._store, self._audit_id = store, audit_id
        self._lock, self._contador, self._scope = threading.Lock(), None, None
        self.tunel = False

    def status(self, ip):
        """Quien lo consulta (DNS, favicon) conecta directo: con la salida por túnel activada, ninguna IP vale."""
        with self._lock:
            if self._store.scope_changes != self._contador:
                with closing(self._store.database()) as con:
                    self._scope = auditoria.scope(con, self._audit_id)
                    self.tunel = bool(self._audit_id) and auditoria.socks(con, self._audit_id)[1]
                self._contador = self._store.scope_changes
            return targets.Scope.OUT if self.tunel else self._scope.status(ip)


class PortalStore:
    def __init__(self, root, binary=None, chrome=None, nmap=None, model=modelo.DEFAULT_MODEL, ia_url=modelo.IA_URL,
                 dns_dominio="example.com", catalogo_ruta=catalogo.RUTA, sin_internet=None):
        self.root = Path(root).resolve()
        # Interruptor de las salidas a internet del cruce de vulnerabilidades (NVD, CISA KEV, Exploit-DB, GitHub)
        # y de los servidores de IA que no están en este equipo (también Claude): cada uno lo consulta antes de
        # conectar. No cubre la autodescarga de gowitness. Orden: argumento (--sin-internet), KERES_SIN_INTERNET, False. Quien pone la variable
        # no quiere salidas: solo la apagan el vacío, 0, no, false y off; cualquier otro valor la enciende.
        self.sin_internet = sin_internet_activo(sin_internet)
        self.dns_dominio = dns_dominio
        # Fichero del catálogo de credenciales (compartido por el repo); configurable para apuntar
        # al del equipo. Se vuelca a la base al arrancar y cada vez que se amplía desde el portal.
        self.catalogo_ruta = Path(catalogo_ruta)
        self.root.mkdir(parents=True, exist_ok=True)
        self.binary_option, self.chrome_option = binary, chrome
        # Ruta a Nmap para el escaneo desde el portal (--nmap); None lo busca solo.
        self.nmap_option = nmap
        # Servidor y modelo con los que arranca el portal (--ia-url, --modelo); lo que el operador guarda en el
        # portal (ia_config) manda sobre ellos.
        self.model_option, self.url_option = model, ia_url
        self.lock = threading.RLock()
        self.imports = threading.Lock()
        self.pending = queue.Queue()
        self.closing = False
        self.token = secrets.token_urlsafe(32)
        # Impide que dos portales ejecuten o modifiquen el mismo historial.
        self.file_lock = (self.root / ".portal.lock").open("a+b")
        if self.file_lock.seek(0, 2) == 0:
            self.file_lock.write(b"1")
            self.file_lock.flush()
        self.file_lock.seek(0)
        try:
            if os.name == "nt":
                import msvcrt
                msvcrt.locking(self.file_lock.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(self.file_lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            self.file_lock.close()
            raise ValueError("Ya hay un portal usando esta carpeta de datos")
        try:
            # Crea o actualiza la base al arrancar para detectar pronto cualquier problema.
            self.database().close()
        except Exception:
            self.file_lock.close()
            raise
        # El historial está en la base (docs/MODELO_DATOS.md); self.jobs es solo su
        # copia en memoria para responder rápido a las consultas del navegador.
        self.jobs = {}
        # Sube con cada cambio de alcance: un plan calculado sin el bloqueo (detail) no se
        # guarda si el alcance cambió mientras tanto.
        self.scope_changes = 0
        # Hosts ya preguntados del análisis en curso de cada ejecución; solo en memoria:
        # al reabrir el portal, un análisis a medias queda interrumpido.
        self.analysis_progress = {}
        # Servicios ya probados de la prueba de credenciales en curso; solo en memoria, como el análisis.
        self.credential_progress = {}
        # Direcciones ya consultadas de cada descubrimiento en curso, por su id; solo en memoria, como el análisis.
        self.discovery_progress = {}
        # Preset y trozo en curso de cada escaneo Nmap activo; solo en memoria, como el análisis.
        self.scan_progress = {}
        # Servicios ya mirados de la detección de versión en curso; solo en memoria, como el análisis.
        self.version_progress = {}
        # Servicios ya cruzados del cruce de vulnerabilidades en curso; solo en memoria, como el análisis.
        self.vuln_progress = {}
        # Una sola actualización de la base NVD a la vez (la del arranque y la de un cruce no se pisan).
        self.nvd_lock = threading.Lock()
        # Lo último leído para la galería de cada subred, con las marcas de sus ficheros (_group).
        self.gallery, self.gallery_lock = {}, threading.Lock()
        # Carpetas antiguas que no se pudieron pasar a la base en este arranque; el
        # portal las muestra (/api/bootstrap) porque no aparecen en el historial.
        self.migration_failures = []
        try:
            self._finish_deletes()
            self._migrate_folders()
            self._load()
        except Exception:
            self.file_lock.close()
            raise
        self.worker = threading.Thread(target=self._worker, name="keres-capturas", daemon=True)
        self.worker.start()

    def database(self):
        # Una conexión por operación: los hilos del servidor no comparten conexiones.
        return db.connect(self.root)

    def _finish_deletes(self):
        """Carpetas que delete() apartó y no terminó: vuelven si su ejecución sigue en la base; si no, se borran."""
        with closing(self.database()) as con:
            for path in self.root.glob(".*"):
                job_id = path.name[1:]
                if not re.fullmatch(r"[a-f0-9]{32}", job_id) or path.is_symlink() or path.is_junction():
                    continue
                try:
                    if auditoria.has_execution(con, job_id):
                        path.rename(self.root / job_id)
                    else:
                        shutil.rmtree(path)
                except OSError as exc:
                    print(f"Aviso: no se pudo terminar de borrar ni devolver a su sitio la carpeta {path}: {exc}",
                          file=sys.stderr)

    def _migrate_folders(self):
        """Lleva a la base las ejecuciones que solo tenían trabajo.json (pasos 5 y 6 del plan).

        Cada carpeta se migra una sola vez y no se modifica (salvo el fichero de
        parada de una ejecución que estaba activa). Si una no se puede migrar, se
        avisa en la terminal y en el portal (migration_failures), su carpeta queda
        como estaba y el siguiente arranque lo vuelve a intentar.
        """
        # Las carpetas conservan su trabajo.json después de migrarse: una sola consulta dice cuáles faltan.
        with closing(self.database()) as con:
            migrated = {row["id"] for row in con.execute("SELECT id, opciones FROM ejecucion WHERE tipo = 'importacion'")
                        if _has_capture_options(row["opciones"])}
        pending = [path for path in sorted(self.root.glob("*/trabajo.json"))
                   if re.fullmatch(r"[a-f0-9]{32}", path.parent.name) and path.parent.name not in migrated]
        if pending:
            count = "1 ejecución anterior" if len(pending) == 1 else f"{len(pending)} ejecuciones anteriores"
            print(f"Pasando {count} a la base de datos; la primera vez puede tardar unos minutos.", flush=True)
        for path in pending:
            job_id = path.parent.name
            meta = None
            try:
                with closing(self.database()) as con:
                    meta = json.loads(path.read_text(encoding="utf-8"))
                    found = meta.get("id") if isinstance(meta, dict) else None
                    if found != job_id:
                        shown = "ninguno" if found is None else str(found)[:40]
                        raise ValueError(f"El id que trae trabajo.json ({shown}) no coincide con el de su carpeta; "
                                         "no se migra por si es una copia o se editó a mano.")
                    # Las opciones de versiones anteriores no traen todos los campos de hoy.
                    meta["opciones"] = options_from(meta.get("opciones", {}))
                    self._imported(con, job_id, meta)  # importa sus Nmap si era anterior a la base
                    if meta["estado"] != "preparada" and auditoria.capture_of(con, job_id) is None:
                        self._migrate_capture(con, job_id, meta)
                    # Con "captura" en sus opciones, la ejecución queda migrada.
                    auditoria.set_options(con, job_id, {"archivos": meta["archivos"], "captura": meta["opciones"]})
            except Exception as exc:
                print(f"Aviso: no se pudo pasar a la base la ejecución {job_id}: {exc}. Su carpeta se conserva.",
                      file=sys.stderr)
                name = meta.get("nombre") if isinstance(meta, dict) else ""
                self.migration_failures.append({"id": job_id, "nombre": name if isinstance(name, str) else "",
                                                "error": str(exc) or type(exc).__name__})

    def _migrate_capture(self, con, job_id, meta):
        """Una captura hecha antes de que la base las guardase, con sus resultados."""
        state, error = meta["estado"], meta.get("error", "")
        if state in ACTIVE:
            state, error = "interrumpida", "El portal se cerró antes de completar el trabajo."
            self._request_stop(job_id)
        manifest = self._manifest(meta)
        result = self.directory(job_id) / "resultado"
        logs = self._result_logs(job_id, manifest) if manifest else []
        try:
            _, missing = auditoria.import_capture_history(con, job_id, meta["opciones"], meta.get("grupos", []), state,
                                                          error, meta["fecha"], meta.get("fin"), manifest, result,
                                                          self.root, logs)
        except sqlite3.Error:
            raise  # un fallo de la base no es un dato del manifiesto: la carpeta se reintenta al arrancar
        except Exception as exc:
            # Objetivos que no casan con el inventario, un manifiesto con campos que
            # faltan, una imagen ilegible...: al menos se conserva el estado, y las
            # capturas se siguen viendo desde su carpeta.
            print(f"Aviso: la captura de {job_id} se registra sin sus resultados: {type(exc).__name__}: {exc}",
                  file=sys.stderr)
            capture_id, _ = auditoria.import_capture_history(con, job_id, meta["opciones"], [], state, error,
                                                             meta["fecha"], meta.get("fin"), None, result, self.root)
            # Su plan sale del manifiesto al abrirla (_load_plan); el arranque no reintenta registrarlo
            # hasta que cambie, porque volvería a fallar igual.
            mark = self._manifest_mark(job_id)
            if mark is not None:
                auditoria.set_manifest_mark(con, capture_id, mark)
        else:
            self._report_missing_images(job_id, missing)

    def _load(self):
        """Carga el historial desde la base y cierra lo que quedó a medias."""
        with closing(self.database()) as con:
            auditoria.close_interrupted_analyses(con)
            auditoria.close_interrupted_scans(con)
            try:
                catalogo.cargar(con, self.catalogo_ruta)  # vuelca el catálogo al abrir, si su fichero cambió
            except (OSError, ValueError) as exc:
                # Un catálogo roto no tumba el portal: solo deja sin probar credenciales.
                print(f"Aviso: no se pudo cargar el catálogo de credenciales: {exc}. El resto del portal "
                      "funciona; probar credenciales no estará disponible hasta arreglarlo.", file=sys.stderr)
            for row in auditoria.portal_jobs(con):
                meta = self._load_run(con, row)
                if meta is not None:
                    self.jobs[meta["id"]] = meta
                    # Una captura que estaba activa ya se registró al cerrarla (_close_interrupted).
                    if row["captura"] and row["estado"] not in ACTIVE:
                        self._reconcile(con, row)
        self._reconcile_scans()

    def _reconcile_scans(self):
        """Un escaneo que se cortó (el portal cayó sin cerrarse) conserva sus trozos terminados: se importan ahora.

        Un trozo está terminado si su XML llegó a cerrarse; el que Nmap dejó a medias no sirve y se ignora.
        Queda `parcial` si algo se importó; si no, sigue `interrumpida`. Un fallo se avisa y no para el arranque.
        """
        with closing(self.database()) as con:
            pendientes = auditoria.unimported_scans(con)
        for scan in pendientes:
            xmls = [xml for xml in sorted(self.directory(scan["id"]).glob("*/salida.xml")) if self._xml_terminado(xml)]
            if not xmls:
                continue
            try:
                self._importar_escaneo(scan["id"], scan["auditoria_id"], xmls)
                with closing(self.database()) as con:
                    auditoria.set_state(con, scan["id"], "parcial",
                                        "El portal se cerró durante el escaneo; se importó lo escaneado.")
            except Exception as exc:
                print(f"Aviso: no se pudo importar lo escaneado en {scan['id']}: {type(exc).__name__}: {exc}. "
                      "Se reintentará al volver a abrir el portal.", file=sys.stderr)

    @staticmethod
    def _xml_terminado(xml):
        try:
            with xml.open("rb") as f:
                f.seek(0, 2)
                f.seek(max(0, f.tell() - 256))
                return b"</nmaprun>" in f.read()
        except OSError:
            return False

    def _load_run(self, con, row):
        """Una ejecución del historial, sin su plan: se calcula al abrirla (_ensure_plan).

        Si no se puede cargar, sale igualmente: con su error y sin objetivos.
        """
        meta = {"id": row["id"], "nombre": row["nombre"], "fecha": row["creada"], "archivos": [], "opciones": {},
                "estado": row["estado"] or "preparada", "error": row["error"] or "", "fin": row["terminada"],
                "grupos": None, "total": 0, "subredes": 0, "fuera_alcance": None}
        failure = None
        try:
            if not (self.root / row["id"]).is_dir():
                # Sale en el historial para que se pueda borrar: su Nmap sigue en el inventario de la ficha.
                raise ValueError("su carpeta ya no está en la carpeta de datos del portal. "
                                 "Bórrala para quitar del inventario lo que solo aportaba ella.")
            options = json.loads(row["opciones"])
            if "captura" not in options:
                return None  # importación que no se pudo migrar: se avisa en migration_failures
            # Lo que no traigan ejecuciones preparadas por versiones anteriores toma el valor de una nueva.
            meta.update(archivos=options.get("archivos", []), opciones=options_from(options["captura"]))
        except Exception as exc:
            failure = exc
        try:
            if meta["estado"] in ACTIVE:
                self._close_interrupted(meta)  # también si sus opciones no se leen: no puede seguir activa
        except Exception as exc:
            failure = failure or exc
        if failure is not None:
            self._unloadable(meta, failure)
        return meta

    @staticmethod
    def _unloadable(meta, failure):
        print(f"Error del portal: no se pudo cargar la ejecución {meta['id']}: {type(failure).__name__}: {failure}",
              file=sys.stderr)
        # Los errores propios (ValueError con su explicación) se muestran tal cual; el resto, en genérico.
        known = type(failure) is ValueError and str(failure)
        meta.update(grupos=[], total=0, subredes=0, fuera_alcance=None,
                    error="No se pudo cargar esta ejecución: " +
                          (str(failure) if known else "sus datos guardados están incompletos o dañados."))
        if meta["estado"] == "preparada":
            meta["estado"] = "error"  # sin lanzar no hay resultados que mostrar: así se ve el motivo

    def _ensure_plan(self, meta):
        """Calcula el plan si la ejecución aún no lo tiene; meta puede ser una copia (detail lo hace sin el bloqueo)."""
        if meta["grupos"] is None:
            try:
                with closing(self.database()) as con:
                    self._load_plan(con, meta)
            except (OSError, sqlite3.OperationalError):
                raise  # disco o base ocupados un momento: se reintenta al volver a pedirla
            except Exception as exc:
                self._unloadable(meta, exc)

    def _request_stop(self, job_id):
        """Pide al motor de una captura que quizá siga viva que pare al acabar la subred actual."""
        # Si el portal murió sin cerrarse, su motor puede seguir conectando (en Windows el
        # proceso hijo sobrevive). Con el fichero de parada acaba la subred actual y no sigue.
        try:
            (self.directory(job_id) / "parar").touch()
        except OSError as exc:
            print(f"Error del portal: no se pudo pedir al motor de {job_id} que pare: {exc}", file=sys.stderr)

    def _close_interrupted(self, meta):
        """El portal se cerró con esta captura activa: se toma el estado del motor si terminó."""
        self._request_stop(meta["id"])
        manifest = self._manifest(meta)
        if manifest and manifest.get("estado") in ("completa", "parcial", "interrumpida"):
            state, error = manifest["estado"], ""
        else:
            state, error = "interrumpida", "El portal se cerró antes de completar el trabajo."
        self._capture_state(meta["id"], state, error, record=True)
        meta.update(estado=state, error=error)

    def _load_plan(self, con, meta):
        """Objetivos de una ejecución: lo planificado si ya se lanzó, o lo que permite el alcance vigente."""
        capture_id = auditoria.capture_of(con, meta["id"])
        if capture_id is None:
            self._plan_unlaunched(con, meta)
            return
        # Lo lanzado no cambia: las URL quedaron en la base y la agrupación en su rangos.txt.
        planned = auditoria.planned_urls(con, capture_id)
        manifest = None if planned else self._manifest(meta)
        if manifest:
            # Captura antigua migrada solo con su estado (sus objetivos no casaban con el inventario):
            # su plan es el que siguió el motor. Solo se muestra; no se vuelve a conectar con nada.
            groups = [{"rango": g["rango"], "subred": g["subred"], "carpeta": g["carpeta"], "estado": "pendiente",
                       "objetivos": g["objetivos"]} for g in manifest["grupos"] if g["objetivos"]]
            meta.update(grupos=groups, total=sum(len(g["objetivos"]) for g in groups), subredes=len(groups),
                        fuera_alcance=None)
            return
        hosts = auditoria.observed_hosts(con, meta["id"])
        ranges_file = self.directory(meta["id"]) / "rangos.txt"
        ranges = targets.read_networks_file(ranges_file) if ranges_file.is_file() else []
        options = meta["opciones"]
        groups = cli.group_hosts(hosts, ranges, options.get("puertos", ""), options.get("por_servicio", False))
        groups = [{**g, "objetivos": [t for t in g["objetivos"] if t["url"] in planned]} for g in groups]
        groups = [g for g in groups if g["objetivos"]]
        meta.update(grupos=groups, total=sum(len(g["objetivos"]) for g in groups), subredes=len(groups),
                    fuera_alcance=None)

    def _result_logs(self, job_id, manifest):
        """Registros que quedan como evidencia: el del proceso y, por subred, los de gowitness
        y los del proxy de alcance (lo que cortó). Los que no existan no se registran."""
        result = self.directory(job_id) / "resultado"
        return [self.directory(job_id) / "proceso.log"] + [
            report.inside(result, g["carpeta"]) / name for g in manifest["grupos"]
            for name in gowitness.LOGS + gowitness.PROXY_LOGS]

    def _capture_state(self, job_id, state, error="", record=False, strict=False):
        """Guarda en la base el estado de la captura de un trabajo y, si se pide, sus resultados.

        Con strict, un fallo se propaga (acciones del usuario). Si no, se avisa y no para
        la cola: al reabrir el portal, la captura activa se cierra desde el manifiesto.
        Registrar los resultados no impide guardar el estado: sin él, la captura seguiría
        activa en la base y se volvería a cerrar en cada arranque.
        """
        try:
            with closing(self.database()) as con:
                capture_id = auditoria.capture_of(con, job_id)
                if capture_id is None:
                    return
                if record:
                    try:
                        self._record(con, job_id, capture_id)
                    except Exception as exc:
                        # El siguiente arranque los registra (_reconcile): su marca no se anotó.
                        print(f"Error del portal: no se pudieron registrar en la base los resultados de {job_id}: {exc}",
                              file=sys.stderr)
                auditoria.set_state(con, capture_id, state, error)
        except Exception as exc:
            if strict:
                raise
            print(f"Error del portal: no se pudo registrar en la base la captura de {job_id}: {exc}", file=sys.stderr)

    def _manifest_mark(self, job_id):
        """Marca (st_mtime_ns) del manifiesto del motor, o None si no hay."""
        if not re.fullmatch(r"[a-f0-9]{32}", job_id):
            return None
        try:
            # Sin directory(): resolver la ruta cuesta más que el stat, y esto va una vez por ejecución al arrancar.
            return os.stat(os.path.join(self.root, job_id, "resultado", report.MANIFEST)).st_mtime_ns
        except OSError:
            return None

    def _record(self, con, job_id, capture_id):
        """Vuelca en la base los resultados del manifiesto y anota su marca; sin manifiesto legible, nada.

        Devuelve el manifiesto leído, o None.
        """
        # La marca se toma antes de leerlo: si el motor lo reescribe entretanto, queda vieja y se repite.
        mark = self._manifest_mark(job_id)
        manifest = self._manifest({"id": job_id})
        if manifest:
            missing = auditoria.record_captures(con, capture_id, manifest, self.directory(job_id) / "resultado",
                                                self.root, self._result_logs(job_id, manifest), mark)
            self._report_missing_images(job_id, missing)
        return manifest

    def _reconcile(self, con, row):
        """Registra al arrancar lo que el manifiesto de una captura cerrada tenga y la base no.

        Cubre un motor que siguió escribiendo después de cerrarse su captura (sobrevive al portal en
        Windows) y un volcado que falló. Solo cuesta un stat por ejecución: el manifiesto se lee si su
        marca no es la registrada. Un fallo se avisa y no para el arranque.
        """
        mark = self._manifest_mark(row["id"])
        if mark is None or mark == row["manifiesto_registrado"]:
            return
        try:
            if row["manifiesto_registrado"] is None and not self._unrecorded_legacy(con, row, mark):
                auditoria.set_manifest_mark(con, row["captura"], mark)  # anterior a la marca y ya registrada
                return
            manifest = self._record(con, row["id"], row["captura"])
            if manifest and row["estado"] == "interrumpida":
                # Se cerró como interrumpida, pero su motor siguió y terminó: vale lo que diga el manifiesto.
                taken = auditoria.take_engine_state(con, row["captura"], manifest)
                if taken and row["id"] in self.jobs:
                    self.jobs[row["id"]].update(estado=taken[0], error="", fin=taken[1])
        except (OSError, sqlite3.Error) as exc:
            print(f"Aviso: no se pudieron registrar en la base los resultados de {row['id']}: {exc}. "
                  "Se reintentará al volver a abrir el portal.", file=sys.stderr)
        except Exception as exc:
            # Datos del manifiesto que no casan con la base: no cambiarán mientras no cambie el manifiesto.
            print(f"Aviso: no se pudieron registrar en la base los resultados de {row['id']}: "
                  f"{type(exc).__name__}: {exc}", file=sys.stderr)
            try:
                auditoria.set_manifest_mark(con, row["captura"], mark)
            except sqlite3.Error:
                pass

    @staticmethod
    def _unrecorded_legacy(con, row, mark):
        """Captura de antes de la marca: falta registrar si nunca se volcó o si el manifiesto es posterior a su cierre."""
        if not auditoria.ever_recorded(con, row["captura"]):
            return True
        try:
            closed = datetime.fromisoformat(row["terminada"]).timestamp()
        except (TypeError, ValueError):
            return True
        return mark / 1e9 > closed

    @staticmethod
    def _report_missing_images(job_id, missing):
        """Avisa de las imágenes que el motor citó y ya no estaban en disco al registrar los resultados."""
        if missing:
            shown = ", ".join(missing[:5]) + (", …" if len(missing) > 5 else "")
            print(f"Aviso: la captura de {job_id} se registró sin las imágenes que no están en disco "
                  f"({len(missing)}): {shown}", file=sys.stderr)

    def directory(self, job_id):
        if not re.fullmatch(r"[a-f0-9]{32}", job_id):
            raise FileNotFoundError("Trabajo no encontrado")
        return report.inside(self.root, job_id)

    def _meta(self, job_id):
        if job_id not in self.jobs:
            raise FileNotFoundError("Trabajo no encontrado")
        return self.jobs[job_id]

    def engine(self):
        try:
            binary = gowitness.find_gowitness(self.binary_option)
            chrome = gowitness.find_chrome(self.chrome_option)
            return {"ready": True, "browser": Path(chrome).name, "error": ""}
        except (OSError, ValueError) as exc:
            return {"ready": False, "browser": "", "error": str(exc)}

    def create(self, payload):
        if not isinstance(payload, dict):
            raise ValueError("Carga inválida")
        name = text_field(payload.get("nombre", ""), "Nombre", 120).strip() or "Nueva captura"
        files = payload.get("archivos")
        if not isinstance(files, list) or not 1 <= len(files) <= 20:
            raise ValueError("Selecciona entre 1 y 20 archivos nmap")
        options = options_from(payload.get("opciones", {}))
        audit_id = payload.get("auditoria")
        hosts, uploads = [], []
        for item in files:
            if not isinstance(item, dict):
                raise ValueError("Archivo inválido")
            filename = text_field(item.get("nombre", ""), "Nombre de archivo", 255)
            content = text_field(item.get("contenido", ""), filename, 10 * 1024 * 1024)
            try:
                hosts.append(parser.parse_text(content))
            except (ValueError, ParseError) as exc:
                raise ValueError(f"{filename}: {exc}") from exc
            uploads.append((filename, content))
        merged = parser.merge(hosts)
        inventory.build(merged, [])  # valida los límites antes de guardar nada
        job_id = uuid.uuid4().hex
        meta = {"id": job_id, "nombre": name, "fecha": now(), "estado": "preparada",
                "archivos": [n for n, _ in uploads], "opciones": options, "error": ""}
        with self.lock:
            if self.closing:
                raise Conflict("El portal se está cerrando")
            with closing(self.database()) as con:
                if audit_id is None:
                    audit_id = auditoria.default_audit(con)
                elif not isinstance(audit_id, str) or not auditoria.audit_exists(con, audit_id):
                    raise ValueError("Elige una ficha de cliente existente")
                scope = auditoria.scope(con, audit_id)
        self._plan(meta, merged, scope)  # valida el límite de objetivos antes de escribir
        directory = self.directory(job_id)
        (directory / "entradas").mkdir(parents=True)
        imported = False
        try:
            paths = []
            for index, (_, content) in enumerate(uploads):
                paths.append(directory / "entradas" / f"nmap-{index:02d}.txt")
                paths[-1].write_text(content, encoding="utf-8")
            # Una importación grande tarda: sin el bloqueo global, el portal sigue
            # respondiendo. Las importaciones van de una en una entre sí.
            with self.imports, closing(self.database()) as con:
                auditoria.import_nmap(con, audit_id, job_id, name, merged, paths, self.root, meta["fecha"],
                                      {"archivos": meta["archivos"], "captura": options})
            imported = True
            with self.lock:
                # La ficha pudo editarse mientras tanto: se planifica con el alcance vigente.
                with closing(self.database()) as con:
                    scope = auditoria.scope(con, audit_id)
                self._plan(meta, merged, scope)
                write_scope_files(directory, scope)
                self.jobs[job_id] = meta
        except Exception:
            # Sin importación completa no queda una ejecución a medias. Base primero y carpeta después:
            # si la base no deja deshacerla, la carpeta se queda y la ejecución sale entera al reabrir.
            undone = True
            if imported:
                try:
                    with closing(self.database()) as con:
                        auditoria.delete_execution(con, job_id)
                except Exception as exc:
                    undone = False
                    print(f"Error del portal: no se pudo deshacer la importación {job_id}: {exc}. Saldrá en el "
                          "historial al reabrir el portal; bórrala desde allí.", file=sys.stderr)
            if undone:
                shutil.rmtree(directory, ignore_errors=True)
            raise
        return self.detail(job_id)

    @staticmethod
    def _plan(meta, hosts, scope):
        """Objetivos web de una ejecución: solo lo que está en alcance (docs/CONTRATOS.md 0.3)."""
        options = meta["opciones"]
        groups = cli.group_hosts(hosts, [str(net) for net in scope.include], options["puertos"], options["por_servicio"])
        planned, skipped = [], {scope.OUT: 0, scope.EXCLUDED: 0}
        for group in groups:
            kept = []
            for target in group["objetivos"]:
                status = scope.status(target["ip"])
                if status == scope.IN:
                    kept.append(target)
                else:
                    skipped[status] += 1
            if kept:
                planned.append({**group, "objetivos": kept})
        total = sum(len(g["objetivos"]) for g in planned)
        if total > 100_000:
            raise ValueError("Demasiados objetivos para una ejecución web; divide los archivos (máximo 100.000).")
        meta.update(grupos=planned, total=total, subredes=len(planned), fuera_alcance=skipped)

    def _imported(self, con, job_id, meta):
        """Garantiza que la ejecución está en la base y devuelve su ficha."""
        if not auditoria.has_execution(con, job_id):
            # Ejecuciones anteriores a la base: se importan desde sus Nmap guardados.
            inputs = sorted((self.directory(job_id) / "entradas").glob("nmap-*.txt"))
            if not inputs:
                raise FileNotFoundError("No se conservan los Nmap de esta ejecución para reconstruir el inventario.")
            hosts = parser.merge([parser.parse_file(item) for item in inputs])
            auditoria.import_nmap(con, auditoria.default_audit(con), job_id, meta["nombre"], hosts, inputs,
                                  self.root, meta["fecha"])
        return auditoria.audit_of(con, job_id)

    def _plan_unlaunched(self, con, meta):
        """Objetivos de una ejecución sin lanzar con el alcance vigente de su ficha; devuelve ese alcance."""
        scope = auditoria.scope(con, auditoria.audit_of(con, meta["id"]))
        self._plan(meta, auditoria.observed_hosts(con, meta["id"]), scope)
        return scope

    def _replan(self, job_id):
        """Recalcula una ejecución sin lanzar con el alcance vigente de su ficha."""
        meta = self._meta(job_id)
        with closing(self.database()) as con:
            self._imported(con, job_id, meta)
            scope = self._plan_unlaunched(con, meta)
        write_scope_files(self.directory(job_id), scope)

    def inventory(self, job_id):
        with self.lock:
            meta = self._meta(job_id)
            directory = self.directory(job_id)
            with closing(self.database()) as con:
                scope = auditoria.scope(con, self._imported(con, job_id, meta))
                hosts = auditoria.observed_hosts(con, job_id)
                cruce = auditoria.vuln_results(con, job_id)  # solo activos en el alcance vigente
            data = inventory.build(hosts, targets.read_networks_file(directory / "rangos.txt"))
            for asset in data["activos"]:
                asset["alcance"] = scope.status(asset["ip"])
            return inventory.add_vulns(data, cruce)

    def index_csv(self, job_id):
        """El índice de capturas (indice.csv) con lo último que dio el cruce de vulnerabilidades, sin escribir nada.

        Se compone al descargar, no al capturar: el cruce va después de la captura y puede repetirse, y un servicio
        que se excluye después deja de salir (vuln_results solo da los del alcance vigente).
        """
        with self.lock:
            meta = self._meta(job_id)
            manifest = self._manifest(meta)
            if manifest is None:  # sin manifiesto legible: se sirve el archivo tal cual (o falla si no existe)
                return (self.directory(job_id) / "resultado" / "indice.csv").read_bytes()
            with closing(self.database()) as con:
                columnas = vulnerabilidades.columnas_tcp(auditoria.vuln_results(con, job_id))
        return report.index_bytes(manifest, columnas)

    def audits(self):
        with self.lock, closing(self.database()) as con:
            return [_con_bloqueos(a) for a in auditoria.audits(con)]

    def paquete_ia(self, audit_id):
        """Lo recogido de los servicios en alcance de una ficha, para priorizar con IA (solo lee la base y los Nmap guardados)."""
        with self.lock, closing(self.database()) as con:
            if not auditoria.audit_exists(con, audit_id):
                raise FileNotFoundError("Ficha no encontrada")
            return auditoria.paquete_ia(con, audit_id, self.root)

    def create_audit(self, payload):
        if not isinstance(payload, dict):
            raise ValueError("Carga inválida")
        with self.lock, closing(self.database()) as con:
            audit_id = auditoria.create_audit(con, payload.get("nombre"), payload.get("incluir", ""), payload.get("excluir", ""))
            return _con_bloqueos(next(a for a in auditoria.audits(con) if a["id"] == audit_id))

    def set_audit_socks(self, audit_id, payload):
        """Activa, desactiva o cambia la salida SOCKS de la ficha. Vale para lo que se lance desde ahora."""
        if not isinstance(payload, dict):
            raise ValueError("Carga inválida")
        with self.lock:
            with closing(self.database()) as con:
                auditoria.set_socks(con, audit_id, payload.get("direccion"), payload.get("activo"))
                owners = auditoria.audits_by_execution(con)
                saved = _con_bloqueos(next(a for a in auditoria.audits(con) if a["id"] == audit_id))
            self.scope_changes += 1   # lo que vigila el alcance en vivo (Nmap, DNS, favicon) relee también la salida
            # La salida se lee al lanzar el motor: lo que espera en cola toma la nueva, lo que ya corre no.
            running = [meta["nombre"] for job_id, meta in self.jobs.items()
                       if owners.get(job_id) == audit_id and meta["estado"] in ("en_curso", "deteniendo")]
        if running:
            saved["aviso"] = ("Las capturas en marcha (" + ", ".join(running) + ") siguen con la salida con la que "
                              "empezaron; el cambio vale para las siguientes.")
        return saved

    def socks_status(self, audit_id):
        """Estado de la salida SOCKS: desactivada, conectada o sin_conexion. Solo saluda a la puerta: no pide destino."""
        with self.lock, closing(self.database()) as con:
            direccion, activo = auditoria.socks(con, audit_id)
        return {"activo": activo, "direccion": direccion, "estado": _socks_saludo(direccion) if activo else "desactivada"}

    def socks_probe(self, payload):
        """«Probar» del diálogo: saluda a una puerta escrita, sin guardarla. No pide destino ni toca la ficha."""
        if not isinstance(payload, dict):
            raise ValueError("Carga inválida")
        texto = socks.texto(socks.direccion(payload.get("direccion")))   # ValueError (400) si no es de este equipo
        return {"direccion": texto, "estado": _socks_saludo(texto)}

    def update_audit(self, audit_id, payload):
        if not isinstance(payload, dict):
            raise ValueError("Carga inválida")
        with self.lock:
            with closing(self.database()) as con:
                auditoria.update_audit(con, audit_id, payload.get("nombre"), payload.get("incluir", ""), payload.get("excluir", ""))
                owners = auditoria.audits_by_execution(con)
                scope = auditoria.scope(con, audit_id)
            self.scope_changes += 1
            mine = [(job_id, meta) for job_id, meta in self.jobs.items() if owners.get(job_id) == audit_id]
            # Primero lo lanzado, que es lo que conecta, y cada captura por separado: conserva su plan,
            # pero su motor relee el alcance vivo antes de cada pasada y no contacta lo que salga. Que una
            # no se pueda avisar, o que falle una ejecución preparada, no deja a las demás con el alcance viejo.
            unwarned = [meta["nombre"] for job_id, meta in mine
                        if meta["estado"] in ACTIVE and not self._live_scope(job_id, scope)]
            # Lo preparado toma el alcance nuevo: se recalcula si ya se abrió; si no, se calculará
            # al abrirlo y basta con su alcance en disco (inventory).
            for job_id, meta in mine:
                if meta["estado"] != "preparada":
                    continue
                try:
                    if meta["grupos"] is None:
                        write_scope_files(self.directory(job_id), scope)
                    else:
                        self._replan(job_id)
                except Exception as exc:
                    # No conecta con nadie y al lanzarla se vuelve a planificar (start): basta con
                    # avisar y que su plan se recalcule al abrirla.
                    print(f"Error del portal: no se pudo recalcular {job_id} con el alcance nuevo: {exc}", file=sys.stderr)
                    meta["grupos"] = None
            with closing(self.database()) as con:
                saved = _con_bloqueos(next(a for a in auditoria.audits(con) if a["id"] == audit_id))
            if unwarned:
                # La ficha está guardada: es un aviso junto a ella, no un error (como en delete()).
                saved["aviso"] = ("El alcance se guardó, pero no se pudo pasar a las capturas en marcha: "
                                  + ", ".join(unwarned) + ". Se les ha retirado el alcance anterior para que no "
                                  "contacten con nadie (detalle en la terminal del portal). Vuelve a guardar la "
                                  "ficha para que sigan; si se repite, detén esas capturas.")
            return saved

    def _live_scope(self, job_id, scope):
        """Deja al motor de una captura lanzada el alcance vigente; devuelve si lo consiguió.

        Si no se puede escribir, el alcance anterior ya no vale y se borra: sin un alcance legible, el
        motor y su proxy no contactan con nadie (docs/CONTRATOS.md 0.3, regla 2). Si tampoco se puede
        borrar, se pide al motor que pare.
        """
        directory = self.directory(job_id)
        try:
            write_live_scope(directory, scope)
            return True
        except Exception as exc:
            print(f"Error del portal: no se pudo escribir el alcance vigente de {job_id}: {exc}", file=sys.stderr)
        # En Windows no se puede borrar un fichero mientras el motor o su proxy lo leen; son lecturas
        # breves, así que se insiste durante un segundo, como al sustituirlo (report.replace).
        for attempt in range(20):
            try:
                (directory / LIVE_SCOPE).unlink(missing_ok=True)
                return False
            except PermissionError as exc:
                failure = exc
                time.sleep(0.05)
            except OSError as exc:
                failure = exc
                break
        print(f"Error del portal: tampoco se pudo retirar el alcance anterior de {job_id}: {failure}", file=sys.stderr)
        self._request_stop(job_id)
        return False

    def _manifest(self, meta):
        path = self.directory(meta["id"]) / "resultado" / report.MANIFEST
        try:
            return report.load_manifest(path.parent)
        except (OSError, ValueError, KeyError, TypeError):
            return None

    def _owners(self, job_ids):
        with closing(self.database()) as con:
            owners = auditoria.audits_by_execution(con)
            # Las ejecuciones que aún no están en la base se importarán a «Importadas».
            if any(job_id not in owners for job_id in job_ids):
                default = auditoria.default_audit(con)
                owners = {job_id: owners.get(job_id, default) for job_id in job_ids}
        return owners

    def list(self):
        """Lo que pinta el historial; los planes y los manifiestos solo hacen falta al abrir una ejecución."""
        with self.lock:
            rows = [{key: meta[key] for key in ("id", "nombre", "fecha", "estado")} for meta in self.jobs.values()]
        owners = self._owners([row["id"] for row in rows])
        return [row | {"auditoria": owners[row["id"]]} for row in sorted(rows, key=lambda r: r["fecha"], reverse=True)]

    def detail(self, job_id):
        with self.lock:
            meta = self._meta(job_id)
            draft = None
            if meta["grupos"] is None:
                draft = {key: meta[key] for key in ("id", "opciones", "estado", "error", "grupos")}
                changes = self.scope_changes
        if draft is not None:
            self._ensure_plan(draft)  # sin el bloqueo: en una ejecución grande tarda, y el portal sigue atendiendo
        with self.lock:
            meta = self._meta(job_id)
            if draft is not None and meta["grupos"] is None and changes == self.scope_changes:
                meta.update(draft)
            self._ensure_plan(meta)  # si el alcance cambió mientras tanto, se calcula aquí con el nuevo
            # Los planes se sustituyen y nunca se modifican en sitio: basta con copiar el primer nivel.
            meta = dict(meta)
        manifest = self._manifest(meta)
        groups = manifest["grupos"] if manifest else meta["grupos"]
        root = self.directory(job_id) / "resultado"
        done = sum(len(g["objetivos"]) for g in groups if g["estado"] in ("completo", "parcial", "error", "interrumpido"))
        response = {k: meta[k] for k in ("id", "nombre", "fecha", "estado", "total", "subredes", "error")} | {
            "capturas": sum(g.get("capturas", 0) for g in groups),
            "sin_captura": sum(g.get("sin_captura", 0) for g in groups),
            "procesadas": done,
        }
        response.update(archivos=meta["archivos"], opciones=meta["opciones"], grupos=[],
                        csv=(root / "indice.csv").is_file(), auditoria=self._owners([job_id])[job_id],
                        fuera_alcance=meta.get("fuera_alcance"), aviso=(manifest or {}).get("aviso", ""))
        for index, group in enumerate(groups):
            rows = {r["url"]: r for r in group.get("resultados", [])}
            errors = gowitness.read_errors(report.inside(root, group["carpeta"]))
            live = {}
            if group["estado"] == "en_curso":
                try:
                    live = gowitness.read_results(report.inside(root, group["carpeta"]) / gowitness.DB_NAME)
                except (OSError, sqlite3.Error, ValueError):
                    pass
            targets = []
            for number, target in enumerate(group["objetivos"]):
                row = rows.get(target["url"], {})
                current = gowitness.find_result(live, target["url"])
                captured = bool(row.get("captura") or current)
                targets.append({
                    "ip": target["ip"], "puerto": target["port"], "url": target["url"],
                    "titulo": row.get("titulo", "") or (current or {}).get("title", ""),
                    "codigo": row.get("codigo_http", "") or (current or {}).get("response_code", ""),
                    "url_final": row.get("url_final", "") or (current or {}).get("final_url", ""),
                    "estado": "capturada" if captured else row.get("estado", group["estado"] if group["estado"] == "en_curso" else "pendiente"),
                    "error": "" if captured else gowitness.find_error(errors, target["url"]) or row.get("error", ""),
                    "imagen": f"/api/jobs/{job_id}/image/{index}/{number}" if captured else "",
                    # Contestó con un error HTTP y sin página: sin imagen, pero no es una incidencia (report.collect_group).
                    "sin_pagina": not captured and bool(row.get("sin_pagina")),
                    "bloqueos": row.get("bloqueos") or [],
                })
            response["grupos"].append({
                "rango": group["rango"], "subred": group["subred"], "estado": group["estado"],
                "capturas": sum(bool(t["imagen"]) for t in targets), "objetivos": targets, "error": group.get("error", ""),
                "bloqueos_sin_pagina": group.get("bloqueos_sin_pagina") or [],
            })
        response["capturas"] = sum(g["capturas"] for g in response["grupos"])
        with closing(self.database()) as con:
            response["analisis"] = auditoria.analysis_status(con, job_id)
            response["prioridades"] = auditoria.priorities(con, job_id)
            response["credenciales"] = auditoria.credential_status(con, job_id)
            response["credenciales_resultados"] = auditoria.credential_results(con, job_id)
            response["version"] = auditoria.version_status(con, job_id)
            response["versiones"] = auditoria.version_readings(con, job_id)
            response["vuln"] = auditoria.vuln_status(con, job_id)
            # En orden determinista (vulnerabilidades.orden) y con la prioridad de cada servicio.
            response["vulnerabilidades"] = vulnerabilidades.ordenar_servicios(auditoria.vuln_results(con, job_id))
        with self.lock:
            progress = self.analysis_progress.get(job_id)
            progreso_c = self.credential_progress.get(job_id)
            progreso_v = self.version_progress.get(job_id)
            progreso_vuln = self.vuln_progress.get(job_id)
        if progress and response["analisis"] and response["analisis"]["estado"] in ACTIVE:
            response["analisis"]["progreso"] = progress
        if progreso_c and response["credenciales"] and response["credenciales"]["estado"] in ACTIVE:
            response["credenciales"]["progreso"] = progreso_c
        if progreso_v and response["version"] and response["version"]["estado"] in ACTIVE:
            response["version"]["progreso"] = progreso_v
        if progreso_vuln and response["vuln"] and response["vuln"]["estado"] in ACTIVE:
            response["vuln"]["progreso"] = progreso_vuln
        return response

    def start(self, job_id):
        binary = gowitness.find_gowitness(self.binary_option)
        chrome = gowitness.find_chrome(self.chrome_option)
        with self.lock:
            meta = self._meta(job_id)
            if self.closing or meta["estado"] != "preparada":
                raise Conflict("Este trabajo ya está iniciado o finalizado")
            # El alcance puede haber cambiado desde que se preparó.
            self._replan(job_id)
            if meta["total"] == 0:
                raise Conflict("No hay objetivos web en el alcance de la ficha. Revisa sus rangos.")
            # La captura existe en la base antes de encolarse: sin registro no se conecta.
            with closing(self.database()) as con:
                auditoria.start_capture(con, job_id, meta["opciones"], meta["grupos"])
            meta.update(estado="en_cola", error="")
            self.pending.put(("captura", (job_id, binary, chrome)))
        return self.detail(job_id)

    def _ia_guardado(self) -> tuple[str, str, str]:
        """El ajuste de IA que vale ahora: (URL, modelo, host aceptado). Lo guardado manda sobre --ia-url y --modelo."""
        with closing(self.database()) as con:
            return (auditoria.get_config(con, "ia_url", "") or self.url_option,
                    auditoria.get_config(con, "ia_modelo", "") or self.model_option,
                    auditoria.get_config(con, "ia_acepta", "") or "")

    def ia_config(self) -> dict:
        """El servidor y el modelo de IA del portal, si es externo y si el operador lo ha aceptado; sin la clave."""
        url, model, acepta = self._ia_guardado()
        error = ""
        try:
            base, externo = modelo.check_url(url, self.sin_internet)
        except ValueError as exc:  # por ejemplo, un servidor externo guardado y el portal arrancado con --sin-internet
            error = str(exc)
            try:
                base, externo = modelo.check_url(url)
            except ValueError:
                base, externo = url, True
        host = modelo.host_de(base)
        return {"url": base, "modelo": model, "host": host, "externo": externo,
                "aceptado": externo and modelo.aceptado_para(base, acepta), "clave_definida": bool(modelo.clave_ia()),
                "error": error, "aviso": IA_AVISO.format(host=host) if externo else ""}

    def set_ia_config(self, payload) -> dict:
        """Guarda el servidor y el modelo de IA y, si es externo, la aceptación de ese servidor.

        Cambiar de servidor anula la aceptación: hay que dar el sí otra vez al nuevo. Un servidor externo no se
        guarda con --sin-internet.
        """
        if not isinstance(payload, dict):
            raise ValueError("Se esperaba un objeto")
        url, model, acepta = self._ia_guardado()
        base, externo = modelo.check_url(payload["url"] if "url" in payload else url, self.sin_internet)
        model = modelo.check_model(payload["modelo"] if "modelo" in payload else model, externo)
        host = modelo.host_de(base)
        if not modelo.aceptado_para(base, acepta):
            acepta = ""
        if externo and payload.get("acepta") is True:
            acepta = host
        elif payload.get("acepta") is False:
            acepta = ""
        with closing(self.database()) as con:
            auditoria.set_config(con, "ia_url", base)
            auditoria.set_config(con, "ia_modelo", model)
            auditoria.set_config(con, "ia_acepta", acepta)
        return self.ia_config()

    def _ia_listo(self) -> tuple[str, str, bool]:
        """(URL, modelo, externo) del ajuste si se puede preguntar ya; si no, ValueError que dice qué falta."""
        url, model, acepta = self._ia_guardado()
        base, externo = modelo.check_destino(url, acepta, self.sin_internet)
        return base, modelo.check_model(model, externo), externo

    def _preguntar(self, prompt, schema, model):
        """Una pregunta al servidor de IA del ajuste. Se relee el ajuste en cada una: cambiar de servidor o
        quitar la aceptación a mitad de un análisis corta el envío de la pregunta siguiente."""
        url, _, acepta = self._ia_guardado()
        return modelo.generate(prompt, model, url, schema=schema, aceptado=acepta, sin_internet=self.sin_internet)

    def _generator(self, engine, model, schema):
        """El generate(prompt) -> texto del motor elegido: el servidor de IA del ajuste o la API de Claude."""
        if engine == "claude":
            return lambda prompt: modelo.generate_claude(prompt, model, schema=schema, sin_internet=self.sin_internet)
        return lambda prompt: self._preguntar(prompt, schema, model)

    def models(self):
        """Modelos que ofrece el servidor de IA del ajuste; si no responde o no está aceptado, por qué."""
        url, _, acepta = self._ia_guardado()
        try:
            found, error = modelo.list_models(url, aceptado=acepta, sin_internet=self.sin_internet), ""
        except ValueError as exc:
            found, error = [], str(exc)
        return {"modelos": found, "error": error}

    def analyze(self, job_id):
        """Encola el análisis con IA de los hosts en alcance de una ejecución; solo lee la base.

        Usa el servidor y el modelo del ajuste de IA del portal (ia_config); si no se puede preguntar
        (servidor externo sin aceptar, por ejemplo), falla antes de encolar.
        """
        base, model, externo = self._ia_listo()
        with self.lock:
            meta = self._meta(job_id)
            if self.closing or meta["estado"] in ACTIVE:
                raise Conflict("Espera a que termine la captura antes de analizar con IA.")
            with closing(self.database()) as con:
                status = auditoria.analysis_status(con, job_id)
                if status and status["estado"] in ACTIVE:
                    raise Conflict("Ya hay un análisis de esta ejecución en marcha.")
                analysis_id = auditoria.start_analysis(con, job_id, {"modelo": model, "servidor": base, "externo": externo})
            self.pending.put(("analisis", (job_id, analysis_id, model)))
        return self.detail(job_id)

    def stop_analysis(self, job_id):
        """Cancela un análisis en cola, o pide que el que está en curso pare tras el host actual."""
        with self.lock:
            self._meta(job_id)
            with closing(self.database()) as con:
                if auditoria.stop_analysis(con, job_id) is None:
                    raise Conflict("Esta ejecución no tiene un análisis en marcha.")
        return self.detail(job_id)

    def _run_analysis(self, job_id, analysis_id, model):
        """Nunca tumba el hilo de la cola: si falla la base, cierra el análisis en error si puede."""
        try:
            self._analyse(job_id, analysis_id, model)
        except Exception as exc:
            print(f"Error del portal: no se pudo completar el análisis de {job_id}: {exc}", file=sys.stderr)
            try:
                with closing(self.database()) as con:
                    auditoria.set_state(con, analysis_id, "error",
                                        "No se pudo completar el análisis. Consulta la terminal del portal.")
            except Exception as again:
                # Al reabrir el portal, el análisis que quedó en cola o en curso se marca como interrumpido.
                print(f"Error del portal: no se pudo cerrar el análisis de {job_id}: {again}", file=sys.stderr)

    def _analyse(self, job_id, analysis_id, model):
        # Sin el bloqueo del portal: solo lee lo que la importación observó y el alcance vigente.
        with closing(self.database()) as con:
            if not auditoria.begin_analysis(con, analysis_id):
                return  # se canceló mientras esperaba en la cola, o otro lo sustituyó
            current = auditoria.scope(con, auditoria.audit_of(con, job_id))
            observed = auditoria.observed_hosts(con, job_id)
            cruce = auditoria.vuln_results(con, job_id)  # lo ya cruzado, si se hizo
            webs = auditoria.web_por_servicio(con, job_id)  # lo que vio la captura (cabeceras, HTML…), si se hizo

        generate = self._generator("openai", model, prioridad.ESQUEMA)

        def stopping():
            # Antes de cada host: se cierra el portal, el usuario pidió parar (stop_analysis)
            # o borró la ejecución, y con ella el análisis: no queda nada que preguntar.
            if self.closing:
                return True
            with closing(self.database()) as con:
                status = auditoria.analysis_status(con, job_id)
            return status is None or status["estado"] == "deteniendo"

        def progress(done, total):
            with self.lock:
                self.analysis_progress[job_id] = {"hechos": done, "total": total}

        try:
            # Solo lo que está en alcance (el siguiente paso sugerido no debe proponerse fuera de él)
            # y tiene algún puerto abierto: sin servicios, el modelo no tiene nada que valorar. Como en el
            # inventario, cada servicio lleva lo que ya se sabe de sus vulnerabilidades (si hubo cruce).
            hosts = [a for a in inventory.add_vulns(inventory.build(observed, []), cruce)["activos"]
                     if a["servicios"] and current.status(a["ip"]) == current.IN]
            for host in hosts:
                for svc in host["servicios"]:
                    if web := webs.get((host["ip"], svc["protocolo"], svc["puerto"])):
                        svc["web"] = web
            rows = prioridad.analizar(hosts, generate, parar=stopping, avance=progress)
            state, error = "completa", ""
        except prioridad.Interrumpido:
            state = "interrumpida"
            error = "El portal se cerró antes de terminar el análisis." if self.closing else "Detenido desde el portal antes de terminar."
        except Exception as exc:
            print(f"Error del portal: no se pudo analizar {job_id} con IA: {exc}", file=sys.stderr)
            state = "error"
            error = str(exc) if isinstance(exc, ValueError) else "No se pudo completar el análisis. Consulta la terminal del portal."
        finally:
            with self.lock:
                self.analysis_progress.pop(job_id, None)
        # Solo un análisis completo sustituye al anterior: si este falla, se sigue viendo el último bueno.
        with closing(self.database()) as con:
            if state == "completa":
                auditoria.finish_analysis(con, analysis_id, rows)
            else:
                auditoria.set_state(con, analysis_id, state, error)

    def version_config(self) -> dict:
        """El ajuste de la detección de versión: si está activa y con qué motor, `openai` (el servidor de IA del
        ajuste, con su modelo) o `claude`, y el aviso si los datos salen del equipo."""
        with closing(self.database()) as con:
            enabled = auditoria.get_config(con, "version_enabled", "0") == "1"
            engine = auditoria.get_config(con, "version_engine", "openai")
            model = auditoria.get_config(con, "version_model", "")
        engine = "claude" if engine == "claude" else "openai"  # lo guardado que no sea claude («ollama», antes) es openai
        cfg = {"enabled": enabled, "engine": engine}
        if engine == "claude":
            cfg.update(model=model or modelo.CLAUDE_DEFAULT, aviso=VERSION_AVISO, servidor=modelo.CLAUDE_URL, externo=True)
        else:
            ia = self.ia_config()
            cfg.update(model=ia["modelo"], aviso=ia["aviso"], servidor=ia["url"], externo=ia["externo"])
        return cfg

    def set_version_config(self, payload) -> dict:
        """Guarda el ajuste de la detección. Apagada de serie; la activa el operador a conciencia."""
        if not isinstance(payload, dict):
            raise ValueError("Se esperaba un objeto")
        engine = _motor_version(payload.get("engine", "openai"))
        with closing(self.database()) as con:
            auditoria.set_config(con, "version_enabled", "1" if payload.get("enabled") else "0")
            auditoria.set_config(con, "version_engine", engine)
            # El modelo del motor `openai` es el del ajuste de IA; solo el de Claude se guarda aquí.
            auditoria.set_config(con, "version_model", str(payload.get("model", "") or "") if engine == "claude" else "")
        return self.version_config()

    def _maybe_queue_version(self, job_id):
        """Tras una captura, si la detección está activada y hay servicios capturados, la encola por detrás."""
        cfg = self.version_config()
        if not cfg["enabled"]:
            return
        with closing(self.database()) as con:
            capture_id = auditoria.capture_of(con, job_id)
            if not capture_id or not auditoria.captured_services(con, capture_id):
                return
            version_id = auditoria.start_version(con, job_id, {key: cfg[key] for key in ("engine", "model", "servidor", "externo")})
        self.pending.put(("version", (job_id, version_id, cfg["engine"], cfg["model"])))

    def _run_version(self, job_id, version_id, engine, model):
        """Nunca tumba el hilo de la cola: si falla, cierra la detección en error si puede."""
        try:
            self._detect(job_id, version_id, engine, model)
        except Exception as exc:
            print(f"Error del portal: no se pudo completar la detección de versión de {job_id}: {exc}", file=sys.stderr)
            try:
                with closing(self.database()) as con:
                    auditoria.set_state(con, version_id, "error",
                                        "No se pudo completar la detección. Consulta la terminal del portal.")
            except Exception as again:
                print(f"Error del portal: no se pudo cerrar la detección de {job_id}: {again}", file=sys.stderr)

    def _with_favicon(self, vivo, item, catalogo):
        """Añade datos['favicon'] si el servicio sigue en alcance en vivo y el favicon se identifica.

        `vivo` es un _AlcanceVivo de la ficha: el alcance se recomprueba EN VIVO justo antes de
        conectar (relee la base solo si cambió): una exclusión a mitad de la detección gana y ese
        servicio no se toca. Un fallo de red, de alcance o del catálogo no detiene la detección: se
        sigue con el resto de datos (TLS, HTML, cabeceras) tal cual los dejó la captura.
        """
        datos = dict(item["datos"])
        try:
            base_url = datos.get("final_url") or item["url"]
            ip = urlsplit(base_url).hostname
            if ip and vivo.status(ip) == targets.Scope.IN:
                objetivo = favicones.url_favicon(base_url, datos.get("html", ""))
                if objetivo is not None:
                    contenido = favicones.descargar(objetivo)
                    if contenido is not None:
                        entrada = favicones.identificar(contenido, catalogo)
                        if entrada is not None:
                            datos["favicon"] = entrada
        except (OSError, sqlite3.Error, ValueError) as exc:
            print(f"Error del portal: no se pudo traer el favicon de {item['url']}: {exc}", file=sys.stderr)
        return {**item, "datos": datos}

    def _detect(self, job_id, version_id, engine, model):
        # Lee lo que la captura ya guardó en disco y conecta solo para traer el favicon del propio
        # objetivo, en alcance (recomprobado en vivo; ver _with_favicon).
        with closing(self.database()) as con:
            if not auditoria.begin_version(con, version_id):
                return  # se canceló en la cola, o otra la sustituyó
            capture_id = auditoria.capture_of(con, job_id)
            servicios = auditoria.captured_services(con, capture_id) if capture_id else []
            audit_id = auditoria.audit_of(con, job_id)
        root = self.directory(job_id) / "resultado"
        datos = {}
        for base in root.rglob(gowitness.DB_NAME):
            try:
                datos.update(gowitness.read_fingerprint(base))
            except (OSError, sqlite3.Error, ValueError):
                continue
        items = [{"servicio_id": s["servicio_id"], "url": s["url"], "datos": found}
                 for s in servicios if (found := gowitness.find_result(datos, s["url"]))]
        catalogo_favicones = favicones.cargar()
        vivo = _AlcanceVivo(self, audit_id)
        # Con la salida por túnel no se trae el favicon (ver _AlcanceVivo); tampoco el de una captura que salió
        # por el túnel, aunque se haya desactivado después. El resto de la detección sigue.
        if not _capturada_por_tunel(root):
            items = [self._with_favicon(vivo, item, catalogo_favicones) for item in items]

        generate = self._generator(engine, model, fingerprint.ESQUEMA)

        def stopping():
            if self.closing:
                return True
            with closing(self.database()) as con:
                status = auditoria.version_status(con, job_id)
            return status is None or status["estado"] == "deteniendo"

        def progress(done, total):
            with self.lock:
                self.version_progress[job_id] = {"hechos": done, "total": total}

        try:
            filas = fingerprint.detectar(items, generate, parar=stopping, avance=progress)
            state, error = "completa", ""
        except fingerprint.Interrumpido:
            state = "interrumpida"
            error = "El portal se cerró antes de terminar la detección." if self.closing else "Detenida desde el portal antes de terminar."
        except Exception as exc:
            print(f"Error del portal: no se pudo detectar la versión de {job_id} con IA: {exc}", file=sys.stderr)
            state = "error"
            error = str(exc) if isinstance(exc, ValueError) else "No se pudo completar la detección. Consulta la terminal del portal."
        finally:
            with self.lock:
                self.version_progress.pop(job_id, None)
        # Solo una detección completa sustituye a la anterior: si esta falla, se sigue viendo la última buena.
        with closing(self.database()) as con:
            if state == "completa":
                auditoria.finish_version(con, version_id, filas)
            else:
                auditoria.set_state(con, version_id, state, error)

    def actualizar_nvd(self):
        """Pone al día la base local de CVE (feeds de la NVD) y los ficheros de exploits (CISA KEV y Exploit-DB).

        Cada una se salta si se bajó hace menos de exploits.VIGENCIA_FUENTES y las dos respetan `sin_internet`. Un fallo
        no se propaga: el cruce sigue con lo que haya (la NVD incompleta se marca «sin datos»; sin KEV ni Exploit-DB no
        hay nivel «confirmado»).
        """
        with self.nvd_lock:
            try:
                with closing(self.database()) as con:
                    if not cve.base_reciente(con, datetime.now(timezone.utc), exploits.VIGENCIA_FUENTES):
                        cve.actualizar_base(con, self.root / CARPETA_VULNS / "nvd", self.sin_internet,
                                            log=lambda texto: print(texto, flush=True))
            except Exception as exc:
                print(f"Error del portal: no se pudo actualizar la base de la NVD: {exc}", file=sys.stderr)
            try:
                exploits.actualizar_fuentes(self.root / CARPETA_VULNS, self.sin_internet, log=lambda texto: print(texto, flush=True))
            except Exception as exc:
                print(f"Error del portal: no se pudieron actualizar las fuentes de exploits: {exc}", file=sys.stderr)

    def actualizar_nvd_en_segundo_plano(self):
        """Lanza actualizar_nvd en un hilo aparte al arrancar el portal; con `sin_internet` ni se intenta (None)."""
        if self.sin_internet:
            return None
        hilo = threading.Thread(target=self.actualizar_nvd, name="keres-nvd", daemon=True)
        hilo.start()
        return hilo

    def cross_vulns(self, job_id, payload=None):
        """Encola el cruce de vulnerabilidades de los servicios en alcance; solo lee la base al encolar."""
        with self.lock:
            meta = self._meta(job_id)
            if self.closing or meta["estado"] in ACTIVE:
                raise Conflict("Espera a que termine la captura antes de cruzar vulnerabilidades.")
            with closing(self.database()) as con:
                estado = auditoria.vuln_status(con, job_id)
                if estado and estado["estado"] in ACTIVE:
                    raise Conflict("Ya hay un cruce de vulnerabilidades de esta ejecución en marcha.")
                if not auditoria.scope(con, auditoria.audit_of(con, job_id)).include:
                    raise Conflict("Define el alcance de la ficha antes de cruzar vulnerabilidades.")
                vuln_id = auditoria.start_vuln(con, job_id, {})
            self.pending.put(("vuln", (job_id, vuln_id)))
        return self.detail(job_id)

    def stop_vulns(self, job_id):
        with self.lock:
            self._meta(job_id)
            with closing(self.database()) as con:
                if auditoria.stop_vuln(con, job_id) is None:
                    raise Conflict("Esta ejecución no tiene un cruce de vulnerabilidades en marcha.")
        return self.detail(job_id)

    def _run_vulns(self, job_id, vuln_id):
        """Nunca tumba el hilo de la cola: si falla, cierra el cruce en error si puede."""
        try:
            self._cruzar_vulns(job_id, vuln_id)
        except Exception as exc:
            print(f"Error del portal: no se pudo completar el cruce de vulnerabilidades de {job_id}: {exc}", file=sys.stderr)
            try:
                with closing(self.database()) as con:
                    auditoria.set_state(con, vuln_id, "error",
                                        "No se pudo completar el cruce. Consulta la terminal del portal.")
            except Exception as again:
                print(f"Error del portal: no se pudo cerrar el cruce de {job_id}: {again}", file=sys.stderr)

    def _cruzar_vulns(self, job_id, vuln_id):
        """Cruza cada servicio EN ALCANCE con sus CVE y exploits y lo guarda; ver vulnerabilidades.cruzar_servicio.

        El alcance se recomprueba EN VIVO (_AlcanceVivo) para cada servicio, justo antes de reunir sus CPE y de
        cruzarlos: ahí puede haber salida a internet (consulta online, PoC en GitHub), y el CPE de un host
        excluido, aunque sea a mitad del cruce, no sale. El servicio fuera de alcance no se cruza ni se guarda.
        """
        with closing(self.database()) as con:
            if not auditoria.begin_vuln(con, vuln_id):
                return  # se canceló en la cola, o otro lo sustituyó
            audit_id = auditoria.audit_of(con, job_id)
            servicios = auditoria.vuln_services(con, job_id)
        self.actualizar_nvd()  # antes de cruzar, para no usar una base vieja (no hace nada con sin_internet)
        datos = self.root / CARPETA_VULNS
        kev = exploits.cargar_kev(datos / exploits.KEV_FICHERO)
        exploitdb = exploits.cargar_exploitdb(datos / exploits.EXPLOITDB_FICHERO)
        vivo = _AlcanceVivo(self, audit_id)

        def parar():
            if self.closing:
                return True
            with closing(self.database()) as con:
                estado = auditoria.vuln_status(con, job_id)
            return estado is None or estado["estado"] == "deteniendo"

        def avance(hechos, total):
            with self.lock:
                self.vuln_progress[job_id] = {"hechos": hechos, "total": total}

        filas, respuestas = [], {}  # respuestas: lo ya cruzado por sus pares (fuente, cpe); varios servicios repiten los suyos
        memo = vulnerabilidades.Memo()  # lo ya consultado fuera en este cruce, para no repetirlo entre servicios
        state, error = "completa", ""
        try:
            avance(0, len(servicios))
            for hechos, servicio in enumerate(servicios):
                if parar():
                    state = "interrumpida"
                    error = "El portal se cerró antes de terminar el cruce." if self.closing else "Detenido desde el portal antes de terminar."
                    break
                if vivo.status(servicio["ip"]) == targets.Scope.IN:
                    pares = tuple(vulnerabilidades.cpes_del_servicio(servicio["cpe"], servicio["lecturas"]))
                    if pares not in respuestas:
                        with closing(self.database()) as con:
                            respuestas[pares] = vulnerabilidades.cruzar_servicio(
                                con, list(pares), kev, exploitdb, self.sin_internet, buscar_github=exploits.buscar_github,
                                memo=memo)
                    respuesta = respuestas[pares]
                    filas.append({"servicio_id": servicio["servicio_id"], "estado": respuesta["estado"], "vulns": respuesta["vulns"]})
                avance(hechos + 1, len(servicios))
        except Exception as exc:
            print(f"Error del portal: no se pudo cruzar vulnerabilidades en {job_id}: {exc}", file=sys.stderr)
            state = "error"
            error = str(exc) if isinstance(exc, ValueError) else "No se pudo completar el cruce. Consulta la terminal del portal."
        finally:
            with self.lock:
                self.vuln_progress.pop(job_id, None)
        # Solo un cruce completo sustituye al anterior: si este falla o se detiene, se sigue viendo el último bueno.
        with closing(self.database()) as con:
            if state == "completa":
                auditoria.finish_vuln(con, vuln_id, filas)
            else:
                auditoria.set_state(con, vuln_id, state, error)

    def test_credentials(self, job_id, payload=None):
        """Encola la prueba de credenciales por defecto de los hosts en alcance; solo lee la base al encolar."""
        with self.lock:
            meta = self._meta(job_id)
            if self.closing or meta["estado"] in ACTIVE:
                raise Conflict("Espera a que termine la captura antes de probar credenciales.")
            with closing(self.database()) as con:
                estado = auditoria.credential_status(con, job_id)
                if estado and estado["estado"] in ACTIVE:
                    raise Conflict("Ya hay una prueba de credenciales de esta ejecución en marcha.")
                audit_id = auditoria.audit_of(con, job_id)
                if bloqueo := _bloqueo_socks(con, audit_id, "credenciales"):
                    raise Conflict(bloqueo)
                if not auditoria.scope(con, audit_id).include:
                    raise Conflict("Define el alcance de la ficha antes de probar credenciales.")
                test_id = auditoria.start_credential_test(con, job_id, {})
            self.pending.put(("credenciales", (job_id, test_id)))
        return self.detail(job_id)

    def stop_credentials(self, job_id):
        with self.lock:
            self._meta(job_id)
            with closing(self.database()) as con:
                if auditoria.stop_credential_test(con, job_id) is None:
                    raise Conflict("Esta ejecución no tiene una prueba de credenciales en marcha.")
        return self.detail(job_id)

    def _run_credentials(self, job_id, test_id):
        try:
            self._test_credentials(job_id, test_id)
        except Exception as exc:
            print(f"Error del portal: no se pudo completar la prueba de credenciales de {job_id}: {exc}", file=sys.stderr)
            try:
                with closing(self.database()) as con:
                    auditoria.set_state(con, test_id, "error",
                                        "No se pudo completar la prueba. Consulta la terminal del portal.")
            except Exception as again:
                print(f"Error del portal: no se pudo cerrar la prueba de {job_id}: {again}", file=sys.stderr)

    def _test_credentials(self, job_id, test_id):
        with closing(self.database()) as con:
            if not auditoria.begin_credential_test(con, test_id):
                return  # se canceló en la cola, o otra la sustituyó
            audit_id = auditoria.audit_of(con, job_id)
            if bloqueo := _bloqueo_socks(con, audit_id, "credenciales"):
                # La salida se activó mientras esperaba: probaría desde este equipo, no por el túnel.
                auditoria.set_state(con, test_id, "error", bloqueo)
                return
            current = auditoria.scope(con, audit_id)
            observed = auditoria.observed_hosts(con, job_id)
            entradas = catalogo.entradas(con)
            lecturas = auditoria.version_readings(con, job_id)  # fingerprint afinado desde la captura

        tunel = []   # la salida por túnel se activó a mitad

        def parar():
            if self.closing or tunel:
                return True
            with closing(self.database()) as con:
                estado = auditoria.credential_status(con, job_id)
            return estado is None or estado["estado"] == "deteniendo"

        def avance(hechos, total):
            with self.lock:
                self.credential_progress[job_id] = {"hechos": hechos, "total": total}

        def probar(ip, objetivo):
            # El alcance se recomprueba EN VIVO justo antes de conectar: una exclusión a mitad gana.
            with closing(self.database()) as con:
                vigente = auditoria.scope(con, audit_id)
                if bloqueo := _bloqueo_socks(con, audit_id, "credenciales"):
                    tunel.append(bloqueo)
                    raise ValueError(bloqueo)
            if vigente.status(ip) != vigente.IN:
                raise ValueError("fuera de alcance")
            return probador.probar(ip, objetivo)

        try:
            hosts = [a for a in inventory.build(observed, [])["activos"]
                     if a["servicios"] and current.status(a["ip"]) == current.IN]
            for activo in hosts:  # añade a cada servicio lo que la detección afinó, para emparejar credenciales
                for servicio in activo["servicios"]:
                    servicio["lecturas"] = lecturas.get(f"{activo['ip']}:{servicio['puerto']}", [])
            rows = credenciales.probar_activos(hosts, entradas, probar, parar=parar, avance=avance, pausa=lambda: time.sleep(1))
            if tunel:
                raise credenciales.Interrumpido()
            state, error = "completa", ""
        except credenciales.Interrumpido:
            state = "interrumpida"
            error = "El portal se cerró antes de terminar." if self.closing else "Detenido desde el portal antes de terminar."
            if tunel:
                state, error = "error", SOCKS_BLOQUEA_CREDENCIALES
        except Exception as exc:
            print(f"Error del portal: no se pudo probar credenciales en {job_id}: {exc}", file=sys.stderr)
            state = "error"
            error = str(exc) if isinstance(exc, ValueError) else "No se pudo completar la prueba. Consulta la terminal del portal."
        finally:
            with self.lock:
                self.credential_progress.pop(job_id, None)
        with closing(self.database()) as con:
            if state == "completa":
                auditoria.finish_credential_test(con, test_id, rows)
            else:
                auditoria.set_state(con, test_id, state, error)

    def networks(self):
        """Subredes de este equipo y lo que alcanza por su VPN, para proponerlo como alcance. No conecta con nada."""
        return redes.detectar_todo()

    def add_credential(self, payload):
        """Añade una credencial de fábrica al catálogo compartido y lo recarga. Solo lee del payload."""
        if not isinstance(payload, dict):
            raise ValueError("Carga inválida")
        entrada = {"fabricante": payload.get("fabricante", ""), "producto": payload.get("producto", ""),
                   "version": payload.get("version", ""), "servicio": payload.get("servicio", ""),
                   "credenciales": payload.get("credenciales", []),
                   "fuente": payload.get("fuente", ""), "licencia": payload.get("licencia", "")}
        if isinstance(payload.get("receta"), dict):
            entrada["receta"] = payload["receta"]
        catalogo.agregar(self.catalogo_ruta, entrada)  # valida; ValueError -> 400
        with closing(self.database()) as con:
            catalogo.cargar(con, self.catalogo_ruta)
        return {"anadida": True}

    def _scan_targets(self, rangos, scope):
        """Redes IPv4 que escaneará el trabajo: los rangos pedidos (⊆ incluir de la ficha) o todo el alcance."""
        incluir = [net for net in scope.include if net.version == 4]
        if not rangos:
            return list(incluir)
        redes = []
        for texto in rangos:
            try:
                red = ipaddress.ip_network(texto, strict=False)
            except ValueError as exc:
                raise ValueError(f"Rango inválido: {texto}") from exc
            if red.version != 4:
                raise ValueError("Solo se escanean rangos IPv4")
            if not any(red.subnet_of(net) for net in incluir):
                raise ValueError(f"El rango {red} no está dentro del alcance de la ficha")
            redes.append(red)
        return redes

    def _tope_ips(self, objetivos):
        """Rechaza una selección con más direcciones de las que un escaneo admite de una vez."""
        if sum(red.num_addresses for red in objetivos) > descubrimiento.MAX_ADDRESSES:
            tope = f"{descubrimiento.MAX_ADDRESSES:,}".replace(",", ".")
            raise ValueError(f"Demasiadas direcciones para un escaneo (máximo {tope}). Acota los rangos.")

    def _scan_detail(self, scan_id):
        """La ficha del escaneo (estado, error y la importación que haya producido)."""
        with closing(self.database()) as con:
            estado = auditoria.scan_status(con, scan_id)
            audit_id = auditoria.audit_of(con, scan_id)
        if estado is None:
            raise FileNotFoundError("Escaneo no encontrado")
        return {"id": scan_id, "auditoria": audit_id, "estado": estado["estado"],
                "error": estado["error"], "importacion": estado["importacion"]}

    def scan(self, audit_id, payload):
        """Encola un escaneo Nmap de la ficha; valida la carga y que haya Nmap y alcance antes de nada."""
        if not isinstance(payload, dict):
            raise ValueError("Carga inválida")
        presets = payload.get("presets")
        if not isinstance(presets, list) or not presets or any(p not in escaneo.PRESETS for p in presets):
            raise ValueError("Elige al menos un perfil de escaneo válido")
        capturar = payload.get("capturar", False)
        if not isinstance(capturar, bool):
            raise ValueError("capturar: valor inválido")
        rangos = payload.get("rangos", [])
        if not isinstance(rangos, list):
            raise ValueError("Rangos inválidos")
        nombre = text_field(payload.get("nombre", ""), "Nombre del escaneo", 120).strip()
        # Las opciones de la captura que sigue al escaneo (las mismas que al importar); se validan ya, no al terminar.
        captura = options_from(payload.get("captura", {}))
        with self.lock:
            if self.closing:
                raise Conflict("El portal se está cerrando")
            with closing(self.database()) as con:
                if not auditoria.audit_exists(con, audit_id):
                    raise ValueError("Elige una ficha de cliente existente")
                if bloqueo := _bloqueo_socks(con, audit_id, "nmap"):
                    raise Conflict(bloqueo)
                scope = auditoria.scope(con, audit_id)
            if not scope.include:
                raise Conflict("Define el alcance de la ficha antes de escanear.")
            objetivos = self._scan_targets(rangos, scope)  # valida que los rangos estén dentro del alcance
            if not objetivos:
                raise Conflict("La ficha no tiene alcance IPv4 que escanear.")
            self._tope_ips(objetivos)
            try:
                escaneo.find_nmap(self.nmap_option)
            except ValueError as exc:
                raise Conflict(str(exc)) from exc
            options = {"rangos": [str(red) for red in objetivos], "presets": presets, "capturar": capturar, "captura": captura}
            with closing(self.database()) as con:
                scan_id = auditoria.start_scan(con, audit_id, options, nombre=nombre)
            self.pending.put(("escaneo", (scan_id, audit_id)))
        return self._scan_detail(scan_id)

    def stop_scan(self, scan_id):
        with self.lock:
            with closing(self.database()) as con:
                if auditoria.stop_scan(con, scan_id) is None:
                    raise Conflict("Este escaneo no está en marcha.")
        return self._scan_detail(scan_id)

    def scans(self, audit_id):
        """Los escaneos de la ficha (en curso y terminados, el último primero) y si hay Nmap con el que lanzar otro."""
        with self.lock, closing(self.database()) as con:
            if not auditoria.audit_exists(con, audit_id):
                raise ValueError("Elige una ficha de cliente existente")
            filas = auditoria.scans(con, audit_id)
        for fila in filas:
            progreso = self.scan_progress.get(fila["id"])
            if progreso and fila["estado"] in ACTIVE:
                fila["progreso"] = dict(progreso)
        try:
            nmap = {"ok": True, "ruta": escaneo.find_nmap(self.nmap_option)}
        except ValueError as exc:
            nmap = {"ok": False, "error": str(exc)}
        return {"escaneos": filas, "nmap": nmap}

    def scan_xml(self, scan_id):
        """El Nmap XML que importó el escaneo, para descargarlo: (bytes, nombre de fichero, tipo).

        Son las copias que guardó su importación (lo que de verdad entró en la ficha): un fichero suelto si es uno
        solo, un .zip si hubo varios trozos o perfiles. Sin importación (o ya borrada), FileNotFoundError."""
        with self.lock, closing(self.database()) as con:
            fila = con.execute("SELECT nombre, opciones FROM ejecucion WHERE id = ? AND tipo = 'escaneo'",
                               (scan_id,)).fetchone()
        import_id = json.loads(fila["opciones"]).get("importacion") if fila else None
        entradas = sorted((self.directory(import_id) / "entradas").glob("nmap-*.txt")) if import_id else []
        if not entradas:
            raise FileNotFoundError("Este escaneo no tiene un Nmap importado que descargar")
        base = re.sub(r"[^A-Za-z0-9._-]+", "-", fila["nombre"] or "").strip("-.")[:80] or "escaneo"
        if len(entradas) == 1:
            return entradas[0].read_bytes(), base + ".xml", "application/xml"
        paquete = io.BytesIO()
        with zipfile.ZipFile(paquete, "w", zipfile.ZIP_DEFLATED) as zipf:
            for ruta in entradas:
                zipf.writestr(ruta.stem + ".xml", ruta.read_bytes())
        return paquete.getvalue(), base + ".zip", "application/zip"

    def scan_summary(self, audit_id, rangos, presets):
        """Lo que se va a lanzar con esa elección (IP en alcance, trozos, tiempo, aviso); no se conecta con nada."""
        if not isinstance(rangos, list) or not isinstance(presets, list):
            raise ValueError("Carga inválida")
        if any(p not in escaneo.PRESETS for p in presets):
            raise ValueError("Perfil de escaneo desconocido")
        with self.lock, closing(self.database()) as con:
            if not auditoria.audit_exists(con, audit_id):
                raise ValueError("Elige una ficha de cliente existente")
            scope = auditoria.scope(con, audit_id)
        objetivos = self._scan_targets(rangos, scope)
        self._tope_ips(objetivos)
        trozos = escaneo.trocear([str(red) for red in objetivos])
        ips = sum(len(escaneo.objetivos_del_trozo(trozo, scope)[0]) for trozo in trozos)
        lentos = [escaneo.PRESETS[p]["etiqueta"] for p in presets if p in escaneo.PRESETS_LENTOS]
        aviso = ""
        if lentos and ips > escaneo.AVISO_IPS:
            aviso = (f"{' y '.join(lentos)} con más de {escaneo.AVISO_IPS:,} direcciones".replace(",", ".")
                     + " puede tardar horas o días y generar mucho tráfico. Valora acotar los rangos.")
        return {"ips": ips, "trozos": len(trozos), "pasadas": len(trozos) * len(presets),
                "estimacion": escaneo.estimar(presets, ips) if presets else "", "aviso": aviso}

    def _run_scan(self, scan_id, audit_id):
        try:
            self._scan(scan_id, audit_id)
        except Exception as exc:
            print(f"Error del portal: no se pudo completar el escaneo {scan_id}: {exc}", file=sys.stderr)
            try:
                with closing(self.database()) as con:
                    auditoria.set_state(con, scan_id, "error",
                                        "No se pudo completar el escaneo. Consulta la terminal del portal.")
            except Exception as again:
                print(f"Error del portal: no se pudo cerrar el escaneo {scan_id}: {again}", file=sys.stderr)
        finally:
            self.scan_progress.pop(scan_id, None)

    def _scan(self, scan_id, audit_id):
        """Recorre presets × trozos releyendo el alcance vivo antes de cada trozo, importa lo escaneado y, si
        se pidió, encola su captura. Solo llegan a Nmap las IP en alcance, comprobado justo antes de conectar."""
        with closing(self.database()) as con:
            if self.closing:
                # El portal se cierra y este escaneo sigue en la cola: no se lanza Nmap.
                auditoria.interrupt_scan(con, scan_id, "El portal se cerró antes de empezar el escaneo.")
                return
            if not auditoria.begin_scan(con, scan_id):
                return  # se canceló en la cola
            if bloqueo := _bloqueo_socks(con, audit_id, "nmap"):
                # La salida se activó mientras esperaba: Nmap saldría desde este equipo, no por el túnel.
                auditoria.set_state(con, scan_id, "error", bloqueo)
                return
            fila = con.execute("SELECT opciones FROM ejecucion WHERE id = ?", (scan_id,)).fetchone()
        opciones = json.loads(fila["opciones"])
        rangos, presets, capturar = opciones["rangos"], opciones["presets"], opciones["capturar"]
        nmap = escaneo.find_nmap(self.nmap_option)
        version = escaneo.nmap_version(nmap)
        scan_dir = self.directory(scan_id)
        scan_dir.mkdir(parents=True, exist_ok=True)
        trozos = escaneo.trocear(rangos)

        def leer_scope():
            with closing(self.database()) as con:
                return auditoria.scope(con, audit_id)

        evidencia = []        # salida.xml de los trozos terminados con éxito
        registro = []         # una entrada por trozo/preset para escaneo.json
        hubo_error = False
        alcance_ilegible = False
        tunel = False         # la salida por túnel se activó a mitad
        parada_final = None   # "usuario" o "cierre" si el escaneo se detiene a medias
        parada = {"motivo": None}
        salir = False
        for n_preset, preset in enumerate(presets):
            if salir:
                break
            for indice, bloque in enumerate(trozos):
                if salir:
                    break
                while True:  # se repite si un cambio de alcance obliga a relanzar el trozo
                    try:
                        contador = self.scope_changes  # ANTES de leer: una edición posterior a la lectura se detecta
                        scope = leer_scope()
                    except Exception as exc:
                        print(f"Error del portal: no se pudo leer el alcance del escaneo {scan_id}: {exc}",
                              file=sys.stderr)
                        alcance_ilegible, salir = True, True
                        break
                    with closing(self.database()) as con:
                        tunel = bool(_bloqueo_socks(con, audit_id, "nmap"))
                    if tunel:
                        salir = True  # no se lanza más Nmap desde este equipo
                        break
                    dentro, excluidas = escaneo.objetivos_del_trozo(bloque, scope)
                    if not dentro:
                        break  # nada en alcance en este trozo
                    if self.closing:
                        parada_final, salir = "cierre", True  # no se lanza otro Nmap con el portal cerrándose
                        break
                    carpeta = scan_dir / f"{preset}-{indice:03d}"
                    carpeta.mkdir(parents=True, exist_ok=True)
                    (carpeta / "salida.xml").unlink(missing_ok=True)  # descarta un intento anterior a medias
                    parada["motivo"] = None
                    dentro_vivo = set(dentro)

                    def parar(_contador=contador, _dentro=dentro_vivo):
                        if self.closing:
                            parada["motivo"] = "cierre"
                            return True
                        with closing(self.database()) as con:
                            est = auditoria.scan_status(con, scan_id)
                        if est is None or est["estado"] == "deteniendo":
                            parada["motivo"] = "usuario"
                            return True
                        if self.scope_changes != _contador:
                            try:
                                nuevo = leer_scope()
                                with closing(self.database()) as con:
                                    if _bloqueo_socks(con, audit_id, "nmap"):
                                        parada["motivo"] = "tunel"
                                        return True
                            except Exception:
                                parada["motivo"] = "alcance-ilegible"
                                return True
                            if any(nuevo.status(ip) != nuevo.IN for ip in _dentro):
                                parada["motivo"] = "alcance"  # una IP del trozo dejó de estar en alcance
                                return True
                        return False

                    self.scan_progress[scan_id] = {"preset": escaneo.PRESETS[preset]["etiqueta"],
                                                   "trozo": n_preset * len(trozos) + indice + 1,
                                                   "total": len(presets) * len(trozos)}
                    resultado = escaneo.escanear_trozo(nmap, preset, dentro, excluidas, carpeta, parar=parar)
                    registro.append({"preset": preset, "trozo": str(bloque), **resultado})
                    if resultado["relanzado"]:
                        (carpeta / "salida.xml").unlink(missing_ok=True)  # parcial: se descarta y se relanza
                        motivo = parada["motivo"]
                        if motivo == "alcance":
                            continue  # mismo trozo con el alcance nuevo (sin la IP que salió)
                        if motivo == "tunel":
                            tunel = True
                        elif motivo == "alcance-ilegible":
                            alcance_ilegible = True
                        else:
                            parada_final = motivo  # "usuario" o "cierre"
                        salir = True
                        break
                    salida = carpeta / "salida.xml"
                    if resultado["codigo"] == 0 and salida.is_file():
                        evidencia.append(salida)
                    else:
                        hubo_error = True
                    break

        (scan_dir / "escaneo.json").write_text(
            json.dumps({"nmap": {"version": version, "ruta": nmap}, "trozos": registro}, ensure_ascii=False, indent=2),
            encoding="utf-8")

        import_id = self._importar_escaneo(scan_id, audit_id, evidencia) if evidencia else None

        if parada_final == "cierre":
            estado, error = (("parcial", "El portal se cerró durante el escaneo; se importó lo escaneado.")
                             if import_id else ("interrumpida", "El portal se cerró antes de terminar el escaneo."))
        elif parada_final == "usuario":
            estado, error = (("parcial", "Escaneo detenido; se importó lo escaneado hasta la parada.")
                             if import_id else ("cancelada", "Se detuvo el escaneo antes de importar nada."))
        elif tunel:
            estado, error = (("parcial", "Se activó la salida por túnel a mitad; se importó lo escaneado.")
                             if import_id else ("error", SOCKS_BLOQUEA_NMAP))
        elif alcance_ilegible:
            estado, error = (("parcial", "No se pudo leer el alcance a mitad; se importó lo escaneado.")
                             if import_id else ("error", "No se pudo leer el alcance de la ficha durante el escaneo."))
        elif hubo_error:
            estado, error = (("parcial", "Algún trozo no se pudo escanear; se importó el resto.")
                             if import_id else ("error", "Nmap no pudo escanear ningún trozo."))
        else:
            estado, error = "completa", ""

        if capturar and import_id:
            try:
                self.start(import_id)  # encola la captura de la importación con las opciones por defecto
            except Exception as exc:
                print(f"Error del portal: no se pudo encolar la captura del escaneo {scan_id}: {exc}", file=sys.stderr)
        with closing(self.database()) as con:
            auditoria.set_state(con, scan_id, estado, error)

    def _importar_escaneo(self, scan_id, audit_id, xmls):
        """Une los XML de los trozos, limpia los hosts e importa a la misma ficha; devuelve el id de la importación.

        La importación queda registrada como un trabajo preparado más: se puede abrir y capturar desde el portal.
        Si algo falla tras registrarla en la base, se deshace (como `import`), y el vínculo escaneo↔importación
        se escribe solo al final, para que un fallo deje el escaneo reimportable al reabrir.
        """
        with closing(self.database()) as con:
            fila = con.execute("SELECT nombre, opciones FROM ejecucion WHERE id = ?", (scan_id,)).fetchone()
        opciones_escaneo = json.loads(fila["opciones"])
        presets = opciones_escaneo.get("presets", [])
        puertos = escaneo.puertos_sondeados(presets) if presets else None
        import_id = uuid.uuid4().hex
        import_dir = self.directory(import_id)
        (import_dir / "entradas").mkdir(parents=True)
        imported = False
        try:
            paths = []
            for indice, xml in enumerate(xmls):
                destino = import_dir / "entradas" / f"nmap-{indice:02d}.txt"
                shutil.copyfile(xml, destino)
                paths.append(destino)
            hosts = escaneo.limpiar_hosts(parser.merge([parser.parse_file(path) for path in paths]),
                                          puertos_sondeados=puertos)
            # Las opciones de captura elegidas al lanzar el escaneo (los escaneos anteriores no las traen: por defecto).
            opciones = options_from(opciones_escaneo.get("captura") or {})
            stamp = now()
            nombre = fila["nombre"] or f"Escaneo Nmap · {stamp}"  # la importación lleva el nombre que se dio al escaneo
            with self.imports, closing(self.database()) as con:
                auditoria.import_nmap(con, audit_id, import_id, nombre, hosts, paths, self.root, stamp,
                                      {"archivos": [path.name for path in paths], "captura": opciones})
            imported = True
            meta = {"id": import_id, "nombre": nombre, "fecha": stamp, "estado": "preparada",
                    "archivos": [path.name for path in paths], "opciones": opciones, "error": ""}
            with self.lock:
                with closing(self.database()) as con:
                    scope = auditoria.scope(con, audit_id)
                    self._plan(meta, hosts, scope)
                    write_scope_files(import_dir, scope)
                    auditoria.link_scan_import(con, scan_id, import_id)  # enlaza solo tras planificar y escribir
                self.jobs[import_id] = meta
            return import_id
        except Exception:
            # Base primero, carpeta después: si la base no deja deshacer, la ejecución sale entera al reabrir.
            undone = True
            if imported:
                try:
                    with closing(self.database()) as con:
                        auditoria.delete_execution(con, import_id)
                except Exception as exc:
                    undone = False
                    print(f"Error del portal: no se pudo deshacer la importación {import_id}: {exc}. Saldrá en el "
                          "historial al reabrir el portal; bórrala desde allí.", file=sys.stderr)
            if undone:
                shutil.rmtree(import_dir, ignore_errors=True)
            raise

    # -- DNS de la ficha: sus rangos y lo descubierto (docs/CONTRATOS.md 0.3) ------------------------------------

    @staticmethod
    def _pagina(filas, pagina, tam=DNS_PAGINA):
        """Un trozo de `filas` para la tabla: la página pedida (de 1 en adelante), recortada a las que hay."""
        paginas = max(1, -(-len(filas) // tam))
        try:
            pagina = min(max(1, int(pagina)), paginas)
        except (TypeError, ValueError):
            pagina = 1
        return {"filas": filas[(pagina - 1) * tam:pagina * tam], "total": len(filas), "pagina": pagina, "paginas": paginas}

    def dns(self, audit_id, consulta=None):
        """La pestaña DNS: estado del último descubrimiento, rangos de la ficha y lo encontrado, paginados.

        `consulta`: `rp` (página de rangos) y `hp` (página de lo encontrado). Solo lee la base."""
        consulta = consulta or {}
        with closing(self.database()) as con:
            if not auditoria.audit_exists(con, audit_id):
                raise FileNotFoundError("Ficha no encontrada")
            # Normalizadas como las juzga el alcance (una IPv6 mapeada es su IPv4), para que el rango de cada IP case.
            reglas = [(str(targets.Scope([cidr]).include[0]), motivo)
                      for cidr, motivo in auditoria.include_rules(con, audit_id)]
            nombres = auditoria.asset_names(con, audit_id)
            estado = auditoria.discovery_of(con, audit_id)
            resultados = auditoria.discovery_results(con, audit_id)
        # El rango de cada IP como en el resto del portal: el más específico.
        resolver = targets.SubnetResolver([cidr for cidr, _ in reglas])
        activos, con_nombre = {}, {}
        for ip, lista in nombres.items():
            rango = resolver.resolve(ip)[0]
            activos[rango] = activos.get(rango, 0) + 1
            con_nombre[rango] = con_nombre.get(rango, 0) + bool(lista)
        rangos = [{"cidr": cidr, "motivo": motivo, "direcciones": ipaddress.ip_network(cidr, strict=False).num_addresses,
                   "activos": activos.get(cidr, 0), "con_nombre": con_nombre.get(cidr, 0)} for cidr, motivo in reglas]
        if estado and estado["estado"] in ACTIVE:
            with self.lock:
                progreso = self.discovery_progress.get(estado["id"])
            if progreso:
                estado["progreso"] = progreso
        return {"descubrimiento": estado, "servidor_sugerido": (estado or {}).get("opciones", {}).get("servidor", ""),
                "rangos": self._pagina(rangos, consulta.get("rp", 1)),
                "resultados": self._pagina(resultados, consulta.get("hp", 1))}

    def dns_lanzar(self, audit_id, payload):
        """Encola un descubrimiento DNS de la ficha, `nombres` o `servidores`, sobre sus rangos (`rangos`, vacío =
        todos). Solo lee la base al encolar."""
        if not isinstance(payload, dict):
            raise ValueError("Carga inválida")
        modo = payload.get("modo")
        if modo not in descubrimiento.MODES:
            raise ValueError(f"Modo de descubrimiento desconocido: {str(modo)[:40]}")
        servidor = payload.get("servidor") if modo == "nombres" else None
        servidor = descubrimiento.check_server(servidor) if servidor and str(servidor).strip() else None
        tcp = payload.get("tcp", False)
        if not isinstance(tcp, bool):
            raise ValueError("«tcp» va como verdadero o falso")
        espera = _espera_dns(payload.get("espera", 0))
        if tcp and modo == "nombres" and servidor is None:
            raise ValueError(descubrimiento.SIN_SERVIDOR_TCP)
        with self.lock:
            if self.closing:
                raise Conflict("El portal se está cerrando.")
            with closing(self.database()) as con:
                if not auditoria.audit_exists(con, audit_id):
                    raise FileNotFoundError("Ficha no encontrada")
                if bloqueo := _bloqueo_socks(con, audit_id, "dns"):
                    raise Conflict(bloqueo)
                estado = auditoria.discovery_of(con, audit_id)
                if estado and estado["estado"] in ACTIVE:
                    raise Conflict("Ya hay un descubrimiento DNS de esta ficha en marcha.")
                alcance = auditoria.scope(con, audit_id)
                if not alcance.include:
                    raise Conflict("Define el alcance de la ficha antes de descubrir.")
                # Preguntar a un servidor DNS es conectar con él: tiene que estar en alcance (se recomprueba en cada consulta).
                if servidor and alcance.status(servidor) != alcance.IN:
                    raise Conflict(f"El servidor DNS {servidor} no está en el alcance de la ficha.")
                reglas = {str(red) for red in alcance.include}
                pedidos = payload.get("rangos") or sorted(reglas)
                if not isinstance(pedidos, list):
                    raise ValueError("Lista de rangos inválida")
                rangos = []
                for texto in pedidos:
                    try:
                        red = str(targets.Scope([str(texto)]).include[0])
                    except ValueError:
                        raise ValueError(f"Rango inválido: {str(texto)[:60]}") from None
                    if red not in reglas:
                        raise ValueError(f"El rango {red} no es un rango autorizado de la ficha.")
                    rangos.append(red)
                rangos = list(dict.fromkeys(rangos))
                descubrimiento.check_size(rangos)  # el límite se avisa ya, sin enumerar las direcciones
                opciones = ({"modo": modo, "rangos": rangos} | ({"servidor": servidor} if servidor else {})
                            | ({"tcp": True} if tcp else {}) | ({"espera": espera} if espera else {}))
                nombre = (f"DNS inverso · {len(rangos)} rango(s)" if modo == "nombres"
                          else f"Servidores DNS · {len(rangos)} rango(s)")
                disc_id = auditoria.start_discovery(con, audit_id, opciones, nombre)
                estado = auditoria.discovery_of(con, audit_id)
            self.pending.put(("descubrimiento", (audit_id, disc_id)))
        return {"descubrimiento": estado}

    def dns_detener(self, audit_id):
        with self.lock, closing(self.database()) as con:
            if not auditoria.audit_exists(con, audit_id):
                raise FileNotFoundError("Ficha no encontrada")
            if auditoria.stop_discovery(con, audit_id) is None:
                raise Conflict("Esta ficha no tiene un descubrimiento DNS en marcha.")
            return {"descubrimiento": auditoria.discovery_of(con, audit_id)}

    def _run_discovery(self, audit_id, disc_id):
        try:
            self._discover(audit_id, disc_id)
        except Exception as exc:
            print(f"Error del portal: no se pudo completar el descubrimiento {disc_id}: {exc}", file=sys.stderr)
            try:
                with closing(self.database()) as con:
                    auditoria.set_state(con, disc_id, "error",
                                        "No se pudo completar el descubrimiento. Consulta la terminal del portal.")
            except Exception as again:
                print(f"Error del portal: no se pudo cerrar el descubrimiento {disc_id}: {again}", file=sys.stderr)

    def _discover(self, audit_id, disc_id):
        with closing(self.database()) as con:
            if not auditoria.begin_discovery(con, disc_id):
                return  # se canceló en la cola
            if bloqueo := _bloqueo_socks(con, audit_id, "dns"):
                # La salida se activó mientras esperaba: preguntaría desde este equipo, no por el túnel.
                auditoria.set_state(con, disc_id, "error", bloqueo)
                return
            opciones = auditoria.discovery_status(con, disc_id)["opciones"]
        modo, tcp = opciones["modo"], bool(opciones.get("tcp"))
        vivo = _AlcanceVivo(self, audit_id)
        detenido = threading.Event()

        def parar():
            if not self.closing:
                with closing(self.database()) as con:
                    estado = auditoria.discovery_status(con, disc_id)
                if estado is not None and estado["estado"] != "deteniendo":
                    return False
            detenido.set()
            return True

        def avance(hechas, total):
            with self.lock:
                self.discovery_progress[disc_id] = {"hechas": hechas, "total": total}

        try:
            direcciones = descubrimiento.expand(opciones.get("rangos", []))
            filas = descubrimiento.sweep(direcciones, modo, self.dns_dominio, scope=vivo, server=opciones.get("servidor"),
                                         delay=opciones.get("espera", 0.0), tcp=tcp, stop=parar, progress=avance)
            rows = [fila | {"modo": modo, "protocolo": "tcp" if tcp else "udp"} for fila in filas]
            state, error = "completa", ""
            if vivo.tunel:
                # La salida se activó a mitad: lo consultado a medias no se guarda.
                rows, state, error = [], "error", SOCKS_BLOQUEA_DNS
            elif detenido.is_set():
                # sweep no lanza al parar: devuelve lo consultado hasta ahí. A medias no se guarda.
                state = "interrumpida"
                error = "El portal se cerró antes de terminar." if self.closing else "Detenido desde el portal antes de terminar."
        except Exception as exc:
            print(f"Error del portal: no se pudo descubrir en {disc_id}: {exc}", file=sys.stderr)
            rows, state = [], "error"
            error = str(exc) if isinstance(exc, ValueError) else "No se pudo completar el descubrimiento. Consulta la terminal del portal."
        finally:
            with self.lock:
                self.discovery_progress.pop(disc_id, None)
        with closing(self.database()) as con:
            if state == "completa":
                auditoria.finish_discovery(con, disc_id, rows)
            else:
                auditoria.set_state(con, disc_id, state, error)

    # -- consultas LDAP (logs para bofhound) -----------------------------------------------------------

    def _ldap_detail(self, ldap_id):
        with closing(self.database()) as con:
            estado = auditoria.ldap_status(con, ldap_id)
            audit_id = auditoria.audit_of(con, ldap_id)
        if estado is None:
            raise FileNotFoundError("Consulta LDAP no encontrada")
        return {"id": ldap_id, "auditoria": audit_id, "estado": estado["estado"], "error": estado["error"]}

    def ldap_consultas(self, audit_id):
        """Las consultas LDAP de la ficha, los DC que se proponen (IP en alcance con 636/tcp) y el aviso del certificado."""
        with self.lock, closing(self.database()) as con:
            if not auditoria.audit_exists(con, audit_id):
                raise ValueError("Elige una ficha de cliente existente")
            filas = auditoria.ldap_runs(con, audit_id)
            dcs = auditoria.ips_con_puerto(con, audit_id, ldap.PUERTO)
        return {"consultas": filas, "controladores": dcs, "aviso_certificado": AVISO_CERT_LDAP}

    def importar_ldap(self, audit_id, payload):
        """Sube a la ficha un log de ldapsearch hecho fuera (sin conectar con nadie)."""
        if not isinstance(payload, dict):
            raise ValueError("Carga inválida")
        nombre = text_field(payload.get("nombre", ""), "Nombre del fichero", 120).strip() or "ldap.log"
        contenido = payload.get("contenido", "")
        if not isinstance(contenido, str) or not contenido.strip():
            raise ValueError("El log va vacío.")
        datos = contenido.encode("utf-8")
        ldap.validar_log(datos)   # ValueError -> 400
        with self.lock, closing(self.database()) as con:
            if not auditoria.audit_exists(con, audit_id):
                raise ValueError("Elige una ficha de cliente existente")
            ldap_id = auditoria.import_ldap_log(con, audit_id, nombre, datos, self.root)
        return self._ldap_detail(ldap_id)

    def ldap_biblioteca(self):
        """La biblioteca de consultas CRTO para rellenar la consulta interactiva (plantillas editables)."""
        return {"biblioteca": ldap_biblioteca.biblioteca()}

    def buscar_ldap(self, audit_id, payload):
        """Consulta LDAP interactiva a medida: la ejecuta YA (no es un trabajo en cola) y devuelve las filas para
        mostrarlas en pantalla. Si hubo objetos, guarda el log en formato ldapsearch para descargarlo desde la ficha.

        La contraseña vive solo en una variable local durante la llamada: nunca se guarda, registra ni devuelve.
        El alcance se comprueba al pedir y se recomprueba en vivo justo antes de abrir el socket. Con la salida SOCKS de
        la ficha activada sale por el túnel, nunca directa.
        """
        if not isinstance(payload, dict):
            raise ValueError("Carga inválida")
        dc = text_field(payload.get("dc", ""), "Controlador de dominio", 100).strip()
        try:
            ipaddress.ip_address(dc)
        except ValueError:
            raise Conflict("El controlador de dominio tiene que ser una IP (no un nombre): se conecta a la IP que "
                           "está en alcance, sin volver a resolver.") from None
        usuario = text_field(payload.get("usuario", ""), "Usuario", 256).strip()
        if not usuario:
            raise ValueError("Falta el usuario para la consulta LDAP.")
        contrasena = payload.get("contrasena", "")
        if not isinstance(contrasena, str) or not contrasena:
            raise ValueError("Falta la contraseña para la consulta LDAP.")
        filtro = text_field(payload.get("filtro", ""), "Filtro", 4096).strip()
        if not filtro:
            raise ValueError("Falta el filtro LDAP (por ejemplo, (objectClass=*)).")
        atributos = _atributos_consulta(payload.get("atributos"))
        # objectClass se garantiza en los atributos (sin él bofhound deja todo como «Unknown Objects» en Cerberus).
        # Solo se omite si el operador lo quitó a mano y confirmó el aviso del navegador (omitir_objectclass).
        omitir_objectclass = bool(payload.get("omitir_objectclass"))
        scope = payload.get("scope", 2)
        if scope not in (0, 1, 2):
            raise ValueError("El ámbito tiene que ser base (0), un nivel (1) o subárbol (2).")
        base = text_field(payload.get("base", ""), "Base de búsqueda", 500).strip()
        puerto = payload.get("puerto", ldap.PUERTO)
        if type(puerto) is not int or not 1 <= puerto <= 65535:   # type(): True también es int
            raise ValueError("El puerto LDAP tiene que ser un número entre 1 y 65535.")
        tls = payload.get("tls", True)
        if not isinstance(tls, bool):
            raise ValueError("Indica si la consulta LDAP va cifrada con TLS (sí o no).")

        with self.lock:
            if self.closing:
                raise Conflict("El portal se está cerrando")
            with closing(self.database()) as con:
                if not auditoria.audit_exists(con, audit_id):
                    raise ValueError("Elige una ficha de cliente existente")
                alcance = auditoria.scope(con, audit_id)
                salida_socks = auditoria.socks(con, audit_id)
            if not alcance.include:
                raise Conflict("Define el alcance de la ficha antes de consultar LDAP.")
            if alcance.status(dc) != alcance.IN:
                raise Conflict(f"El controlador de dominio {dc} no está en el alcance de la ficha.")

        puerta, tunel = salida_socks
        conectar = None
        if tunel:
            if _socks_saludo(puerta) != "conectada":
                raise Conflict(SOCKS_CAIDO_LDAP)
            conectar = socks.conector(socks.direccion(puerta))   # pide a la puerta la IP comprobada

        def comprobar(ip):
            # No vale _AlcanceVivo: es para quien conecta directo y con túnel no deja pasar nada.
            with closing(self.database()) as con:
                if auditoria.socks(con, audit_id) != salida_socks:
                    raise ldap.FueraDeAlcance(SOCKS_CAMBIO_LDAP)
                vigente = auditoria.scope(con, audit_id)
            if vigente.status(ip) != targets.Scope.IN:
                raise ldap.FueraDeAlcance(f"{ip} dejó de estar en alcance: no se conectó.")

        avisos = []
        salida = io.StringIO()
        # La llamada de red va FUERA del cerrojo del portal: no congela el resto mientras dura la consulta.
        try:
            res = ldap.buscar(dc, usuario, contrasena, filtro=filtro, atributos=atributos, scope=scope,
                              base=(base or None), comprobar=comprobar, conectar=conectar, tls=tls, puerto=puerto,
                              salida=salida, aviso=avisos.append, incluir_objectclass=not omitir_objectclass)
        except ldap.FueraDeAlcance as exc:
            raise Conflict(str(exc)) from None
        except ldap.LdapError as exc:
            raise Conflict(str(exc)) from None
        finally:
            contrasena = None   # fuera de memoria pase lo que pase

        # Si hubo objetos, el log se guarda como una ejecución `ldap` (igual que un log importado); sin objetos no
        # hay log válido que guardar. Si no se puede guardar, la consulta se devuelve igual.
        log = salida.getvalue()
        ldap_id = None
        if res["objetos"] > 0:
            try:
                ldap.validar_log(log.encode("utf-8"))
                with self.lock, closing(self.database()) as con:
                    ldap_id = auditoria.import_ldap_log(
                        con, audit_id, "ldap-consulta.log", log.encode("utf-8"), self.root,
                        consulta={"dc": dc, "usuario": usuario, "puerto": puerto, "tls": tls, "filtro": filtro,
                                  "total": res["objetos"]})
            except (ValueError, OSError, sqlite3.Error) as exc:
                print(f"Error del portal: no se pudo guardar la consulta LDAP a medida: {type(exc).__name__}",
                      file=sys.stderr)
        return {"dns_host": res["dns_host"], "base": res["base"], "scope": res["scope"], "filtro": res["filtro"],
                "objetos": res["objetos"], "referencias": res["referencias"], "truncado": res["truncado"],
                "sin_criticidad": res["sin_criticidad"], "avisos": avisos[:20], "filas": res["filas"],
                "ldap_id": ldap_id}

    def ldap_descarga(self, ldap_id):
        """(bytes, nombre) del log guardado de una consulta LDAP."""
        with closing(self.database()) as con:
            ruta = auditoria.ldap_log(con, ldap_id, self.root)
        if ruta is None or not ruta.is_file():
            raise FileNotFoundError("Log de la consulta LDAP no encontrado")
        return ruta.read_bytes(), f"ldap-{ldap_id[:8]}.log"

    def cancel(self, job_id):
        with self.lock:
            meta = self._meta(job_id)
            if meta.get("terminando"):
                # El motor ya acabó y se están guardando sus resultados: no hay nada que parar.
                raise Conflict("Este trabajo ya terminó y se están guardando sus resultados.")
            stopping = meta["estado"] in ("en_curso", "deteniendo")
            if meta["estado"] == "en_cola":
                state = "cancelada"
            elif stopping:
                # El fichero de parada va antes que la base, a propósito: si la base falla,
                # el motor para igualmente.
                (self.directory(job_id) / "parar").touch()
                state = "deteniendo"
            else:
                raise Conflict("Este trabajo no está en ejecución")
            # Luego la base: si no se puede guardar, el usuario lo ve y el estado mostrado no cambia.
            try:
                self._capture_state(job_id, state, strict=True)
            except Exception as exc:
                if not stopping:
                    raise  # cancelar un trabajo en cola no ha hecho nada todavía
                print(f"Error del portal: no se pudo guardar en la base la parada de {job_id}: {exc}", file=sys.stderr)
                raise Conflict("La parada está pedida y el motor se detendrá, pero no se pudo guardar el estado en la base. "
                               "Vuelve a pulsar «Detener» o consulta la terminal del portal.") from exc
            meta["estado"] = state
        return self.detail(job_id)

    def _worker(self):
        while True:
            item = self.pending.get()
            if item is None:
                return
            kind, payload = item
            if kind == "analisis":
                self._run_analysis(*payload)
                continue
            if kind == "credenciales":
                self._run_credentials(*payload)
                continue
            if kind == "descubrimiento":
                self._run_discovery(*payload)
                continue
            if kind == "version":
                self._run_version(*payload)
                continue
            if kind == "vuln":
                self._run_vulns(*payload)
                continue
            if kind == "escaneo":
                self._run_scan(*payload)
                continue
            job_id, binary, chrome = payload
            with self.lock:
                meta = self.jobs.get(job_id)
                if meta is None or meta["estado"] != "en_cola":
                    continue
                options = dict(meta["opciones"])
                # El alcance de ahora, no el de cuando se encoló; dentro del bloqueo, para que un
                # cambio de la ficha no se cruce. Si no se puede leer o escribir, el motor no se lanza:
                # podría quedar en su carpeta el alcance de un cambio anterior, ya caducado.
                try:
                    with closing(self.database()) as con:
                        audit_id = auditoria.audits_by_execution(con).get(job_id)
                        scope = auditoria.scope(con, audit_id)
                    written = self._live_scope(job_id, scope)
                except Exception as exc:
                    print(f"Error del portal: no se pudo leer el alcance vigente de {job_id}: {exc}", file=sys.stderr)
                    written = False
                if not written:
                    error = ("No se pudo dejar al motor el alcance vigente de la ficha: la captura no se lanzó "
                             "y no se contactó con nadie. Consulta la terminal del portal.")
                    self._capture_state(job_id, "error", error)
                    meta.update(estado="error", error=error, fin=now())
                    continue
                # La salida de la ficha, también la de ahora: un cambio hecho con la captura en cola vale.
                # Si no se puede leer, no se lanza: no se sabe si debía salir por el túnel.
                try:
                    with closing(self.database()) as con:
                        door, tunnel = auditoria.socks(con, audit_id) if audit_id else ("", False)
                except Exception as exc:
                    print(f"Error del portal: no se pudo leer la salida por túnel de {job_id}: {exc}", file=sys.stderr)
                    self._capture_state(job_id, "error", SOCKS_ILEGIBLE)
                    meta.update(estado="error", error=SOCKS_ILEGIBLE, fin=now())
                    continue
                # Dentro del bloqueo: una parada pedida justo ahora no queda pisada.
                self._capture_state(job_id, "en_curso")
                meta["estado"] = "en_curso"
            # Fuera del bloqueo: el saludo puede tardar. El motor vuelve a saludar antes de cada pasada.
            if tunnel and _socks_saludo(door) != "conectada":
                print(f"Error del portal: {SOCKS_CAIDO} ({door})", file=sys.stderr)
                with self.lock:
                    self._capture_state(job_id, "error", SOCKS_CAIDO)
                    meta.update(estado="error", error=SOCKS_CAIDO, fin=now())
                continue
            directory = self.directory(job_id)
            command = [sys.executable, "-u", "-m", "keres", "capturar"]
            command += [str(p) for p in sorted((directory / "entradas").glob("nmap-*.txt"))]
            command += ["-r", str(directory / "rangos.txt"), "--solo-rangos", "--excluir", str(directory / "excluir.txt"),
                        "-o", str(directory / "resultado"),
                        "--gowitness", binary, "--stop-file", str(directory / "parar"),
                        "--alcance-vivo", str(directory / LIVE_SCOPE),
                        # Si gorod no puede arrancar en este equipo, las siguientes capturas lo saben.
                        "--memoria-motor", str(self.root / "gorod-bloqueado.json"),
                        "--puertos", options["puertos"], "--formato", options["formato"],
                        "--hilos", str(options["hilos"]), "--timeout", str(options["timeout"]),
                        "--delay", str(options["delay"]),
                        # Ejecuciones preparadas antes de existir estas opciones: valores por defecto.
                        "--driver", options.get("driver", gowitness.DRIVERS[0]), "--chrome", chrome]
            if tunnel:
                command += ["--socks", door]
            if not options.get("reintentar", True):
                command.append("--sin-reintento")
            if options["por_servicio"]:
                command.append("--por-servicio")
            if options["pagina_completa"]:
                command.append("--pagina-completa")
            if not options.get("barra_url", True):
                command.append("--sin-barra-url")
            error = ""
            try:
                with (directory / "proceso.log").open("w", encoding="utf-8") as output:
                    completed = subprocess.run(command, cwd=gowitness.PROJECT_ROOT, stdout=output,
                                               stderr=subprocess.STDOUT,
                                               env={**os.environ, "PYTHONIOENCODING": "utf-8"})
                status = {0: "completa", 3: "parcial", 130: "interrumpida"}.get(completed.returncode, "error")
                if status == "error":
                    error = "El motor no pudo completar la captura. Consulta el registro."
            except Exception as exc:
                status, error = "error", str(exc)
            # El motor ya acabó: desde aquí «Detener» no tiene nada que parar. Guardar los
            # resultados es lento (se calcula la huella de cada imagen) y va sin el bloqueo,
            # así que se marca antes bajo él: una parada pedida justo ahora no puede
            # escribir «deteniendo» después del estado final.
            with self.lock:
                meta["terminando"] = True
            # Si la base no se puede escribir ahora, al reabrir el portal la captura
            # sigue activa en ella y se cierra desde el manifiesto del motor.
            self._capture_state(job_id, status, error, record=True)
            with self.lock:
                meta.pop("terminando", None)
                meta.update(estado=status, error=error, fin=now())
            # Tras la captura, si la detección de versión está activada, se lanza por detrás (no la frena).
            try:
                self._maybe_queue_version(job_id)
            except Exception as exc:
                print(f"Error del portal: no se pudo encolar la detección de versión de {job_id}: {exc}", file=sys.stderr)

    def delete(self, job_id):
        with self.lock:
            meta = self._meta(job_id)
            if meta["estado"] in ACTIVE:
                raise Conflict("Detén la ejecución y espera a que termine antes de borrarla.")
            directory = self.directory(job_id)
            # Solo esta carpeta directa; nunca seguir un enlace a otra ejecución.
            if directory.parent != self.root or directory.name != job_id:
                raise ValueError("La carpeta no corresponde a esta ejecución")
            source = self.root / job_id
            if source.is_symlink() or source.is_junction():
                raise ValueError("No se puede borrar una ejecución enlazada a otra carpeta")
            if not source.exists():
                # Su carpeta ya no está: basta con quitarla de la base, o no se podría borrar nunca.
                with closing(self.database()) as con:
                    auditoria.delete_execution(con, job_id)
                del self.jobs[job_id]
                return {"eliminada": job_id}
            # La carpeta se aparta antes de tocar la base, con un nombre que ni se carga ni se
            # migra al arrancar. Si la base falla, vuelve a su sitio y la ejecución sigue entera;
            # si algo queda a medias, el próximo arranque lo termina (_finish_deletes).
            trash = directory.with_name("." + job_id)  # un solo carácter más: rutas de Windows
            directory.rename(trash)
            try:
                with closing(self.database()) as con:
                    auditoria.delete_execution(con, job_id)
            except Exception:
                trash.rename(directory)
                raise
            del self.jobs[job_id]
        # Fuera del bloqueo: ya nadie llega a esa carpeta y borrar muchas capturas tarda.
        try:
            shutil.rmtree(trash)
        except OSError as exc:
            # El arranque siguiente termina de borrarla (_finish_deletes); el navegador también lo dice.
            print(f"Aviso: la ejecución {job_id} se borró del historial, pero no su carpeta {trash}: {exc}. "
                  "Se borrará al volver a abrir el portal.", file=sys.stderr)
            return {"eliminada": job_id,
                    "aviso": "Su carpeta no se pudo borrar ahora (quizá algún archivo está abierto); "
                             "se borrará al volver a abrir el portal."}
        return {"eliminada": job_id}

    def _group(self, job_id, group_index):
        """Subred del manifiesto, su carpeta y sus capturas válidas. Lo devuelto no se modifica.

        Una página de la galería pide decenas de imágenes de la misma subred: leer el manifiesto
        y comprobar todas sus capturas en cada petición tardaba cientos de milisegundos por imagen
        en una ejecución grande. Lo leído vale mientras no cambien el manifiesto ni la base de esa
        subred (tampoco su -wal, donde gowitness escribe mientras captura).
        """
        with self.lock:
            self._meta(job_id)  # la ejecución existe
        result = self.directory(job_id) / "resultado"
        key = (job_id, group_index)
        with self.gallery_lock:
            cached = self.gallery.get(key)
            if cached is not None:
                database = cached[1][1] / gowitness.DB_NAME
                if cached[0] == _signature(result / report.MANIFEST, database, str(database) + "-wal"):
                    return cached[1]
            # Las marcas se toman antes de leer: si un fichero cambia entretanto, la siguiente petición relee.
            marks = _signature(result / report.MANIFEST)
            manifest = self._manifest({"id": job_id})
            if not manifest or not 0 <= group_index < len(manifest["grupos"]):
                raise FileNotFoundError("Captura no disponible")
            group = manifest["grupos"][group_index]
            directory = report.inside(result, group["carpeta"])
            database = directory / gowitness.DB_NAME
            marks += _signature(database, str(database) + "-wal")
            value = group, directory, gowitness.read_results(database)
            self.gallery.pop(key, None)
            # Una subred que aún se está capturando no se recuerda: una imagen puede llegar al disco
            # sin que cambien ni la base ni el manifiesto, y quedaría fuera hasta el siguiente cambio.
            if group.get("estado") != "en_curso":
                self.gallery[key] = (marks, value)
                while len(self.gallery) > GALLERY_GROUPS:
                    del self.gallery[next(iter(self.gallery))]  # la más antigua
            return value

    @staticmethod
    def _shot(directory, found, target):
        row = gowitness.find_result(found, target["url"])
        if not row:
            raise FileNotFoundError("Captura no disponible")
        path = gowitness.screenshot_path(directory, row["filename"])
        if path.suffix.lower() not in (".png", ".jpg", ".jpeg", ".webp"):
            raise ValueError("Formato de imagen no permitido")
        # `found` puede venir de una lectura anterior (_group): la imagen tiene que seguir en disco y con contenido.
        try:
            empty = not path.stat().st_size
        except OSError:
            empty = True
        if empty:
            raise FileNotFoundError("Captura no disponible")
        return path, row

    def image(self, job_id, group_index, target_index):
        group, directory, found = self._group(job_id, group_index)
        if not 0 <= target_index < len(group["objetivos"]):
            raise FileNotFoundError("Captura no disponible")
        return self._shot(directory, found, group["objetivos"][target_index])[0]

    def group_zip(self, job_id, group_index):
        """ZIP con todas las capturas de una subred, nombradas por IP y puerto."""
        group, directory, found = self._group(job_id, group_index)
        index = io.StringIO(newline="")
        writer = csv.writer(index)
        writer.writerow(["archivo", "ip", "puerto", "url", "url_final", "codigo_http", "titulo"])
        buffer = io.BytesIO()
        # Las imágenes ya están comprimidas: se guardan sin recomprimir.
        with zipfile.ZipFile(buffer, "w", zipfile.ZIP_STORED) as archive:
            for target in group["objetivos"]:
                try:
                    path, row = self._shot(directory, found, target)
                except FileNotFoundError:
                    continue
                scheme = urlsplit(row["url"]).scheme  # el de la fila que respondió, no el del objetivo
                name = f"{target['ip'].replace(':', '_')}_{target['port']}_{scheme}{path.suffix.lower()}"
                archive.write(path, name)
                writer.writerow([report.csv_text(value) for value in (name, target["ip"], target["port"], target["url"],
                                 row["final_url"], row["response_code"], row["title"])])
            if not archive.namelist():
                raise FileNotFoundError("Esta subred no tiene capturas")
            archive.writestr("indice.csv", index.getvalue().encode("utf-8-sig"))
        subnet = re.sub(r"[^0-9A-Za-z.]", "_", group["subred"])
        return buffer.getvalue(), f"capturas_{subnet}.zip"

    def logs(self, job_id):
        with self.lock:
            self._meta(job_id)  # la ejecución existe
        directory = self.directory(job_id)
        paths = [directory / "proceso.log"]
        manifest = self._manifest({"id": job_id})
        if manifest:
            paths += [report.inside(directory / "resultado", g["carpeta"]) / name
                      for g in manifest["grupos"] if g["estado"] in ("en_curso", "parcial", "error", "interrumpido")
                      for name in gowitness.LOGS]
        lines = []
        # El registro del proceso y los siete últimos de gowitness que existan.
        for path in paths[:1] + [p for p in paths[1:] if p.is_file()][-7:]:
            if path.is_file():
                with path.open("rb") as file:
                    file.seek(max(0, path.stat().st_size - 16000))
                    lines.append(path.parent.name + "/" + path.name + "\n" + file.read(16000).decode("utf-8", errors="replace"))
        return "\n\n".join(lines) or "Todavía no hay registros. El trabajo no ha comenzado."

    def close(self):
        with self.lock:
            self.closing = True
            for job_id, meta in self.jobs.items():
                # Si ya está guardando sus resultados no hay nada que parar: el join de abajo lo espera.
                if meta["estado"] in ACTIVE and not meta.get("terminando"):
                    try:
                        self.cancel(job_id)
                    except Exception as exc:
                        # La cola tiene que pararse igual; al reabrir se cierra desde el manifiesto.
                        print(f"Error del portal: no se pudo detener {job_id}: {exc}", file=sys.stderr)
            self.pending.put(None)
        self.worker.join()
        self.file_lock.close()


class PortalServer(ThreadingHTTPServer):
    daemon_threads = True
    # En Windows SO_REUSEADDR deja que dos portales escuchen a la vez en el mismo
    # puerto y el navegador acaba hablando con uno cualquiera. Allí se exige
    # uso exclusivo; en Linux se mantiene para poder reiniciar sin esperas.
    allow_reuse_address = os.name != "nt"

    def __init__(self, address, store):
        self.store = store
        super().__init__(address, PortalHandler)

    def server_bind(self):
        if os.name == "nt":
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        super().server_bind()


class PortalHandler(BaseHTTPRequestHandler):
    server_version = "keres"
    def setup(self):
        super().setup()
        self.connection.settimeout(30)

    def log_message(self, *args):
        pass

    def allowed(self):
        port = self.server.server_address[1]
        hosts = {f"127.0.0.1:{port}", f"localhost:{port}"}
        host = self.headers.get("Host", "")
        if host not in hosts or self.headers.get("Sec-Fetch-Site") == "cross-site":
            return False
        origin = self.headers.get("Origin")
        return not origin or origin == "http://" + host

    def send_bytes(self, status, data, content_type="application/json; charset=utf-8", download=None):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Content-Security-Policy", "default-src 'self'; img-src 'self'; style-src 'self'; script-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'")
        if download:
            self.send_header("Content-Disposition", f'attachment; filename="{download}"')
        self.end_headers()
        self.wfile.write(data)

    def reject(self, error, status):
        """Responde sin leer el cuerpo y cierra la conexión de forma ordenada.

        En Windows, cerrar con datos sin leer envía un RST y el cliente puede
        perder la respuesta. Tampoco se lee el cuerpo según Content-Length: un
        valor falso dejaría el hilo esperando. Se termina la escritura y se
        descarta lo que siga llegando hasta que el cliente cierre, con límite.
        """
        self.close_connection = True
        self.json({"error": error}, status)
        try:
            self.wfile.flush()
            self.connection.shutdown(socket.SHUT_WR)
            deadline, discarded = time.monotonic() + 2, 0
            while discarded <= MAX_BODY and (remaining := deadline - time.monotonic()) > 0:
                self.connection.settimeout(remaining)
                chunk = self.connection.recv(65536)
                if not chunk:
                    break
                discarded += len(chunk)
        except OSError:
            pass

    def json(self, value, status=200):
        self.send_bytes(status, json.dumps(value, ensure_ascii=False).encode("utf-8"))

    def do_GET(self):
        self.dispatch(False)

    def do_POST(self):
        self.dispatch(True)

    def dispatch(self, mutate):
        try:
            if not self.allowed():
                self.reject("Origen no permitido", 403)
                return
            store = self.server.store
            path = urlsplit(self.path).path
            parts = path.strip("/").split("/")
            if mutate:
                if self.headers.get("X-Keres-Token") != store.token:
                    self.reject("Sesión caducada; recarga la página", 403)
                    return
                if self.headers.get("Content-Type", "").split(";")[0] != "application/json":
                    self.reject("Se esperaba JSON", 415)
                    return
                try:
                    length = int(self.headers.get("Content-Length", "0"))
                except ValueError:
                    self.reject("Content-Length inválido", 400)
                    return
                if not 0 < length <= MAX_BODY:
                    self.reject("La carga debe ser menor de 32 MB", 413)
                    return
                data = self.rfile.read(length)
                if len(data) != length:
                    raise ValueError("La carga no llegó completa")
                payload = json.loads(data)
                if path == "/api/jobs":
                    self.json(store.create(payload), 201)
                    return
                if path == "/api/audits":
                    self.json(store.create_audit(payload), 201)
                    return
                if path == "/api/socks-probar":
                    self.json(store.socks_probe(payload))
                    return
                if (len(parts) == 4 and parts[:2] == ["api", "audits"] and re.fullmatch(r"[a-f0-9]{32}", parts[2])
                        and parts[3] == "socks"):
                    self.json(store.set_audit_socks(parts[2], payload))
                    return
                if path == "/api/catalogo":
                    self.json(store.add_credential(payload))
                    return
                if path == "/api/version-config":
                    self.json(store.set_version_config(payload))
                    return
                if path == "/api/ia-config":
                    self.json(store.set_ia_config(payload))
                    return
                if len(parts) == 3 and parts[:2] == ["api", "audits"] and re.fullmatch(r"[a-f0-9]{32}", parts[2]):
                    self.json(store.update_audit(parts[2], payload))
                    return
                if (len(parts) == 4 and parts[:2] == ["api", "audits"] and re.fullmatch(r"[a-f0-9]{32}", parts[2])
                        and parts[3] == "escanear"):
                    self.json(store.scan(parts[2], payload), 202)
                    return
                if (len(parts) == 5 and parts[:2] == ["api", "audits"] and re.fullmatch(r"[a-f0-9]{32}", parts[2])
                        and parts[3:] == ["escaneos", "resumen"]):
                    if not isinstance(payload, dict):
                        raise ValueError("Carga inválida")
                    self.json(store.scan_summary(parts[2], payload.get("rangos", []), payload.get("presets", [])))
                    return
                if (len(parts) == 4 and parts[:2] == ["api", "audits"] and re.fullmatch(r"[a-f0-9]{32}", parts[2])
                        and parts[3] in ("dns", "dns-detener")):
                    if parts[3] == "dns":
                        self.json(store.dns_lanzar(parts[2], payload), 202)
                    else:
                        self.json(store.dns_detener(parts[2]))
                    return
                if (len(parts) == 4 and parts[:2] == ["api", "escaneos"] and re.fullmatch(r"[a-f0-9]{32}", parts[2])
                        and parts[3] == "detener"):
                    self.json(store.stop_scan(parts[2]))
                    return
                if (len(parts) == 4 and parts[:2] == ["api", "audits"] and re.fullmatch(r"[a-f0-9]{32}", parts[2])
                        and parts[3] == "ldap-importar"):
                    self.json(store.importar_ldap(parts[2], payload), 201)
                    return
                if (len(parts) == 4 and parts[:2] == ["api", "audits"] and re.fullmatch(r"[a-f0-9]{32}", parts[2])
                        and parts[3] == "ldap-consulta"):
                    self.json(store.buscar_ldap(parts[2], payload))
                    return
                if len(parts) == 4 and parts[:2] == ["api", "jobs"]:
                    if parts[3] == "start":
                        self.json(store.start(parts[2]), 202)
                        return
                    if parts[3] == "cancel":
                        self.json(store.cancel(parts[2]))
                        return
                    if parts[3] == "analizar":
                        self.json(store.analyze(parts[2]), 202)
                        return
                    if parts[3] == "detener-analisis":
                        self.json(store.stop_analysis(parts[2]))
                        return
                    if parts[3] == "probar-credenciales":
                        self.json(store.test_credentials(parts[2], payload), 202)
                        return
                    if parts[3] == "detener-credenciales":
                        self.json(store.stop_credentials(parts[2]))
                        return
                    if parts[3] == "cruzar-vulnerabilidades":
                        self.json(store.cross_vulns(parts[2], payload), 202)
                        return
                    if parts[3] == "detener-vulnerabilidades":
                        self.json(store.stop_vulns(parts[2]))
                        return
                    if parts[3] == "delete":
                        self.json(store.delete(parts[2]))
                        return
                raise FileNotFoundError("Ruta no encontrada")
            if path in STATIC_FILES:
                filename, content_type = STATIC_FILES[path]
                self.send_bytes(200, (STATIC / filename).read_bytes(), content_type)
                return
            if path == "/api/bootstrap":
                self.json({"token": store.token, "engine": store.engine(), "migration_failures": store.migration_failures,
                           "version": __version__})
                return
            if path == "/api/jobs":
                self.json(store.list())
                return
            if path == "/api/ldap-biblioteca":
                self.json(store.ldap_biblioteca())
                return
            if (len(parts) == 4 and parts[:2] == ["api", "audits"] and re.fullmatch(r"[a-f0-9]{32}", parts[2])
                    and parts[3] == "ldap"):
                self.json(store.ldap_consultas(parts[2]))
                return
            if (len(parts) == 4 and parts[:2] == ["api", "ldap"] and re.fullmatch(r"[a-f0-9]{32}", parts[2])
                    and parts[3] == "log"):
                datos, nombre = store.ldap_descarga(parts[2])
                self.send_bytes(200, datos, "text/plain; charset=utf-8", nombre)
                return
            if path == "/api/audits":
                self.json(store.audits())
                return
            if (len(parts) == 4 and parts[:2] == ["api", "audits"] and re.fullmatch(r"[a-f0-9]{32}", parts[2])
                    and parts[3] == "socks-estado"):
                self.json(store.socks_status(parts[2]))
                return
            if (len(parts) == 4 and parts[:2] == ["api", "audits"] and re.fullmatch(r"[a-f0-9]{32}", parts[2])
                    and parts[3] == "escaneos"):
                self.json(store.scans(parts[2]))
                return
            if (len(parts) == 4 and parts[:2] == ["api", "escaneos"] and re.fullmatch(r"[a-f0-9]{32}", parts[2])
                    and parts[3] == "xml"):
                datos, nombre, tipo = store.scan_xml(parts[2])
                self.send_bytes(200, datos, tipo, nombre)
                return
            if (len(parts) == 4 and parts[:2] == ["api", "audits"] and re.fullmatch(r"[a-f0-9]{32}", parts[2])
                    and parts[3] == "dns"):
                consulta = {clave: valores[0] for clave, valores in parse_qs(urlsplit(self.path).query).items()}
                self.json(store.dns(parts[2], consulta))
                return
            if (len(parts) == 4 and parts[:2] == ["api", "audits"] and re.fullmatch(r"[a-f0-9]{32}", parts[2])
                    and parts[3] == "paquete-ia"):
                self.send_bytes(200, json.dumps(store.paquete_ia(parts[2]), ensure_ascii=False, indent=2).encode("utf-8"),
                                "application/json; charset=utf-8", "paquete-ia.json")
                return
            if path == "/api/modelos":
                self.json(store.models())
                return
            if path == "/api/version-config":
                self.json(store.version_config())
                return
            if path == "/api/ia-config":
                self.json(store.ia_config())
                return
            if path == "/api/redes":
                self.json(store.networks())
                return
            if len(parts) >= 3 and parts[:2] == ["api", "jobs"]:
                job_id = parts[2]
                if len(parts) == 3:
                    self.json(store.detail(job_id))
                    return
                if len(parts) == 4 and parts[3] == "logs":
                    self.json({"text": store.logs(job_id)})
                    return
                if len(parts) == 4 and parts[3] == "inventory":
                    self.json(store.inventory(job_id))
                    return
                if len(parts) == 5 and parts[3] == "download" and parts[4] in ("inventory-csv", "inventory-json"):
                    data = store.inventory(job_id)
                    csv = parts[4] == "inventory-csv"
                    content = inventory.csv_bytes(data) if csv else json.dumps(data, ensure_ascii=False, indent=2).encode("utf-8")
                    self.send_bytes(200, content, "text/csv; charset=utf-8" if csv else "application/json; charset=utf-8",
                                    "inventario.csv" if csv else "inventario.json")
                    return
                if len(parts) == 6 and parts[3] == "image":
                    image = store.image(job_id, int(parts[4]), int(parts[5]))
                    self.send_bytes(200, image.read_bytes(), mimetypes.guess_type(image.name)[0] or "image/png")
                    return
                if len(parts) == 6 and parts[3] == "download" and parts[4] == "captures":
                    content, filename = store.group_zip(job_id, int(parts[5]))
                    self.send_bytes(200, content, "application/zip", filename)
                    return
                if len(parts) == 5 and parts[3] == "download" and parts[4] in ("csv", "json"):
                    if parts[4] == "csv":
                        self.send_bytes(200, store.index_csv(job_id), "application/octet-stream", "indice.csv")
                        return
                    with store.lock:
                        store._meta(job_id)
                    filename = report.MANIFEST
                    artifact = store.directory(job_id) / "resultado" / filename
                    self.send_bytes(200, artifact.read_bytes(), "application/octet-stream", filename)
                    return
            raise FileNotFoundError("Ruta no encontrada")
        except FileNotFoundError as exc:
            self.json({"error": str(exc)}, 404)
        except Conflict as exc:
            self.json({"error": str(exc)}, 409)
        except (ValueError, TypeError, ParseError) as exc:
            self.json({"error": str(exc)}, 400)
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
            # El cliente cortó (en Windows, al recargar llega como WinError 10053):
            # no queda a quién responder y un 500 fallaría por el mismo socket.
            pass
        except Exception as exc:
            print(f"Error del portal: {exc}", file=sys.stderr)
            self.json({"error": "No se pudo completar la operación. Consulta la terminal del portal."}, 500)


def ensure_gowitness(explicit):
    """Sin ruta indicada, se asegura del gowitness FIJADO: lo descarga si falta o si el que hay es de otra versión."""
    if explicit:
        return
    try:
        binario = gowitness.find_gowitness(None)
    except ValueError:
        binario = None
    if binario and gowitness.installed_version(binario) == gowitness.VERSION:
        return  # ya está la versión fijada
    if binario:
        # En WSL/Kali suele haber un gowitness del PATH de otra versión que no conoce los flags que usa Keres.
        print(f"El gowitness disponible no es la versión {gowitness.VERSION} que Keres necesita; descargando el oficial…", flush=True)
    try:
        gowitness.install_gowitness(log=lambda text: print(text, flush=True))
    except ValueError as exc:
        # El portal arranca igual; el aviso del motor explica cómo instalarlo.
        print(f"Aviso: {exc}", flush=True)


# El explorador de Windows visto desde WSL: con una URL, la abre en el navegador por defecto de Windows.
EXPLORADOR_WSL = Path("/mnt/c/Windows/explorer.exe")

BANNER = r"""
    __ __
   / //_/__  ________  _____
  / ,< / _ \/ ___/ _ \/ ___/
 / /| /  __/ /  /  __(__  )
/_/ |_\___/_/   \___/____/
"""


def abrir_navegador(url):
    """Abre el portal en el navegador; desde WSL, en el de Windows, que es donde se usa.

    En WSL no suele haber un navegador de Linux por defecto. El explorador de Windows se lanza
    sin shell, por su ruta fija y con la URL del portal como único argumento.
    """
    if "microsoft" in platform.uname().release.lower() and EXPLORADOR_WSL.is_file():
        try:
            # explorer.exe devuelve 1 aunque abra la URL: su código de salida no dice nada.
            subprocess.run([str(EXPLORADOR_WSL), url], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                           timeout=10, check=False)
        except (OSError, subprocess.SubprocessError):
            pass  # la dirección ya está escrita en la terminal
        return
    webbrowser.open(url)


def serve_portal(args):
    if sys.stdout.isatty():  # adorno de terminal: fuera de un registro o una tubería
        print(BANNER, flush=True)
    report.comprobar_longitud(Path(args.datos), report.HOLGURA_DATOS)
    ensure_gowitness(args.gowitness)
    # --ollama HOST es un atajo de --ia-url HOST/v1 y manda sobre él. Con --sin-internet (o KERES_SIN_INTERNET)
    # un servidor de IA de fuera de este equipo no se admite ni como valor inicial.
    sin_internet = sin_internet_activo(True if args.sin_internet else None)  # None: decide KERES_SIN_INTERNET
    ollama = args.ollama.rstrip("/").removesuffix("/v1") if args.ollama else None  # quien escribe /v1 de más, vale
    ia_url, _ = modelo.check_url(ollama + "/v1" if ollama else args.ia_url, sin_internet)
    ollama = ollama or ollama_de(ia_url)
    if args.arrancar_ollama and ollama:
        # Antes que el portal: así su primera consulta de modelos ya encuentra a Ollama.
        _, message = modelo.ensure_running(ollama)
        if message:
            print(message, flush=True)
    store = PortalStore(args.datos, args.gowitness, args.chrome, nmap=args.nmap, model=args.modelo, ia_url=ia_url,
                        dns_dominio=args.dns_dominio, catalogo_ruta=args.catalogo or catalogo.RUTA,
                        sin_internet=sin_internet)
    try:
        server = PortalServer(("127.0.0.1", args.puerto), store)
    except Exception as exc:
        store.close()
        if isinstance(exc, OSError) and (exc.errno == errno.EADDRINUSE or getattr(exc, "winerror", None) in (10013, 10048)):
            raise ValueError(f"El puerto {args.puerto} ya está en uso, probablemente por otro portal abierto. "
                             "Ciérralo o usa --puerto con otro número.") from exc
        raise
    url = f"http://127.0.0.1:{server.server_address[1]}"
    store.actualizar_nvd_en_segundo_plano()  # ya enlazado el puerto; por detrás, como Ollama: no espera a la descarga
    print(f"\nListo: el portal está en {url}\nDatos: {store.root}\nDeja esta terminal abierta; Ctrl+C para cerrar.", flush=True)
    if args.abrir:
        abrir_navegador(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nCerrando; la captura activa terminará su subred actual.", flush=True)
    finally:
        server.server_close()
        store.close()
    return 0
