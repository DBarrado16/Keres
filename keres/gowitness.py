"""Integración con gowitness v3 sin shell y con rutas SQLite relativas."""

from __future__ import annotations

import hashlib
import os
import json
import platform
import re
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
from urllib.parse import urlsplit, urlunsplit
import urllib.request

DB_NAME = "gowitness.sqlite3"
SHOTS_DIR = "capturas"
URLS_FILE = "urls.txt"
LOG_NAME = "gowitness.log"
# Segunda pasada con el otro motor para las URL cuya página cargó pero no dio imagen.
RETRY_URLS = "urls-reintento.txt"
RETRY_LOG = "gowitness-reintento.log"
# Pasada con el otro esquema (http<->https) para las URL que fallan como si el esquema
# fuera el equivocado. Va antes del reintento con el otro motor.
SCHEME_URLS = "urls-esquema.txt"
SCHEME_LOG = "gowitness-esquema.log"
SCHEME_ERRORS = ("ERR_EMPTY_RESPONSE", "ERR_INVALID_HTTP_RESPONSE", "ERR_CONNECTION_RESET",
                 "ERR_CONNECTION_CLOSED", "ERR_SSL_PROTOCOL_ERROR", "ERR_SSL_VERSION_OR_CIPHER_MISMATCH")
LOGS = (LOG_NAME, SCHEME_LOG, RETRY_LOG)
# Registros del proxy de alcance (lo que cortó o no pudo conectar), uno por pasada.
PROXY_LOG = "proxy.jsonl"
SCHEME_PROXY_LOG = "proxy-esquema.jsonl"
RETRY_PROXY_LOG = "proxy-reintento.jsonl"
PROXY_LOGS = (PROXY_LOG, SCHEME_PROXY_LOG, RETRY_PROXY_LOG)
# Motores de gowitness para manejar el navegador. chromedp se queda sin imagen en
# páginas que gorod captura (probado con scanme.nmap.org y una espera de 3 s o
# más); esas las cubre el reintento con gorod.
DRIVERS = ("chromedp", "gorod")  # el primero es el de por defecto (chromedp desde el 2026-11-16)
GRAB_FAILED = "could not grab screenshot"
WITNESS_FAILED = "failed to witness target"
PROJECT_ROOT = Path(__file__).resolve().parent.parent

VERSION = "3.2.0"
RELEASE_URL = "https://github.com/sensepost/gowitness/releases/download/{version}/{name}"
# Huellas SHA-256 que publica GitHub para cada binario oficial de la versión
# fijada. Al cambiar de versión hay que actualizarlas y repetir la integración, y
# comprobar que leakless_blocked sigue reconociendo el error de arranque de gorod.
RELEASES = {
    ("windows", "amd64"): ("gowitness-3.2.0-windows-amd64.exe", "6aaa0cfedd255685824402bad07a295013919d4417af06431978214cd4402f4c"),
    ("windows", "arm64"): ("gowitness-3.2.0-windows-arm64.exe", "c0cc196fa7650c06250009160586b407e70ce3ff00d37edbba71cfa26758630a"),
    ("linux", "amd64"): ("gowitness-3.2.0-linux-amd64", "d315bf505691ea64a87f6231a757acfee0a94c024ab3531f35b3c52dad15895e"),
    ("linux", "arm64"): ("gowitness-3.2.0-linux-arm64", "bea4bc2b7935909267540ab75b23fe840aa0ac971dd743a7300ed967449addf3"),
    ("linux", "arm"): ("gowitness-3.2.0-linux-arm", "bee9838858c51fe82b8375c4744b447cf2115c5a20db0893c7588e90ba42dd2e"),
    ("darwin", "amd64"): ("gowitness-3.2.0-darwin-amd64", "d4112b293d708ad92a1a22eec8c8164d2f267cc59a77ce90a982715c46a2f8bc"),
    ("darwin", "arm64"): ("gowitness-3.2.0-darwin-arm64", "30122eaca82ef08ad325cc2230d4e41ba0304f391cda0f86f40748cba987de6f"),
}
MAX_DOWNLOAD = 200 * 1024 * 1024


def _executable(explicit: str) -> str:
    path = Path(explicit).expanduser()
    if path.is_file():
        return str(path.resolve())
    found = shutil.which(explicit)
    if found:
        return str(Path(found).resolve())
    raise ValueError(f"No existe el ejecutable: {explicit}")


def local_binary() -> Path:
    return PROJECT_ROOT / "bin" / ("gowitness.exe" if os.name == "nt" else "gowitness")


def find_gowitness(explicit: str | None) -> str:
    if explicit:
        return _executable(explicit)
    local = local_binary()
    if local.is_file():
        return str(local)
    found = shutil.which("gowitness")
    # Uno en la carpeta actual no cuenta: en Windows shutil.which también mira ahí, y el lanzador
    # se sitúa en la del repo; un gowitness.exe dejado en ella no debe ejecutarse (como en modelo.find_ollama).
    if found and Path(found).resolve().parent != Path.cwd().resolve():
        return str(Path(found).resolve())
    raise ValueError("No encuentro gowitness v3. Ejecuta «python -m keres instalar», déjalo en bin/ o en el PATH, o usa --gowitness.")


def installed_version(binary: str) -> str | None:
    """La versión que dice `gowitness version` (p. ej. '3.2.0'), o None si no se puede leer."""
    try:
        resultado = subprocess.run([binary, "version"], capture_output=True, text=True, timeout=10,
                                   creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    except (OSError, subprocess.SubprocessError):
        return None
    encontrado = re.search(r"\d+\.\d+\.\d+", (resultado.stdout or "") + (resultado.stderr or ""))
    return encontrado.group(0) if encontrado else None


def release_for_this_system() -> tuple[str, str]:
    system = platform.system().lower()
    machine = platform.machine().lower()
    arch = {"amd64": "amd64", "x86_64": "amd64", "arm64": "arm64", "aarch64": "arm64"}.get(machine)
    if arch is None and machine.startswith("arm"):
        arch = "arm"
    if (system, arch) not in RELEASES:
        raise ValueError(f"No hay un gowitness {VERSION} oficial para {platform.system()} {platform.machine()}; instálalo a mano.")
    return RELEASES[(system, arch)]


def sha256_of(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as file:
        while chunk := file.read(1 << 20):
            digest.update(chunk)
    return digest.hexdigest()


def install_gowitness(destination: str | Path | None = None, log=print) -> str:
    """Descarga el binario oficial fijado y solo lo instala si su SHA-256 coincide."""
    name, expected = release_for_this_system()
    target = Path(destination) if destination else local_binary()
    target.parent.mkdir(parents=True, exist_ok=True)
    partial = target.with_name(target.name + ".descarga")
    url = RELEASE_URL.format(version=VERSION, name=name)
    log(f"Descargando gowitness {VERSION} ({name}) desde GitHub...")
    digest, size = hashlib.sha256(), 0
    terminal = sys.stdout.isatty()  # el avance, solo en una terminal: en un registro serían decenas de líneas
    try:
        with urllib.request.urlopen(url, timeout=60) as response, partial.open("wb") as output:
            total = int(response.headers.get("Content-Length") or 0) if terminal else 0
            while chunk := response.read(1 << 20):
                size += len(chunk)
                if size > MAX_DOWNLOAD:
                    raise ValueError("La descarga de gowitness es mayor de lo esperado; se descarta.")
                digest.update(chunk)
                output.write(chunk)
                if terminal:
                    hecho = f"{size >> 20} MB de {total >> 20} MB ({size * 100 // total} %)" if total else f"{size >> 20} MB"
                    print(f"\r  {hecho}", end="", flush=True)
        if terminal:
            print(flush=True)
        if digest.hexdigest() != expected:
            raise ValueError("La huella SHA-256 del gowitness descargado no coincide con la oficial; se descarta.")
        if os.name != "nt":
            partial.chmod(0o755)
        partial.replace(target)
    except OSError as exc:
        raise ValueError(f"No se pudo descargar gowitness: {exc}. Descárgalo a mano (ver README).") from exc
    finally:
        partial.unlink(missing_ok=True)
    log(f"gowitness {VERSION} verificado e instalado en {target}")
    return str(target)


def find_chrome(explicit: str | None) -> str:
    """Navegador instalado con el que captura gowitness; sin ninguno, ValueError.

    Nunca se deja que gowitness descargue el suyo: su Chromium no trae una huella fijada.
    """
    if explicit:
        return _executable(explicit)
    if os.name == "nt":
        for base, suffix in [
            ("ProgramFiles", "Google/Chrome/Application/chrome.exe"),
            ("ProgramFiles(x86)", "Google/Chrome/Application/chrome.exe"),
            ("LOCALAPPDATA", "Google/Chrome/Application/chrome.exe"),
        ]:
            if os.environ.get(base):
                path = Path(os.environ[base]) / suffix
                if path.is_file():
                    return str(path.resolve())
        # Chromium headless evita bloqueos de CaptureScreenshot observados
        # con Edge. Aprovechar instalaciones existentes sin descargar nada.
        if local := os.environ.get("LOCALAPPDATA"):
            shells = Path(local, "ms-playwright").glob("chromium_headless_shell-*/chrome-headless-shell-win64/chrome-headless-shell.exe")
            for path in sorted(shells, key=lambda p: int(p.parents[1].name.rsplit("-", 1)[-1]) if p.parents[1].name.rsplit("-", 1)[-1].isdigit() else 0, reverse=True):
                if path.is_file():
                    return str(path.resolve())
        for base in ("ProgramFiles(x86)", "ProgramFiles"):
            if os.environ.get(base):
                path = Path(os.environ[base]) / "Microsoft/Edge/Application/msedge.exe"
                if path.is_file():
                    return str(path.resolve())
    for name in ("google-chrome", "google-chrome-stable", "chromium", "chromium-browser"):
        if found := shutil.which(name):
            return str(Path(found).resolve())
    raise ValueError("No se encuentra Chrome, Chromium ni Edge instalado. Instala uno o indica su ruta con "
                     "--chrome: Keres no deja que gowitness descargue un navegador sin verificar.")


class GorodBlocked(subprocess.CalledProcessError):
    """gorod no llegó a arrancar porque el sistema no dejó ejecutar leakless; no conectó con nadie."""

    def __init__(self, returncode, cmd, reason: str):
        super().__init__(returncode, cmd)
        self.reason = reason


def scan_subnet(binary: str, workdir: str | Path, urls: list[str], opts: dict,
                urls_file: str = URLS_FILE, log_name: str = LOG_NAME) -> None:
    """Captura las URL en la base de la subred; una segunda pasada añade filas a la misma base.

    Lanza GorodBlocked si gorod no pudo arrancar por leakless.
    """
    directory = Path(workdir)
    driver = opts.get("driver") or DRIVERS[0]
    (directory / SHOTS_DIR).mkdir(parents=True, exist_ok=True)
    # gowitness expande a 80 Y 443 las URLs sin puerto explícito. Escribirlo
    # siempre, incluso para los puertos estándar, limita la captura a nmap.
    exact_urls = [explicit_port(url) for url in urls]
    (directory / urls_file).write_text("\n".join(exact_urls) + "\n", encoding="utf-8")
    cmd = [
        binary, "scan", "file", "-f", urls_file,
        "--write-db", "--write-db-uri", f"sqlite://{DB_NAME}",
        "-s", SHOTS_DIR, "-t", str(opts["threads"]), "-T", str(opts["timeout"]),
        "--delay", str(opts["delay"]), "--screenshot-format", opts["format"],
        "--driver", driver,
        "--log-scan-errors", "--no-log-color",
    ]
    if opts.get("chrome"):
        cmd += ["--chrome-path", opts["chrome"]]
    if opts.get("fullpage"):
        cmd.append("--screenshot-fullpage")
    if opts.get("proxy"):
        cmd += ["--chrome-proxy", opts["proxy"]]
    environment = os.environ.copy()
    if os.name == "nt" and Path(opts.get("chrome") or "").name.lower() == "msedge.exe":
        # Edge se relanza al heredar capas de compatibilidad y pierde el canal
        # DevTools que espera gowitness. El ajuste solo afecta a este proceso.
        environment.pop("__COMPAT_LAYER", None)
    try:
        with (directory / log_name).open("w", encoding="utf-8") as log:
            subprocess.run(cmd, cwd=directory, check=True, stdout=log, stderr=subprocess.STDOUT, env=environment)
    except subprocess.CalledProcessError as exc:
        reason = leakless_blocked(directory / log_name) if driver == "gorod" else None
        if reason is None:
            raise
        raise GorodBlocked(exc.returncode, exc.cmd, reason) from exc


def other_driver(driver: str) -> str:
    return DRIVERS[1] if driver == DRIVERS[0] else DRIVERS[0]


def retry_candidates(directory: Path, urls: list[str]) -> list[str]:
    """URL cuya página respondió pero el navegador no pudo sacar la imagen.

    Solo ese fallo se reintenta con el otro motor: un error de conexión o de
    carga se repetiría igual y solo alargaría la subred.
    """
    failed = {key for name in (LOG_NAME, SCHEME_LOG)
              for key, kind, _ in _log_errors(Path(directory) / name) if kind == GRAB_FAILED}
    captured = read_results(Path(directory) / DB_NAME)
    return [url for url in urls if normalize_url(url) in failed and normalize_url(url) not in captured]


def other_scheme(url: str) -> str:
    """La misma IP:puerto con el otro esquema (http<->https).

    El puerto estándar del esquema original pasa a explícito: http://ip/ es el
    puerto 80, y https://ip/ sería el 443, otro puerto distinto.
    """
    parts = urlsplit(explicit_port(url))
    scheme = "https" if parts.scheme == "http" else "http"
    return urlunsplit((scheme, parts.netloc, parts.path or "/", parts.query, ""))


def find_result(found: dict, url: str) -> dict | None:
    """Resultado de la URL del objetivo o, si no hay, el de su otro esquema (pasada de esquema)."""
    return found.get(normalize_url(url)) or found.get(normalize_url(other_scheme(url)))


def find_error(errors: dict, url: str) -> str | None:
    """Error de la URL del objetivo; prevalece el del otro esquema, que es el de la última pasada."""
    return errors.get(normalize_url(other_scheme(url))) or errors.get(normalize_url(url))


def scheme_candidates(directory: Path, urls: list[str]) -> list[str]:
    """URL con el otro esquema para las que fallaron como si el esquema fuera el equivocado.

    Solo parte de `urls` (objetivos ya filtrados por alcance), nunca de lo que diga
    el log: un error de una URL que no es objetivo no genera ninguna candidata.
    """
    wrong = {key for key, kind, message in _log_errors(Path(directory) / LOG_NAME)
             if kind == WITNESS_FAILED and any(error in message for error in SCHEME_ERRORS)}
    if not wrong:
        return []
    captured = read_results(Path(directory) / DB_NAME)
    return [other_scheme(url) for url in urls if normalize_url(url) in wrong and normalize_url(url) not in captured]


def leakless_blocked(log_path: Path) -> str | None:
    """Motivo por el que el sistema no dejó ejecutar leakless; None si gowitness falló por otra cosa.

    gorod lanza el navegador a través de leakless, un ayudante que extrae en la carpeta
    temporal, y hay antivirus que lo bloquean: gowitness no llega a arrancar. El error sale
    en una caja partida en líneas y en el idioma del sistema, así que se busca en el texto
    sin cortes. Devuelve "" si un corte dentro del nombre impide leer el motivo.
    """
    try:
        words = log_path.read_text(encoding="utf-8", errors="replace").split()
    except OSError:
        return None
    if not re.search(r"fork/exec.{0,300}?leakless(?:\.exe)?:", "".join(words)):
        return None
    reason = re.search(r"leakless(?:\.exe)?: (.{1,300})", " ".join(words))
    return reason[1] if reason else ""


def explicit_port(url: str) -> str:
    parts = urlsplit(url)
    if parts.port is not None:
        return url
    port = {"http": 80, "https": 443}[parts.scheme]
    return urlunsplit((parts.scheme, f"{parts.netloc}:{port}", parts.path or "/", parts.query, ""))


def normalize_url(url: str) -> str:
    parts = urlsplit(url)
    host = parts.hostname or ""
    if ":" in host:
        host = f"[{host}]"
    port = parts.port
    if port and (parts.scheme, port) not in (("http", 80), ("https", 443)):
        host += f":{port}"
    return urlunsplit((parts.scheme.lower(), host.lower(), parts.path or "/", parts.query, ""))


def _log_errors(path: Path):
    """(URL normalizada, tipo de fallo, mensaje) de cada error de un registro de gowitness."""
    try:
        with path.open(encoding="utf-8", errors="replace") as log:
            for line in log:
                match = re.search(rf'({WITNESS_FAILED}|{GRAB_FAILED}) target=(\S+) err=("(?:[^"\\]|\\.)*")', line)
                if not match:
                    continue
                try:
                    yield normalize_url(match[2]), match[1], json.loads(match[3])
                except (ValueError, KeyError):
                    continue
    except OSError:
        return


def _destino(url: str) -> str | None:
    """`host:puerto` de una URL como lo anota el proxy (IPv6 entre corchetes), en minúsculas.

    El puerto, si no viene, es el del esquema; None si la URL no lleva a un host (data:, blob:…).
    """
    try:
        parts = urlsplit(url)
        port = parts.port or {"http": 80, "ws": 80, "https": 443, "wss": 443}.get(parts.scheme.lower())
    except ValueError:
        return None
    host = (parts.hostname or "").lower()
    if not host or not port:
        return None
    return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"


def _proxy_lines(directory: Path):
    """Cada línea legible de los registros del proxy de la subred; una a medias se salta."""
    for name in PROXY_LOGS:
        try:
            with (Path(directory) / name).open(encoding="utf-8", errors="replace") as log:
                for line in log:
                    try:
                        item = json.loads(line)
                    except ValueError:
                        continue
                    if isinstance(item, dict) and isinstance(item.get("destino"), str):
                        yield item
        except OSError:
            continue


def read_failures(directory: Path) -> dict[str, str]:
    """`ip:puerto` -> por qué el proxy no pudo conectar (rechazada | sin_respuesta | denegada | inalcanzable | error)."""
    return {item["destino"].lower(): item["fallo"] for item in _proxy_lines(directory)
            if isinstance(item.get("fallo"), str)}


def read_blocked(directory: Path) -> tuple[dict[str, list[dict]], list[dict]]:
    """Lo que el proxy cortó: (URL normalizada de cada página -> sus cortes, cortes sin página).

    Un corte es de una página si alguna petición suya en `network_logs` fue a ese `host:puerto`;
    puede serlo de varias. Sin registros del proxy no se abre la base: las salidas antiguas
    quedan como estaban.
    """
    cuts = {}
    for item in _proxy_lines(directory):
        if "fallo" not in item and isinstance(item.get("motivo"), str):
            cut = {"destino": item["destino"], "ip": item.get("ip"), "puerto": item.get("puerto"), "motivo": item["motivo"]}
            cuts.setdefault((item["destino"].lower(), item["motivo"]), cut)
    if not cuts:
        return {}, []
    requests = []
    path = (Path(directory) / DB_NAME).resolve()
    if path.is_file():
        con = sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)
        try:
            requests = con.execute(
                "SELECT results.url, network_logs.url FROM network_logs "
                "JOIN results ON results.id = network_logs.result_id ORDER BY network_logs.id").fetchall()
        except sqlite3.OperationalError:  # base de una gowitness sin network_logs
            requests = []
        finally:
            con.close()
    asked: dict[str, set[str]] = {}
    for page, request in requests:
        if page and request and (destination := _destino(request)):
            asked.setdefault(normalize_url(page), set()).add(destination)
    by_page, unmatched = {}, []
    for (destination, _), cut in cuts.items():
        pages = [page for page, destinations in asked.items() if destination in destinations]
        for page in pages:
            by_page.setdefault(page, []).append(cut)
        if not pages:
            unmatched.append(cut)
    return by_page, unmatched


# Con el proxy, un puerto cerrado o caído llega a Chrome como fallo del túnel; el mensaje
# recupera el código que habría dado sin proxy, según lo que anotó el proxy al conectar.
_TUNNEL_ERRORS = ("net::ERR_TUNNEL_CONNECTION_FAILED", "net::ERR_HTTP_RESPONSE_CODE_FAILURE")
_DIRECT_ERRORS = {"rechazada": "net::ERR_CONNECTION_REFUSED", "sin_respuesta": "net::ERR_CONNECTION_TIMED_OUT",
                  "denegada": "net::ERR_NETWORK_ACCESS_DENIED", "inalcanzable": "net::ERR_ADDRESS_UNREACHABLE"}


# La puerta SOCKS de la ficha no respondió: el fallo es del túnel del auditor, no del objetivo.
SOCKS_DOWN = ("El túnel SOCKS de la ficha no respondió (ERR_TUNNEL_CONNECTION_FAILED). "
              "Comprueba que sigue abierto.")


def _without_proxy(message: str, url: str, failures: dict[str, str]) -> str:
    failure = failures.get(_destino(url) or "")
    if failure == "tunel" and any(error in message for error in _TUNNEL_ERRORS):
        return SOCKS_DOWN
    direct = _DIRECT_ERRORS.get(failure)
    if direct is None:
        return message
    for error in _TUNNEL_ERRORS:
        if error in message:
            return message.replace(error, direct)
    return message


HTTP_ERROR_NO_PAGE = "ERR_HTTP_RESPONSE_CODE_FAILURE"


def answered_without_page(error: str, url: str, failures: dict[str, str]) -> bool:
    """El servidor contestó con un código de error HTTP y sin página: no hay nada que capturar y no es una incidencia.

    Con el proxy de alcance, Chrome da ese mismo error cuando falla el túnel; si el proxy anotó un fallo hacia ese
    `ip:puerto` (`read_failures`), sí es una incidencia."""
    if HTTP_ERROR_NO_PAGE not in (error or ""):
        return False
    return not any(failures.get(_destino(u) or "") for u in (url, other_scheme(url)))


def read_errors(directory: Path) -> dict[str, str]:
    """Recuperar el error de cada URL, también para ejecuciones antiguas.

    Si la URL se reintentó, prevalece el error de la última pasada: la del otro
    esquema, o la del otro motor.
    """
    errors = {}
    failures = read_failures(directory)
    for name, prefix in ((LOG_NAME, ""), (SCHEME_LOG, "Ni http ni https respondieron: "),
                         (RETRY_LOG, "También sin imagen al reintentar con el otro motor: ")):
        for key, _, message in _log_errors(Path(directory) / name):
            message = _without_proxy(message, key, failures)
            if "ERR_NETWORK_ACCESS_DENIED" in message:
                message = "Acceso a la red denegado (ERR_NETWORK_ACCESS_DENIED). Comprueba que el portal se haya iniciado con acceso a la red/VPN."
            elif "ERR_INVALID_AUTH_CREDENTIALS" in message:
                message = "El servidor requiere autenticación HTTP (ERR_INVALID_AUTH_CREDENTIALS). El motor no utiliza las credenciales guardadas en tu navegador."
            errors[key] = prefix + message
    return errors


def screenshot_path(directory: Path, filename: str) -> Path:
    """Los nombres que vienen de la base nunca pueden salir de capturas/."""
    base = (directory / SHOTS_DIR).resolve()
    path = (base / filename).resolve()
    if not filename or not path.is_relative_to(base) or path == base:
        raise ValueError(f"Ruta de captura inválida: {filename!r}")
    return path


def read_results(db_path: str | Path) -> dict[str, dict]:
    """URL original normalizada -> resultado con fichero de captura existente."""
    path = Path(db_path).resolve()
    if not path.is_file():
        return {}
    con = sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)
    con.row_factory = sqlite3.Row
    try:
        rows = con.execute(
            "SELECT url, final_url, response_code, title, filename FROM results "
            "WHERE failed = 0 ORDER BY id"
        ).fetchall()
    finally:
        con.close()
    results = {}
    for row in rows:
        item = dict(row)
        if not item["filename"]:
            continue
        shot = screenshot_path(path.parent, item["filename"])
        if shot.is_file() and shot.stat().st_size:
            results[normalize_url(item["url"])] = item
    return results


def read_fingerprint(db_path: str | Path) -> dict[str, dict]:
    """URL original normalizada -> datos para estimar producto/versión: cabeceras, tecnologías, TLS y HTML.

    Lee lo que gowitness ya guarda (tablas results/headers/technologies/tls/tls_san_lists). Solo
    lectura; si la base no existe o no tiene resultados, devuelve {}. No conecta con el objetivo:
    trabaja sobre lo ya capturado en disco.
    """
    path = Path(db_path).resolve()
    if not path.is_file():
        return {}
    con = sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)
    con.row_factory = sqlite3.Row
    try:
        results = con.execute(
            "SELECT id, url, final_url, response_code, title, html FROM results ORDER BY id"
        ).fetchall()
        headers = con.execute("SELECT result_id, key, value FROM headers").fetchall()
        techs = con.execute("SELECT result_id, value FROM technologies").fetchall()
        try:
            tls_rows = con.execute("SELECT id, result_id, subject_name, issuer FROM tls").fetchall()
            sans = con.execute("SELECT tls_id, value FROM tls_san_lists").fetchall()
        except sqlite3.OperationalError:  # bases de gowitness sin esas tablas (versión antigua)
            tls_rows, sans = [], []
    finally:
        con.close()
    by_result_headers: dict[int, dict[str, str]] = {}
    for row in headers:
        by_result_headers.setdefault(row["result_id"], {})[row["key"]] = row["value"]
    by_result_techs: dict[int, list[str]] = {}
    for row in techs:
        by_result_techs.setdefault(row["result_id"], []).append(row["value"])
    by_tls_san: dict[int, list[str]] = {}
    for row in sans:
        by_tls_san.setdefault(row["tls_id"], []).append(row["value"])
    by_result_tls: dict[int, dict] = {}
    for row in tls_rows:
        by_result_tls[row["result_id"]] = {"subject": row["subject_name"] or "", "issuer": row["issuer"] or "",
                                           "san": by_tls_san.get(row["id"], [])}
    out = {}
    for row in results:
        out[normalize_url(row["url"])] = {
            "final_url": row["final_url"] or "",
            "response_code": row["response_code"],
            "title": row["title"] or "",
            "headers": by_result_headers.get(row["id"], {}),
            "technologies": by_result_techs.get(row["id"], []),
            "tls": by_result_tls.get(row["id"], {}),
            "html": row["html"] or "",
        }
    return out


def merge(binary: str, sources: list[str | Path], output: str | Path) -> None:
    path = Path(output).resolve()
    if path.exists():
        raise ValueError(f"La base de destino ya existe: {path}")
    cmd = [binary, "report", "merge", "--output-file", path.name, "--no-log-color"]
    for source in sources:
        cmd += ["--source-file", str(Path(source).resolve())]
    with (path.parent / "merge.log").open("w", encoding="utf-8") as log:
        subprocess.run(cmd, cwd=path.parent, check=True, stdout=log, stderr=subprocess.STDOUT)


def serve(binary: str, workdir: str | Path, host: str, port: int) -> None:
    cmd = [binary, "report", "server", "--db-uri", f"sqlite://{DB_NAME}",
           "--screenshot-path", SHOTS_DIR, "--host", host, "--port", str(port)]
    subprocess.run(cmd, cwd=workdir, check=True)
