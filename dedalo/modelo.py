"""Llamada a un modelo de IA por HTTP, solo con librería estándar.

El motor habla el protocolo de OpenAI (`/v1/chat/completions`), que entienden Ollama, llama.cpp, LM Studio,
vLLM, OpenRouter, OpenAI y otros. Un servidor de este equipo (loopback) se usa sin más; cualquier otro es
«externo» y solo se usa si el operador lo ha aceptado en el portal (docs/CONTRATOS.md 0.4). Ni uno ni otro
pasan por el proxy del sistema ni siguen redirecciones.
"""

from __future__ import annotations

import http.client
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request

from . import targets

OLLAMA = "http://127.0.0.1:11434"
IA_URL = OLLAMA + "/v1"  # el /v1 de Ollama: la dirección que se propone mientras el operador no elija otra
# Modelo pequeño por defecto, que corra en equipos modestos; se cambia con --modelo, con
# DEDALO_MODELO o eligiendo otro en el portal.
DEFAULT_MODEL = "llama3.2:3b"
_MODEL_NAME = re.compile(r"[\w.:/-]{1,200}")
# La clave del servidor de IA va en una variable de entorno, nunca en la base, en el repo ni en una respuesta
# del portal. No se lee OPENAI_API_KEY ni OPENROUTER_API_KEY: una clave pensada para otro servicio no debe
# poder salir hacia el que se configure aquí por descuido.
CLAVE_IA_ENV = "DEDALO_IA_CLAVE"
MAX_RESPUESTA = 16 * 1024 * 1024  # tope de lo que se lee de un servidor de IA; una respuesta real son unos KB

# Motor opcional por API de Claude (a conciencia; los datos salen del equipo). La clave va en
# una variable de entorno, nunca en la base ni en el repo.
CLAVE_ENV = "ANTHROPIC_API_KEY"
CLAUDE_URL = "https://api.anthropic.com/v1/messages"
CLAUDE_VERSION = "2023-06-01"
CLAUDE_DEFAULT = "claude-sonnet-5-5"


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Una redirección llevaría la petición a otra dirección: se trata como un error."""

    def redirect_request(self, *args, **kwargs):
        return None


# Sin ProxyHandler, urllib usaría HTTP_PROXY o el proxy de Windows también para 127.0.0.1.
_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect)


def extraer_objeto_json(text: str) -> dict:
    """El primer objeto JSON del texto de un modelo, que puede venir entre prosa o fences.

    Lo comparten los `parse_result` de cada análisis (prioridad, fingerprint): la validación por
    campos es de cada uno, pero sacar el objeto del texto del modelo es el mismo punto frágil.
    """
    match = re.search(r"\{.*\}", text, re.DOTALL)
    if not match:
        raise ValueError("la respuesta no trae un objeto JSON")
    try:
        return json.loads(match.group(0))
    except json.JSONDecodeError as exc:
        raise ValueError(f"la respuesta no es JSON válido ({exc.msg})") from exc


def check_local(host: str) -> str:
    """Devuelve la URL si apunta a este equipo (http o https en loopback); si no, ValueError."""
    parts = urllib.parse.urlsplit(host)
    if parts.scheme not in ("http", "https") or not targets.is_local_host(parts.hostname or ""):
        raise ValueError(f"El servidor del modelo tiene que estar en este equipo (127.0.0.1, ::1 o localhost): {host}")
    return host


def check_url(url: str, sin_internet: bool = False) -> tuple[str, bool]:
    """La URL del servidor de IA sin barra final y si es externa (todo lo que no es loopback); si no vale, ValueError.

    Un servidor de otra máquina, aunque sea de la red del laboratorio, es externo: los datos salen de este
    equipo. Externo exige https (así la clave nunca viaja en claro) y no se admite con `sin_internet`. La URL no
    puede llevar usuario, contraseña, parámetros ni fragmento: la clave va en DEDALO_IA_CLAVE.
    """
    if not isinstance(url, str) or not url.strip():
        raise ValueError("Falta la dirección del servidor de IA (por ejemplo, http://127.0.0.1:11434/v1).")
    url = url.strip()
    try:
        parts = urllib.parse.urlsplit(url)
        parts.port  # un puerto fuera de rango salta aquí
    except ValueError as exc:
        raise ValueError("La dirección del servidor de IA no es válida.") from exc
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValueError("La dirección del servidor de IA tiene que empezar por http:// o https://.")
    if re.search(r"\s", parts.netloc) or parts.port == 0:
        raise ValueError("La dirección del servidor de IA no es válida: revisa el nombre y el puerto.")
    if parts.username is not None or parts.password is not None or parts.query or parts.fragment:
        raise ValueError("La dirección del servidor de IA no puede llevar usuario, contraseña, parámetros ni «#»: "
                         f"la clave va en la variable de entorno {CLAVE_IA_ENV}.")
    externo = not targets.is_local_host(parts.hostname)
    if externo and sin_internet:
        raise ValueError("Con --sin-internet, el servidor de IA tiene que estar en este equipo "
                         "(127.0.0.1, ::1 o localhost).")
    if externo and parts.scheme != "https":
        raise ValueError("Un servidor de IA que no está en este equipo tiene que ser https://: "
                         "para uno de otra máquina, abre un túnel (ssh -L) y usa 127.0.0.1.")
    return url.rstrip("/"), externo


def host_de(url: str) -> str:
    """El servidor (nombre y puerto, en minúsculas) de una URL: lo que el operador acepta si es externo."""
    return urllib.parse.urlsplit(url).netloc.lower()


def check_model(name: str, externo: bool = False) -> str:
    """Devuelve el nombre si es el de un modelo que se puede usar; si no, ValueError.

    Ollama atiende los modelos de etiqueta «cloud» o «…-cloud» (gpt-oss:120b-cloud) desde el
    mismo servidor local, pero manda la pregunta a su nube: en un servidor de este equipo se
    rechazan; en uno externo ya se sabe que los datos salen. El nombre puede llegar del
    navegador: solo se admite la forma de los de Ollama y OpenRouter (huggingface.co/org/modelo:etiqueta).
    """
    if not isinstance(name, str) or not _MODEL_NAME.fullmatch(name):
        raise ValueError(f"Nombre de modelo no válido: {str(name)[:60]!r}")
    if not externo and _cloud(name):
        raise ValueError(f"El modelo «{name}» corre en la nube de Ollama y los datos del cliente saldrían "
                         "del equipo: usa un modelo descargado.")
    return name


def _cloud(name: str) -> bool:
    tag = name.rpartition(":")[2].lower() if ":" in name else ""
    return tag == "cloud" or tag.endswith("-cloud")


def aceptado_para(url: str, aceptado: str) -> bool:
    """Si el servidor que el operador aceptó (`aceptado`, un host) es el de esta URL. La regla está solo aquí."""
    return bool(aceptado) and host_de(url) == aceptado.lower()


def check_destino(url: str, aceptado: str, sin_internet: bool) -> tuple[str, bool]:
    """La URL validada y si es externa; un servidor externo solo pasa si el operador aceptó ese servidor.

    Se llama justo antes de cada conexión, no solo al guardar el ajuste: aceptar otro servidor o cambiar
    de URL a mitad de un análisis corta el envío de la pregunta siguiente.
    """
    base, externo = check_url(url, sin_internet)
    if externo and not aceptado_para(base, aceptado):
        raise ValueError(f"Antes de usar el servidor de IA {host_de(base)}, acepta en el portal que los datos "
                         "del cliente salen de este equipo hacia él.")
    return base, externo


def clave_ia() -> str:
    """La clave del servidor de IA (DEDALO_IA_CLAVE), o vacío si no hay: los servidores locales no la piden."""
    return os.environ.get(CLAVE_IA_ENV, "").strip()


def _cabeceras() -> dict:
    """Las cabeceras de una petición: la clave, si hay, solo llega aquí tras pasar por check_destino (https o loopback)."""
    cabeceras = {"Content-Type": "application/json"}
    if clave := clave_ia():
        cabeceras["Authorization"] = f"Bearer {clave}"
    return cabeceras


def _es_timeout(exc: Exception) -> bool:
    return isinstance(exc, TimeoutError) or isinstance(getattr(exc, "reason", None), TimeoutError)


def _solo_locales(base: str, names: list[str], timeout: int) -> list[str]:
    """Quita los modelos que un servidor de este equipo no sirve de verdad en este equipo.

    Los de nombre «cloud» o «…-cloud» salen por el nombre. Un Ollama marca además, en su /api/tags (su API
    propia), los alias que sirve desde su nube con un nombre local y los que no generan texto (solo
    embeddings): /v1/models no lo dice. Si el servidor no es Ollama, no hay /api/tags y no se quita nada más.
    """
    quitar = {name for name in names if _cloud(name)}
    try:
        entries = _pedir(base.removesuffix("/v1") + "/api/tags", None, timeout)["models"]
    except (OSError, ValueError, KeyError, TypeError, http.client.HTTPException):
        entries = []
    for entry in entries if isinstance(entries, list) else []:
        if not isinstance(entry, dict) or not isinstance(entry.get("name"), str):
            continue
        capabilities = entry.get("capabilities")  # un Ollama antiguo no las dice: entonces se ofrece
        if any(key.startswith("remote") for key in entry) or (isinstance(capabilities, list) and "completion" not in capabilities):
            quitar.add(entry["name"])
    return [name for name in names if name not in quitar]


def list_models(url: str = IA_URL, timeout: int = 5, *, aceptado: str = "", sin_internet: bool = False) -> list[dict]:
    """Modelos que ofrece el servidor de IA (`GET /v1/models`), por nombre y ordenados.

    En un servidor de este equipo quedan fuera los de la nube de Ollama y los que no generan texto
    (_solo_locales). No todos los servidores ofrecen la lista: quien llama puede seguir con un nombre
    escrito a mano. Si no se puede hablar con él, ValueError.
    """
    base, externo = check_destino(url, aceptado, sin_internet)
    try:
        entries = _pedir(base + "/models", None, timeout)["data"]
        names = [entry["id"] for entry in entries if isinstance(entry, dict) and isinstance(entry.get("id"), str)
                 and _MODEL_NAME.fullmatch(entry["id"])]
    except (OSError, ValueError, KeyError, TypeError, http.client.HTTPException) as exc:
        raise ValueError(f"No se pudo hablar con el servidor de IA en {base}: {exc}. "
                         "¿Está arrancado, y la dirección acaba en /v1?") from exc
    if not externo:
        names = _solo_locales(base, names, timeout)
    return sorted(({"nombre": name} for name in names), key=lambda model: model["nombre"].lower())


def answers(url: str = IA_URL, timeout: int = 2) -> bool:
    """Si el servidor de IA de este equipo responde (uno externo, sin aceptar, ni se intenta)."""
    try:
        list_models(url, timeout)
        return True
    except ValueError:
        return False


def find_ollama() -> str | None:
    """El ejecutable de Ollama: primero donde lo deja su instalador de Windows y, si no, en el PATH.

    Uno en la carpeta actual no cuenta: en Windows, shutil.which también mira ahí, y el lanzador
    se sitúa en la carpeta del repo; un ollama.exe u ollama.cmd dejado en ella no debe ejecutarse.
    """
    local = os.environ.get("LOCALAPPDATA")
    installed = Path(local) / "Programs" / "Ollama" / "ollama.exe" if local else None
    if installed and installed.is_file():
        return str(installed)
    found = shutil.which("ollama")
    if found and Path(found).resolve().parent != Path.cwd().resolve():
        return found
    return None


def ensure_running(host: str = OLLAMA, wait: float = 20) -> tuple[bool, str]:
    """Si Ollama no responde en este equipo y está instalado, lo arranca en segundo plano.

    Devuelve si lo ha arrancado y un aviso para la terminal. Lo arranca sin modelos de la nube
    (OLLAMA_NO_CLOUD): así ni un alias local de uno de ellos saca los datos del equipo. Sigue en
    marcha al cerrar el portal, como cuando lo abre el usuario: pararlo a la fuerza podría dejar
    colgado el proceso del modelo ocupando la memoria de la GPU.
    """
    parts = urllib.parse.urlsplit(check_local(host))
    sonda = host.rstrip("/") + "/v1"  # se mira por el mismo camino por el que luego se preguntará
    if answers(sonda):
        return False, ""
    binary = find_ollama()
    if binary is None:
        return False, ("Ollama no está instalado: el portal funciona, pero la priorización con IA no estará "
                       "disponible hasta que lo instales (https://ollama.com).")
    failed = (f"No se pudo arrancar Ollama ({binary}): el portal funciona, pero la priorización con IA "
              "no estará disponible hasta que lo arranques.")
    # Donde Dédalo lo va a buscar: el puerto de --ollama o, si no lo lleva, el de su esquema.
    address = f"[{parts.hostname}]" if ":" in parts.hostname else parts.hostname
    port = parts.port or (443 if parts.scheme == "https" else 80)
    env = {**os.environ, "OLLAMA_HOST": f"{address}:{port}", "OLLAMA_NO_CLOUD": "1"}
    try:
        # Sin shell ni ventana, y en su propia sesión (en Linux, el Ctrl+C que cierra el portal no le
        # llega); su salida no hace falta: si falla, se ve en que no responde.
        process = subprocess.Popen([binary, "serve"], env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                   stderr=subprocess.DEVNULL, start_new_session=True,
                                   creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    except OSError as exc:  # por ejemplo, un antivirus que lo bloquea: el portal arranca igual
        return False, f"{failed} ({exc})"
    deadline = time.monotonic() + wait
    while time.monotonic() < deadline and process.poll() is None:
        if answers(sonda):
            return True, f"Ollama no estaba en marcha: arrancado en segundo plano en {host}, sin modelos de la nube."
        time.sleep(0.5)
    if answers(sonda):
        return False, ""  # ya estaba en marcha y tardó en contestar; el lanzado no pudo usar el puerto
    if process.poll() is None:
        return True, ("Ollama se está arrancando en segundo plano, pero tarda en responder: cuando lo haga, "
                      "vuelve a abrir la pestaña Priorización.")
    return False, failed


def _pedir(url: str, cuerpo: dict | None, timeout: int, cabeceras: dict | None = None):
    """Una petición al servidor de IA (POST con `cuerpo`, o GET sin él) y su respuesta ya leída como JSON."""
    data = json.dumps(cuerpo).encode("utf-8") if cuerpo is not None else None
    cabeceras = cabeceras or _cabeceras()
    # http.client reflejaría el valor entero de una cabecera inválida en su error (la clave, en pantalla y en la
    # terminal): se rechaza antes, sin repetirla.
    if not all(valor.isascii() and valor.isprintable() for valor in cabeceras.values()):
        raise ValueError("La clave tiene caracteres no válidos (saltos de línea o de control): revisa la variable "
                         "de entorno donde la guardaste.")
    request = urllib.request.Request(url, data=data, headers=cabeceras)
    try:
        with _OPENER.open(request, timeout=timeout) as response:
            raw = response.read(MAX_RESPUESTA + 1)
        if len(raw) > MAX_RESPUESTA:  # un servidor externo no debe poder llenar la memoria del portal
            raise ValueError("La respuesta del servidor de IA es demasiado grande.")
        return json.loads(raw)
    except urllib.error.HTTPError as exc:
        exc.close()  # un error HTTP también es una respuesta abierta; el código sigue disponible
        raise


def generate(prompt: str, model: str, url: str = IA_URL, timeout: int = 120, schema: dict | None = None, *,
             aceptado: str = "", sin_internet: bool = False) -> str:
    """Pide al servidor de IA una respuesta entera (sin streaming) y devuelve su texto.

    Un servidor externo solo se usa si `aceptado` es su host (check_destino), comprobado aquí, justo antes de
    conectar. La respuesta se pide en JSON (con `schema`, el servidor la ajusta a ese esquema) y, en local,
    sin razonamiento en voz alta: con qwen3:8b son 3 s por pregunta en vez de 28. Un 400 o un 422 (el
    servidor no admite alguno de esos campos opcionales) se repite una vez con solo `model` y `messages`:
    el prompt ya pide JSON y cada análisis valida lo que recibe. Errores de red, HTTP o JSON -> ValueError,
    sin la clave ni el cuerpo de la respuesta.
    """
    base, externo = check_destino(url, aceptado, sin_internet)
    check_model(model, externo)
    minimo = {"model": model, "messages": [{"role": "user", "content": prompt}]}
    formato = {"type": "json_schema", "json_schema": {"name": "respuesta", "schema": schema}} if schema \
        else {"type": "json_object"}
    # Temperatura 0: la misma pregunta da siempre la misma respuesta (traza de auditoría reproducible).
    completo = {**minimo, "temperature": 0, "stream": False, "response_format": formato}
    if not externo:
        completo["reasoning_effort"] = "none"  # un servidor externo puede rechazarlo (OpenAI en modelos sin razonamiento)
    try:
        try:
            cuerpo = _pedir(base + "/chat/completions", completo, timeout)
        except urllib.error.HTTPError as exc:
            if exc.code not in (400, 422):
                raise
            cuerpo = _pedir(base + "/chat/completions", minimo, timeout)
        text = cuerpo["choices"][0]["message"]["content"]
    # URLError es OSError; JSON roto es ValueError; una respuesta cortada es HTTPException.
    except (OSError, ValueError, KeyError, IndexError, TypeError, AttributeError, http.client.HTTPException) as exc:
        if _es_timeout(exc):
            raise ValueError(f"El modelo «{model}» tardó más de {timeout} s en responder. "
                             "Prueba con un modelo más pequeño.") from exc
        pista = " ¿Falta /v1 al final de la dirección?" if getattr(exc, "code", None) == 404 else ""
        raise ValueError(f"No se pudo usar el modelo «{model}» en {base}: {exc}.{pista} "
                         "¿Está arrancado el servidor y existe ese modelo?") from exc
    if not isinstance(text, str) or not text.strip():
        raise ValueError(f"El modelo «{model}» no devolvió texto. ¿Existe en el servidor, y no es de los que "
                         "solo piensan en voz alta?")
    return text


def generate_claude(prompt: str, model: str, api_key: str | None = None, timeout: int = 120,
                    schema: dict | None = None, url: str = CLAUDE_URL, sin_internet: bool = False) -> str:
    """Pide una respuesta a la API de Claude y devuelve su texto. A conciencia: los datos salen del equipo.

    La clave sale de `api_key` o de la variable de entorno; nunca de la base ni del repo. `schema` se
    acepta por paridad con generate; aquí el JSON se pide en el propio prompt y lo valida quien llama
    (fingerprint.parse_result). Con `sin_internet` no se conecta. Errores de red/HTTP/JSON -> ValueError.
    """
    if sin_internet:
        raise ValueError("Con --sin-internet no se puede usar la API de Claude: los datos saldrían del equipo.")
    clave = api_key or os.environ.get(CLAVE_ENV)
    if not clave:
        raise ValueError(f"Falta la clave de la API de Claude: define la variable de entorno {CLAVE_ENV}.")
    cuerpo = {"model": model, "max_tokens": 1024, "messages": [{"role": "user", "content": prompt}]}
    cabeceras = {"Content-Type": "application/json", "x-api-key": clave, "anthropic-version": CLAUDE_VERSION}
    try:
        respuesta = _pedir(url, cuerpo, timeout, cabeceras)
        texto = next((b.get("text") for b in respuesta.get("content", []) if b.get("type") == "text"), None)
    except (OSError, ValueError, AttributeError, http.client.HTTPException) as exc:
        if _es_timeout(exc):
            raise ValueError(f"La API de Claude tardó más de {timeout} s en responder.") from exc
        raise ValueError(f"No se pudo usar la API de Claude con «{model}»: {exc}.") from exc
    if not isinstance(texto, str):
        raise ValueError(f"La API de Claude no devolvió texto con «{model}».")
    return texto
