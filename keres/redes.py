"""Detectar las subredes del propio equipo y lo que se alcanza por su VPN, para proponerlo como alcance.

Solo lee el propio equipo: sus interfaces (ipconfig / ip addr), su tabla de rutas (route print / ip route)
y el servicio local de Tailscale (`tailscale status --json`); no conecta con ningún objetivo.
Es una sugerencia: rellena los rangos de la ficha, que el usuario revisa.
"""

from __future__ import annotations

import ipaddress
import json
import ntpath
import os
from pathlib import Path
import re
import subprocess
import sys

_CIDR = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3}|[0-9a-fA-F:]{2,}:[0-9a-fA-F:]*)/(\d{1,3})\b")
_IPV4 = re.compile(r"IPv4\D{0,40}?(\d{1,3}(?:\.\d{1,3}){3})")   # «IPv4» es ASCII: nunca se rompe
_DOTTED = re.compile(r"\d{1,3}(?:\.\d{1,3}){3}")
_Q = f"({_DOTTED.pattern})"
# route print -4: destino, máscara, puerta (en cualquier idioma: «On-link», «En vínculo»…), interfaz, métrica.
_FILA_RUTA = re.compile(rf"^\s*{_Q}\s+{_Q}\s+\S.*?\s+{_Q}\s+\d+\s*$", re.M)
# Interfaces de VPN: por su nombre en Linux y por el nombre o la descripción del adaptador en Windows.
# Tailscale queda fuera: tiene su propia lectura, que sabe de quién es cada máquina.
_VPN_LINUX = re.compile(r"(?:tun|tap|wg|ppp|cscotun|gpd|vpn|nordlynx|proton|zt|ipsec|vti)\w*")
_VPN_WINDOWS = re.compile(r"TAP-Windows|Wintun|WireGuard|OpenVPN|Data Channel Offload|Forti|AnyConnect|Cisco|PANGP"
                          r"|GlobalProtect|Juniper|Pulse Secure|Ivanti|Check Point|SonicWall|NordLynx|ZeroTier"
                          r"|\bPPP\b|\bVPN\b", re.I)
_ADAPTADOR = re.compile(r"^(?:\S+ adapter|Adaptador (?:de )?\S+) ", re.I)   # «Adaptador desconocido X» → «X»
_DNS_TAILSCALE = ipaddress.ip_address("100.100.100.100")
_RED_DNS_TAILSCALE = ipaddress.ip_network(_DNS_TAILSCALE)


def _red(direccion: str, prefijo) -> ipaddress._BaseNetwork | None:
    try:
        return ipaddress.ip_network(f"{direccion}/{prefijo}", strict=False)
    except ValueError:
        return None


def _es_mascara(valor: str) -> bool:
    """¿Es `valor` una máscara de red (unos seguidos de ceros, como 255.255.255.0)?"""
    try:
        n = int(ipaddress.IPv4Address(valor))
    except ipaddress.AddressValueError:
        return False
    complemento = n ^ 0xFFFFFFFF
    return n != 0 and (complemento & (complemento + 1)) == 0


def cidrs(texto: str) -> list[str]:
    """CIDR de las interfaces, de la salida de ipconfig o de ip addr; sin loopback ni link-local.

    En ipconfig cada «IPv4» se empareja con la siguiente máscara reconocida por su VALOR, no por su
    etiqueta: así funciona en cualquier idioma y aunque la consola devuelva los acentos rotos.
    """
    nets = set()
    for direccion, prefijo in _CIDR.findall(texto):          # ip -o addr: 10.30.4.7/24
        nets.add(_red(direccion, prefijo))
    mascaras = [(m.start(), m.group()) for m in _DOTTED.finditer(texto) if _es_mascara(m.group())]
    for ip in _IPV4.finditer(texto):                         # ipconfig: IPv4 + su máscara, por valor
        siguiente = next((valor for pos, valor in mascaras if pos >= ip.end()), None)
        if siguiente:
            nets.add(_red(ip.group(1), siguiente))
    nets.discard(None)
    return [str(n) for n in sorted(nets, key=_clave) if not (n.is_loopback or n.is_link_local)]


def _clave(red):
    return red.version, int(red.network_address), red.prefixlen


def _entrada(red: str, tipo: str, nombre: str, *, so: str = "", dueno: str = "",
             en_linea: bool = True, ajena: bool = False) -> dict:
    """Una línea de «Detectadas por VPN». Se propone como alcance solo lo propio y en línea."""
    return {"red": red, "tipo": tipo, "nombre": nombre[:63], "so": so[:40], "dueno": dueno[:120],
            "en_linea": en_linea, "ajena": ajena, "propuesta": en_linea and not ajena}


def _orden(entrada: dict):
    return _clave(ipaddress.ip_network(entrada["red"]))


def _ruta_util(red) -> bool:
    """¿Es una red concreta a la que lleva la VPN? Fuera la ruta por defecto (y su truco 0/1 + 128/1),
    multidifusión, difusión, loopback, link-local y el DNS de Tailscale."""
    return red.prefixlen > 1 and not (red.is_multicast or red.is_reserved or red.is_loopback or red.is_link_local
                                      or red.is_unspecified or red == _RED_DNS_TAILSCALE)


def leer_tailscale(texto: str) -> tuple[list[str], list[dict]]:
    """De `tailscale status --json`: (IP propias, máquinas y subredes anunciadas por los demás nodos).

    Una máquina es ajena si su dueño (`UserID`) no es el de este equipo (un nodo compartido por otra
    persona) o si está etiquetada: los nodos etiquetados comparten un mismo UserID, así que desde un
    equipo etiquetado todos parecerían propios. Lo ajeno y lo desconectado se muestra, pero no se propone.
    """
    datos = json.loads(texto)
    if datos.get("BackendState") != "Running":
        return [], []
    yo = datos.get("Self") or {}
    propias = [str(ipaddress.ip_address(ip)) for ip in yo.get("TailscaleIPs") or []]
    usuarios = datos.get("User") or {}
    maquinas, subredes = [], {}
    for nodo in (datos.get("Peer") or {}).values():
        if nodo.get("ShareeNode"):      # nodo de alguien a quien se compartió este: `tailscale status` lo oculta
            continue
        ips = [ip for ip in map(ipaddress.ip_address, nodo.get("TailscaleIPs") or [])
               if ip != _DNS_TAILSCALE and str(ip) not in propias]
        if not ips:
            continue
        usuario = usuarios.get(str(nodo.get("UserID"))) or {}
        tags = nodo.get("Tags") or []
        dueno = ", ".join(map(str, tags)) or str(usuario.get("LoginName") or "")
        datos_nodo = {"so": str(nodo.get("OS") or ""), "en_linea": bool(nodo.get("Online")),
                      "ajena": bool(tags) or nodo.get("UserID") != yo.get("UserID"), "dueno": dueno}
        nombre = str(nodo.get("HostName") or "")
        ip = min(ips, key=lambda a: a.version)          # la IPv4 si la tiene
        maquinas.append(_entrada(str(ip), "maquina", nombre or str(ip), **datos_nodo))
        for ruta in nodo.get("PrimaryRoutes") or []:
            red = ipaddress.ip_network(ruta, strict=False)
            if _ruta_util(red):
                subredes.setdefault(str(red), _entrada(str(red), "subred", nombre, **datos_nodo))
    return propias, sorted(maquinas, key=_orden) + sorted(subredes.values(), key=_orden)


def rutas_linux(texto: str) -> list[dict]:
    """Rutas de `ip -4 route show` que salen por una interfaz de VPN (tun0, wg0…)."""
    rutas = {}
    for partes in map(str.split, texto.splitlines()):
        interfaz = partes[partes.index("dev") + 1] if "dev" in partes[:-1] else ""
        if not _VPN_LINUX.fullmatch(interfaz):
            continue
        try:
            red = ipaddress.ip_network(partes[0], strict=False)   # «10.1.2.3» es un /32
        except ValueError:
            continue                                               # «default», «blackhole …»
        if _ruta_util(red):
            rutas.setdefault(str(red), _entrada(str(red), "ruta", interfaz))
    return sorted(rutas.values(), key=_orden)


def rutas_windows(ipconfig_all: str, route_print: str) -> list[dict]:
    """Rutas de `route print -4` que salen por un adaptador de VPN, reconocido en `ipconfig /all`.

    `route print` dice la IP de la interfaz, no su nombre: el nombre sale del bloque de `ipconfig /all`
    que tiene esa IPv4. Se descartan la IP propia del adaptador y la difusión de su red.
    """
    adaptadores = {}                                     # IPv4 del adaptador de VPN → su nombre
    for bloque in re.split(r"\n(?=\S)", ipconfig_all):
        cabecera = bloque.split("\n", 1)[0].strip().rstrip(":")
        if _VPN_WINDOWS.search(bloque) and "tailscale" not in bloque.lower():
            for ip in _IPV4.findall(bloque):
                adaptadores[ip] = _ADAPTADOR.sub("", cabecera)
    filas = [(red, interfaz) for destino, mascara, interfaz in _FILA_RUTA.findall(route_print)
             if interfaz in adaptadores and _es_mascara(mascara) and (red := _red(destino, mascara))]
    difusion = {(red.broadcast_address, interfaz) for red, interfaz in filas if red.prefixlen < 31}
    rutas = {}
    for red, interfaz in filas:
        if not _ruta_util(red):
            continue
        if red.prefixlen == 32 and (str(red.network_address) == interfaz or (red.network_address, interfaz) in difusion):
            continue
        rutas.setdefault(str(red), _entrada(str(red), "ruta", adaptadores[interfaz]))
    return sorted(rutas.values(), key=_orden)


def _salida(comando: list[str], timeout: float = 10, **opciones) -> str:
    """Salida de un programa lanzado sin shell y sin ventana de consola."""
    return subprocess.run(comando, capture_output=True, text=True, timeout=timeout,
                          creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0), **opciones).stdout


def _system32(programa: str) -> str:
    # En Windows, con ruta completa: un nombre suelto se busca antes en la carpeta actual y en la de Python.
    return str(Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / programa)


def _ejecutar() -> str:
    return _salida([_system32("ipconfig.exe")] if sys.platform.startswith("win") else ["ip", "-o", "addr"])


def _ruta_tailscale() -> list[str]:
    """Dónde puede estar el CLI de Tailscale, en orden. En WSL, el de Windows (su interfaz es la del equipo)."""
    if sys.platform.startswith("win"):
        carpeta = os.environ.get("ProgramW6432") or os.environ.get("ProgramFiles") or r"C:\Program Files"
        return [ntpath.join(carpeta, "Tailscale", "tailscale.exe")]
    return ["/usr/bin/tailscale", "/mnt/c/Program Files/Tailscale/tailscale.exe"]


def _ejecutar_tailscale() -> str | None:
    """`tailscale status --json` (habla con el servicio local, no con la red), o None si no está instalado."""
    ruta = next((ruta for ruta in _ruta_tailscale() if os.path.isfile(ruta)), None)
    if ruta is None:
        return None
    # Tiempo corto: si el servicio no contesta, la sección no sale, pero el botón no se queda colgado.
    return _salida([ruta, "status", "--json"], timeout=5, encoding="utf-8", errors="replace")


def _tailscale() -> tuple[list[str], list[dict]]:
    try:
        texto = _ejecutar_tailscale()
        return leer_tailscale(texto) if texto else ([], [])
    except (OSError, ValueError, TypeError, AttributeError, subprocess.SubprocessError):
        return [], []                                    # sin Tailscale, parado o con una salida rara: sin sección


def _rutas_vpn() -> list[dict]:
    try:
        if sys.platform.startswith("win"):
            ipconfig_all = _salida([_system32("ipconfig.exe"), "/all"])
            if not _VPN_WINDOWS.search(ipconfig_all):    # sin adaptador de VPN no hay rutas que leer
                return []
            return rutas_windows(ipconfig_all, _salida([_system32("route.exe"), "print", "-4"]))
        return rutas_linux(_salida(["ip", "-4", "route", "show"]))
    except (OSError, ValueError, subprocess.SubprocessError):
        return []


def detectar() -> list[str]:
    """Las subredes del equipo, o lista vacía si no se pudieron leer (se teclea a mano)."""
    try:
        return cidrs(_ejecutar())
    except (OSError, ValueError, subprocess.SubprocessError):
        return []


def detectar_todo() -> dict:
    """{"redes": subredes del equipo, "vpn": lo que se alcanza por la VPN (Tailscale y rutas de VPN)}.

    La interfaz de Tailscale no se propone como red del equipo: da la IP propia o el /10 entero, con las
    máquinas de otros dentro. La red de una interfaz de VPN (tun0, el adaptador TAP…) sale solo en `vpn`,
    con su origen, y no también como red del equipo. En cambio, una subred que anuncia otro nodo de
    Tailscale y que es la misma que la del equipo se queda como red del equipo, que es lo que es.
    """
    propias, tailscale = _tailscale()
    rutas = _rutas_vpn()
    de_vpn = {entrada["red"] for entrada in rutas}
    locales = [red for red in detectar() if red not in de_vpn
               and not any(ipaddress.ip_address(ip) in ipaddress.ip_network(red) for ip in propias)]
    unicas = {}
    for entrada in tailscale + rutas:
        if entrada["red"] not in locales:
            unicas.setdefault(entrada["red"], entrada)
    return {"redes": locales, "vpn": list(unicas.values())}
