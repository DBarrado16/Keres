"""Salida por un túnel SOCKS5 de este equipo (docs/CONTRATOS.md 0.3).

Cuando una ficha sale por un túnel (`ssh -D`, `ssh -R`, SocksOverRDP…), el proxy de alcance
no conecta con los objetivos por su cuenta: le pide a la puerta SOCKS que lo haga desde el
otro lado. Este módulo trae lo justo, con la librería estándar:

- `direccion`: valida la puerta, que solo puede estar en este equipo.
- `saludar`: comprueba que la puerta responde y habla SOCKS5, sin pedirle ningún destino.
- `conector`: un `conectar((ip, puerto), timeout)` como `socket.create_connection` que pide a
  la puerta un CONNECT a esa IP. Nunca manda un nombre: la IP es la que juzgó el proxy.
"""

from __future__ import annotations

import errno
import ipaddress
import socket
import struct

LOCALES = ("127.0.0.1", "::1", "localhost")
# La puerta está en este equipo: si no contesta al saludo en este tiempo, no está.
ESPERA_SALUDO = 2.0

_SALUDO = b"\x05\x01\x00"   # SOCKS5, un método: sin autenticación


class TunelCaido(OSError):
    """La puerta SOCKS no responde o no habla SOCKS5: no se ha contactado con el destino."""


def direccion(texto) -> tuple[str, int]:
    """`127.0.0.1:1080`, `localhost:1080` o `[::1]:1080` -> (host, puerto); ValueError si no."""
    if not isinstance(texto, str):
        raise ValueError("La salida SOCKS se escribe como 127.0.0.1:puerto")
    texto = texto.strip()
    if texto.startswith("["):
        host, cierre, resto = texto[1:].partition("]")
        if not cierre or not resto.startswith(":"):
            raise ValueError("La salida SOCKS se escribe como 127.0.0.1:puerto o [::1]:puerto")
        puerto = resto[1:]
    else:
        host, separador, puerto = texto.rpartition(":")
        if not separador or ":" in host:
            raise ValueError("La salida SOCKS se escribe como 127.0.0.1:puerto o [::1]:puerto")
    host = host.lower()
    if host not in LOCALES:
        raise ValueError("La salida SOCKS tiene que estar en este equipo (127.0.0.1, ::1 o localhost)")
    if not puerto.isdigit() or not 1 <= int(puerto) <= 65535:
        raise ValueError("El puerto de la salida SOCKS va de 1 a 65535")
    # `localhost` como 127.0.0.1: no se resuelve en cada conexión ni se prueba antes ::1.
    return ("127.0.0.1" if host == "localhost" else host), int(puerto)


def texto(puerta: tuple[str, int]) -> str:
    """(host, puerto) -> `host:puerto`, con la IPv6 entre corchetes."""
    host, puerto = puerta
    return f"[{host}]:{puerto}" if ":" in host else f"{host}:{puerto}"


def _leer(conexion: socket.socket, n: int) -> bytes:
    datos = b""
    while len(datos) < n:
        bloque = conexion.recv(n - len(datos))
        if not bloque:
            raise ConnectionError("la puerta SOCKS cerró la conexión")
        datos += bloque
    return datos


def _abrir_puerta(puerta: tuple[str, int], timeout: float) -> socket.socket:
    """Conexión con la puerta, ya saludada. Cualquier fallo aquí es TunelCaido."""
    try:
        conexion = socket.create_connection(puerta, timeout=min(timeout, ESPERA_SALUDO))
    except OSError as error:
        raise TunelCaido(f"la puerta SOCKS {texto(puerta)} no responde: {error}") from error
    try:
        conexion.sendall(_SALUDO)
        respuesta = _leer(conexion, 2)
    except OSError as error:
        conexion.close()
        raise TunelCaido(f"la puerta SOCKS {texto(puerta)} no completó el saludo: {error}") from error
    if respuesta != b"\x05\x00":
        conexion.close()
        raise TunelCaido(f"la puerta {texto(puerta)} no acepta SOCKS5 sin contraseña")
    return conexion


def saludar(puerta: tuple[str, int], timeout: float = ESPERA_SALUDO) -> None:
    """Comprueba que la puerta responde y habla SOCKS5. No pide ningún destino."""
    _abrir_puerta(puerta, timeout).close()


# La excepción que daría `create_connection` para cada respuesta de la puerta (RFC 1928, 6); el resto, OSError.
_ERRORES = {
    0x02: lambda: PermissionError("la puerta SOCKS no permite esa conexión"),
    0x03: lambda: OSError(errno.ENETUNREACH, "red inalcanzable desde el túnel"),
    0x04: lambda: OSError(errno.EHOSTUNREACH, "equipo inalcanzable desde el túnel"),
    0x05: lambda: ConnectionRefusedError("conexión rechazada desde el túnel"),
    0x06: lambda: TimeoutError("el destino no respondió a tiempo desde el túnel"),
}


def conector(puerta: tuple[str, int]):
    """`conectar((ip, puerto), timeout)` que conecta a través de la puerta, para `proxy.Proxy`."""

    def conectar(destino: tuple[str, int], timeout: float) -> socket.socket:
        ip = ipaddress.ip_address(destino[0])     # ValueError con un nombre: nunca llega a la puerta
        # CONNECT con el tipo de dirección 1 (IPv4) o 4 (IPv6); nunca 3 (nombre).
        peticion = bytes([5, 1, 0, 1 if ip.version == 4 else 4]) + ip.packed + struct.pack(">H", int(destino[1]))
        conexion = _abrir_puerta(puerta, timeout)
        try:
            conexion.settimeout(timeout)
            conexion.sendall(peticion)
            _respuesta(conexion)
        except BaseException:
            conexion.close()
            raise
        return conexion

    return conectar


def _respuesta(conexion: socket.socket) -> None:
    """Lee la respuesta entera al CONNECT; si no es un éxito, lanza la excepción que toca."""
    try:
        version, codigo, _, atyp = _leer(conexion, 4)
        if version == 5 and codigo == 0:
            largo = _leer(conexion, 1)[0] if atyp == 3 else {1: 4, 4: 16}.get(atyp)
            if largo is None:
                raise OSError("la puerta SOCKS respondió con un tipo de dirección desconocido")
            _leer(conexion, largo + 2)     # la dirección y el puerto de salida: no se usan
    except ConnectionError as error:
        # Cerró sin responder (OpenSSH lo hace cuando no puede conectar): un fallo sin más detalle.
        raise OSError(f"la puerta SOCKS cerró sin responder: {error}") from None
    if version != 5:
        raise OSError("la puerta SOCKS respondió algo que no es SOCKS5")
    if codigo != 0:
        raise _ERRORES.get(codigo, lambda: OSError(f"la puerta SOCKS no pudo conectar (código {codigo})"))()
