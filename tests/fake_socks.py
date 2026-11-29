"""Servidor SOCKS5 falso para las pruebas: anota lo que recibe y contesta lo que se le pida.

No resuelve nombres ni conecta con nada fuera de 127.0.0.1: en modo reenvío solo admite
destinos locales, los servidores de la propia prueba.
"""

from __future__ import annotations

import ipaddress
import socket
import socketserver
import struct
import threading

ESPERA = 5


def _leer(conexion: socket.socket, n: int) -> bytes:
    datos = b""
    while len(datos) < n:
        bloque = conexion.recv(n - len(datos))
        if not bloque:
            raise ConnectionError("cerrada")
        datos += bloque
    return datos


def _bombear(origen: socket.socket, destino: socket.socket) -> None:
    try:
        while datos := origen.recv(65536):
            destino.sendall(datos)
    except OSError:
        pass
    finally:
        try:
            destino.shutdown(socket.SHUT_WR)
        except OSError:
            pass


class FalsoSocks:
    """SOCKS5 en 127.0.0.1:<puerto libre>.

    - `saludo`: "ok" (acepta sin contraseña), "mudo" (no contesta), "basura" (contesta otra cosa),
      "sin_metodo" (05 FF: ningún método aceptable) o "cerrar" (cierra sin contestar: un túnel caído
      que falla al instante, sin los ~2 s que Windows tarda en dar por rechazado un puerto sin nadie).
    - `respuesta`: código REP para cada CONNECT (0 = éxito), "mudo" (no contesta) o "cerrar" (cierra sin responder).
    - Con `respuesta=0` y `reenviar=True`, conecta con el destino pedido (solo 127.0.0.1 o ::1) y reenvía bytes.
    - `recibido`: lista de lo que llegó, en orden: {"saludo": bytes} y {"atyp", "host", "puerto"}.
    """

    def __init__(self, saludo="ok", respuesta=0, reenviar=True, atyp_respuesta=1, puerto=0, redirigir=None):
        self.saludo, self.respuesta, self.reenviar, self.atyp_respuesta = saludo, respuesta, reenviar, atyp_respuesta
        # Como un túnel a otra red: un CONNECT a una de estas IP llega a la IP local que se indique.
        self.redirigir = dict(redirigir or {})
        self.recibido: list[dict] = []
        self.cerrojo = threading.Lock()
        falso = self

        class Atencion(socketserver.BaseRequestHandler):
            def handle(self):
                falso._atender(self.request)

        self.servidor = socketserver.ThreadingTCPServer(("127.0.0.1", puerto), Atencion)
        self.servidor.daemon_threads = True
        self.hilo = threading.Thread(target=self.servidor.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        self.hilo.start()

    @property
    def direccion(self) -> tuple[str, int]:
        return "127.0.0.1", self.servidor.server_address[1]

    @property
    def texto(self) -> str:
        return "%s:%d" % self.direccion

    def conexiones(self) -> list[dict]:
        with self.cerrojo:
            return [item for item in self.recibido if "atyp" in item]

    def _anotar(self, item: dict) -> None:
        with self.cerrojo:
            self.recibido.append(item)

    def _respuesta_ok(self, codigo: int) -> bytes:
        if self.atyp_respuesta == 4:
            return bytes([5, codigo, 0, 4]) + b"\0" * 16 + b"\0\0"
        if self.atyp_respuesta == 3:
            return bytes([5, codigo, 0, 3, 9]) + b"localhost" + b"\0\0"
        return bytes([5, codigo, 0, 1, 127, 0, 0, 1, 0, 0])

    def _atender(self, conexion: socket.socket) -> None:
        conexion.settimeout(ESPERA)
        try:
            cabecera = _leer(conexion, 2)
            metodos = _leer(conexion, cabecera[1])
            self._anotar({"saludo": cabecera + metodos})
            if self.saludo == "cerrar":
                return
            if self.saludo == "mudo":
                conexion.recv(1)    # espera a que el otro lado se rinda
                return
            if self.saludo == "basura":
                conexion.sendall(b"HTTP/1.1 400 Bad Request\r\n\r\n")
                return
            if self.saludo == "sin_metodo":
                conexion.sendall(b"\x05\xff")
                return
            conexion.sendall(b"\x05\x00")
            peticion = conexion.recv(4)
            if len(peticion) < 4:
                return      # solo era el saludo
            atyp = peticion[3]
            if atyp == 1:
                host = str(ipaddress.IPv4Address(_leer(conexion, 4)))
            elif atyp == 4:
                host = str(ipaddress.IPv6Address(_leer(conexion, 16)))
            else:
                host = _leer(conexion, _leer(conexion, 1)[0]).decode("latin-1")
            puerto = struct.unpack(">H", _leer(conexion, 2))[0]
            self._anotar({"atyp": atyp, "host": host, "puerto": puerto})
            if self.respuesta == "mudo":
                conexion.recv(1)
                return
            if self.respuesta == "cerrar":
                return
            if self.respuesta != 0:
                conexion.sendall(self._respuesta_ok(self.respuesta))
                return
            real = self.redirigir.get(host, host)
            if not self.reenviar or real not in ("127.0.0.1", "::1"):
                conexion.sendall(self._respuesta_ok(0))
                conexion.recv(1)
                return
            try:
                destino = socket.create_connection((real, puerto), timeout=ESPERA)
            except OSError:
                conexion.sendall(self._respuesta_ok(5))
                return
            with destino:
                conexion.sendall(self._respuesta_ok(0))
                ida = threading.Thread(target=_bombear, args=(conexion, destino), daemon=True)
                ida.start()
                _bombear(destino, conexion)
                ida.join(ESPERA)
        except OSError:
            pass

    def cerrar(self) -> None:
        self.servidor.shutdown()
        self.servidor.server_close()
        self.hilo.join(ESPERA)


def falso(test, **kwargs) -> FalsoSocks:
    """Un FalsoSocks que se cierra al acabar el test."""
    instancia = FalsoSocks(**kwargs)
    test.addCleanup(instancia.cerrar)
    return instancia


def puerto_sin_nadie() -> int:
    """Un puerto de 127.0.0.1 que acaba de quedar libre (nadie escucha en él)."""
    with socket.create_server(("127.0.0.1", 0)) as escucha:
        return escucha.getsockname()[1]
