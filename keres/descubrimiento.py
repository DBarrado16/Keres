"""Descubrimiento DNS sobre el alcance de una ficha: nombres inversos y servidores DNS.

Dos modos, equivalentes a los de `nslookup IP` y `nslookup dominio IP`:

- `nombres`: pregunta cómo se llama cada IP (PTR). Por defecto, al resolvedor del
  sistema, sin conectar con los objetivos; si se elige un servidor DNS, se le
  pregunta a él por el puerto 53, y ese servidor tiene que estar en alcance.
- `servidores`: pregunta a cada IP por un dominio. Sí conecta con los objetivos
  (puerto 53), así que solo se ejecuta sobre direcciones en alcance.

Las consultas a un servidor van por UDP o, con `tcp=True`, por TCP (RFC 1035 4.2.2).

Sin dependencias externas: el resolvedor del sistema para el modo `nombres` y una
consulta DNS mínima construida a mano para lo demás.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import ipaddress
import secrets
import socket
import struct
import threading
import time

from . import targets

MODES = ("nombres", "servidores")
MAX_ADDRESSES = 65_536
# Códigos de respuesta DNS que interesa distinguir en el informe.
RCODES = {0: "correcta", 1: "error de formato", 2: "fallo del servidor",
          3: "dominio inexistente", 4: "no implementado", 5: "consulta rechazada"}
OUT_OF_SCOPE = {targets.Scope.EXCLUDED: "Excluida del alcance: no se consulta",
                targets.Scope.OUT: "Fuera de alcance: no se consulta"}


def check_size(networks: list[str], limit: int = MAX_ADDRESSES) -> list:
    """Las redes de `networks`; ValueError si entre todas pasan del límite de direcciones (sin enumerarlas)."""
    nets = [ipaddress.ip_network(item, strict=False) for item in networks if str(item).strip()]
    total = sum(net.num_addresses - 2 if net.num_addresses > 2 else net.num_addresses for net in nets)
    if total > limit:
        raise ValueError(f"El descubrimiento admite hasta {limit:,} direcciones y este alcance tiene {total:,}. "
                         "Acota los rangos autorizados de la ficha.".replace(",", "."))
    return nets


def expand(networks: list[str], limit: int = MAX_ADDRESSES) -> list[str]:
    """Rangos CIDR -> direcciones individuales, en orden y sin duplicados."""
    nets = check_size(networks, limit)
    found: dict[str, None] = {}
    for net in nets:
        for address in (net.hosts() if net.num_addresses > 2 else net):
            found[str(address)] = None
    return list(found)


TYPE_A, TYPE_PTR = 1, 12
MAX_NAME = 253


def reverse_name(ip: str, server: str | None = None, timeout: float = 2.0, port: int = 53, *,
                 tcp: bool = False, conectar=None) -> tuple[str, str]:
    """(nombre, error) del PTR de una IP. Sin nombre no es un error.

    Sin `server`, lo resuelve el DNS del equipo; con él, se le pregunta a ese servidor por UDP o, con `tcp`, por
    TCP (con la conexión que abra `conectar`, si se da). Quien llama comprueba antes que el servidor está en alcance (sweep)."""
    _transporte(tcp, conectar)
    if server is None:
        if tcp:
            raise ValueError(SIN_SERVIDOR_TCP)
        try:
            return socket.gethostbyaddr(ip)[0], ""
        except (socket.herror, socket.gaierror):
            return "", ""
        except OSError as exc:
            return "", str(exc)
    packet = query_packet(ipaddress.ip_address(ip).reverse_pointer, secrets.randbelow(0x10000), TYPE_PTR)
    return _ask(server, packet, timeout, port, _ptr_answer, "", tcp, conectar)


SIN_SERVIDOR_TCP = ("Por TCP hace falta un servidor DNS: "
                    "el resolvedor de este equipo pregunta por su cuenta y no se le puede imponer TCP.")


def _transporte(tcp: bool, conectar) -> None:
    """ValueError si se da `conectar` sin TCP: solo abre conexiones TCP."""
    if conectar is not None and not tcp:
        raise ValueError("`conectar` solo abre conexiones TCP: las consultas con él van por TCP")


def _send(ip: str, packet: bytes, timeout: float, port: int, tcp: bool, conectar) -> bytes | None:
    _transporte(tcp, conectar)
    return _exchange_tcp(ip, packet, timeout, port, conectar) if tcp else _exchange(ip, packet, timeout, port)


def _ask(server: str, packet: bytes, timeout: float, port: int, parse, empty, tcp: bool = False, conectar=None):
    """Manda `packet` a `server` y lee la respuesta con `parse`: (dato, error). «Dominio inexistente» da `empty` sin error."""
    try:
        reply = _send(server, packet, timeout, port, tcp, conectar)
    except OSError as exc:
        return empty, str(exc)
    if reply is None:
        return empty, f"El servidor DNS {server} no respondió"
    code = reply[3] & 0x0F
    if code == 3:  # dominio inexistente: no hay registro
        return empty, ""
    if code:
        return empty, f"El servidor DNS {server} contestó: {RCODES.get(code, f'código {code}')}"
    try:
        return parse(reply), ""
    except (ValueError, struct.error):
        return empty, f"El servidor DNS {server} dio una respuesta no válida"


def _read_name(data: bytes, offset: int) -> tuple[str, int]:
    """Un nombre DNS (con compresión) desde `offset`: (nombre, posición tras él). ValueError si está mal formado."""
    labels, end, jumps = [], None, 0
    while True:
        if offset >= len(data):
            raise ValueError("nombre cortado")
        length = data[offset]
        if length & 0xC0 == 0xC0:
            if offset + 1 >= len(data) or jumps > 32:
                raise ValueError("puntero no válido")
            end = offset + 2 if end is None else end
            jumps += 1
            offset = ((length & 0x3F) << 8) | data[offset + 1]
            continue
        if length & 0xC0:
            raise ValueError("etiqueta no válida")
        offset += 1
        if not length:
            break
        if offset + length > len(data):
            raise ValueError("etiqueta cortada")
        labels.append(data[offset:offset + length].decode("ascii", "replace"))
        offset += length
    return ".".join(labels), end if end is not None else offset


def _answers(data: bytes):
    """(tipo, clase, posición de los datos, largo) de cada respuesta de un mensaje DNS, tras saltar las preguntas."""
    questions, answers = struct.unpack(">HH", data[4:8])
    offset = 12
    for _ in range(questions):
        offset = _read_name(data, offset)[1] + 4
    for _ in range(answers):
        offset = _read_name(data, offset)[1]
        rtype, rclass, _ttl, length = struct.unpack(">HHIH", data[offset:offset + 10])
        offset += 10
        yield rtype, rclass, offset, length
        offset += length


def _ptr_answer(data: bytes) -> str:
    """El primer nombre PTR de una respuesta DNS ("" si no trae ninguno), solo con caracteres imprimibles."""
    for rtype, _rclass, offset, _length in _answers(data):
        if rtype == TYPE_PTR:
            name = _read_name(data, offset)[0]
            return "".join(c if 32 < ord(c) < 127 else "?" for c in name)[:MAX_NAME]
    return ""


def query_packet(domain: str, query_id: int, qtype: int = TYPE_A) -> bytes:
    """Consulta DNS mínima (por defecto de tipo A), sin recursión forzada de más."""
    try:
        labels = [part for part in domain.encode("idna").split(b".") if part]
    except UnicodeError:
        labels = []
    if not labels or any(len(part) > 63 for part in labels):
        raise ValueError(f"Dominio inválido: {domain!r}")
    header = struct.pack(">HHHHHH", query_id, 0x0100, 1, 0, 0, 0)  # RD=1, una pregunta
    question = b"".join(bytes([len(part)]) + part for part in labels) + b"\0"
    return header + question + struct.pack(">HH", qtype, 1)  # clase IN


def _exchange(ip: str, packet: bytes, timeout: float, port: int) -> bytes | None:
    """Manda una consulta a IP:puerto por UDP y devuelve su respuesta, o None si no contesta o el puerto está
    cerrado (Windows: reset; Linux: refused). Otros fallos de red salen como OSError."""
    family = socket.AF_INET6 if ":" in ip else socket.AF_INET
    try:
        with socket.socket(family, socket.SOCK_DGRAM) as sock:
            # Socket conectado: el sistema descarta respuestas de otra IP o puerto,
            # así que una respuesta ajena nunca se atribuye a esta dirección.
            sock.connect((ip, port))
            sock.send(packet)
            # Descartar respuestas que no correspondan a esta consulta, sin pasar del límite.
            deadline = time.monotonic() + timeout
            while (remaining := deadline - time.monotonic()) > 0:
                sock.settimeout(remaining)
                data = sock.recv(4096)
                if len(data) >= 12 and data[:2] == packet[:2] and data[2] & 0x80:
                    return data
    except (socket.timeout, ConnectionResetError, ConnectionRefusedError):
        return None
    return None


def _exchange_tcp(ip: str, packet: bytes, timeout: float, port: int, conectar=None) -> bytes | None:
    """Manda una consulta a IP:puerto por TCP (cada mensaje lleva delante su largo en 2 bytes) y devuelve su
    respuesta, o None si el puerto está cerrado, no contesta a tiempo o cierra sin responder.

    `conectar((ip, puerto), timeout)` abre la conexión (None: directa). Los demás fallos
    de red salen como OSError: no son silencio del servidor."""
    deadline = time.monotonic() + timeout
    try:
        if conectar is None:
            sock = socket.create_connection((ip, port), timeout=timeout)
        else:
            sock = conectar((ip, port), timeout)
    except (TimeoutError, ConnectionRefusedError, ConnectionResetError, ConnectionAbortedError):
        return None
    with sock:
        try:
            sock.sendall(struct.pack(">H", len(packet)) + packet)
            length = struct.unpack(">H", _recv_exact(sock, 2, deadline))[0]
            data = _recv_exact(sock, length, deadline)
        except (TimeoutError, ConnectionError):
            return None
    if len(data) >= 12 and data[:2] == packet[:2] and data[2] & 0x80:
        return data
    return None


def _recv_exact(sock: socket.socket, n: int, deadline: float) -> bytes:
    """`n` bytes de `sock` antes de `deadline`; TimeoutError si no llegan, ConnectionError si cierra antes."""
    data = b""
    while len(data) < n:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("sin respuesta")
        sock.settimeout(remaining)
        chunk = sock.recv(n - len(data))
        if not chunk:
            raise ConnectionError("cerró sin responder")
        data += chunk
    return data


def dns_server(ip: str, domain: str, timeout: float = 2.0, port: int = 53, *,
               tcp: bool = False, conectar=None) -> tuple[bool, str, str]:
    """(responde, detalle, error) al preguntar a IP:53 por un dominio, por UDP o, con `tcp`, por TCP."""
    packet = query_packet(domain, secrets.randbelow(0x10000))
    try:
        data = _send(ip, packet, timeout, port, tcp, conectar)
    except OSError as exc:
        return False, "", str(exc)
    if data is None:
        return False, "", ""  # sin respuesta o puerto cerrado: no es un servidor DNS, y no es un fallo
    flags, _questions, answers = struct.unpack(">HHH", data[2:8])
    code = flags & 0x0F
    return True, f"{RCODES.get(code, f'código {code}')}; {answers} respuesta(s)", ""


def check_server(server) -> str:
    """La IP del servidor DNS elegido, normalizada; ValueError si no es una IP."""
    try:
        return str(ipaddress.ip_address(str(server).strip()))
    except ValueError:
        raise ValueError(f"El servidor DNS {str(server)[:60]!r} no es una IP") from None


class _Pacer:
    """Separa el inicio de cada consulta para no saturar al servidor DNS."""

    def __init__(self, delay: float):
        self.delay, self.lock, self.next = delay, threading.Lock(), 0.0

    def wait(self) -> None:
        if self.delay <= 0:
            return
        with self.lock:
            now = time.monotonic()
            pause = max(0.0, self.next - now)
            self.next = max(now, self.next) + self.delay
        if pause:
            time.sleep(pause)


def sweep(addresses: list[str], mode: str, domain: str = "", *, scope=None, server: str | None = None,
          timeout: float = 2.0, delay: float = 0.0, workers: int = 4, stop=None, progress=None,
          tcp: bool = False, conectar=None) -> list[dict]:
    """Recorre las direcciones en uno de los dos modos, en el orden recibido.

    `scope` (un targets.Scope o cualquier objeto con `status(ip)`) se consulta
    justo antes de cada consulta (docs/CONTRATOS.md 0.3): lo que no está en
    alcance se devuelve con el motivo y sin consultar. Es obligatorio en el modo
    `servidores`, que conecta con los objetivos.

    `stop()` devuelve True para cancelar entre consultas y `progress(hechas, total)`
    informa del avance. Las direcciones no consultadas por cancelación no aparecen.

    `server` (solo en el modo `nombres`) es el servidor DNS al que preguntar en vez del del sistema. También se
    conecta con él, así que necesita `scope` y su alcance se comprueba antes de cada consulta, como el de la IP.

    Con `tcp`, las consultas van por TCP, con la conexión que abra `conectar` si se da. El
    resolvedor del sistema no va por TCP: el modo `nombres` necesita entonces `server`.
    """
    if mode not in MODES:
        raise ValueError(f"Modo de descubrimiento desconocido: {mode!r}")
    _transporte(tcp, conectar)
    server = _server_with_scope(server, scope) if server is not None and mode == "nombres" else None
    if tcp and mode == "nombres" and server is None:
        raise ValueError(SIN_SERVIDOR_TCP)
    via = {"tcp": tcp, "conectar": conectar}
    if mode == "servidores":
        if scope is None:
            raise ValueError("El modo «servidores» conecta con los objetivos y necesita el alcance de la ficha")
        query_packet(domain, 0)  # valida el dominio antes de abrir ningún socket

    def row(ip, found=False, name="", detail="", error=""):
        return {"ip": ip, "encontrado": found, "nombre": name, "detalle": detail, "error": error}

    def work(ip):
        status = scope.status(ip) if scope is not None else targets.Scope.IN
        if status != targets.Scope.IN:
            return row(ip, error=OUT_OF_SCOPE[status])
        if mode == "servidores":
            answered, detail, error = dns_server(ip, domain, timeout, **via)
            return row(ip, answered, detail=detail, error=error)
        if server is not None and scope.status(server) != targets.Scope.IN:
            return row(ip, error=_server_out(server))
        name, error = reverse_name(ip, server, timeout, **via) if server else reverse_name(ip)
        return row(ip, bool(name), name, error=error)

    return _run_all(addresses, work, delay, workers, stop, progress)


def _server_with_scope(server, scope) -> str:
    """El servidor DNS elegido, validado; preguntarle es conectar con él, así que hace falta el alcance."""
    server = check_server(server)
    if scope is None:
        raise ValueError("Preguntar a un servidor DNS conecta con él y necesita el alcance de la ficha")
    return server


def _server_out(server: str) -> str:
    return f"El servidor DNS {server} no está en alcance: no se consulta"


def _run_all(items: list, work, delay: float, workers: int, stop, progress) -> list:
    """`work(item)` sobre cada elemento, en el orden recibido, con pausa entre inicios, cancelación y avance.

    Lo que no llega a hacerse por la cancelación no aparece."""
    pacer = _Pacer(delay)
    done = threading.Lock()
    state = {"hechas": 0}

    def run(item):
        if stop and stop():
            return None
        pacer.wait()
        if stop and stop():
            return None
        result = work(item)
        with done:
            state["hechas"] += 1
            if progress:
                progress(state["hechas"], len(items))
        return result

    with ThreadPoolExecutor(max_workers=max(1, min(workers, 32))) as pool:
        return [result for result in pool.map(run, items) if result is not None]
