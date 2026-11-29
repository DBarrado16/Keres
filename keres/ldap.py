"""Consulta LDAP de un controlador de dominio por LDAPS con bind simple, solo con la librería estándar.

Escribe un log en el formato del ldapsearch BOF de TrustedSec / pyldapsearch, que bofhound ingiere. BER
y LDAPv3 (RFC 4511) van escritos a mano, como el DNS de `descubrimiento.py`.

Reglas del proyecto que cumple este módulo:
- Alcance: `consultar` llama a `comprobar(ip)` justo antes de abrir el socket; si lanza `FueraDeAlcance`, no se conecta.
  Se conecta a esa misma IP, nunca a un nombre que se vuelva a resolver.
- La contraseña nunca entra en el log, en el dict de salida, en un mensaje de excepción ni en la salida de error.
- Sin verificar el certificado del DC (los DC de laboratorio rara vez tienen uno de confianza): un bind simple sobre
  un TLS sin verificar lo puede leer quien esté en medio. El portal y la consola lo avisan.
"""
import base64
import re
import socket
import ssl
import uuid

PUERTO = 636
SEPARADOR = "-" * 20
MAX_MENSAJE = 64 * 1024 * 1024   # un mensaje LDAP mayor no es de un DC: se corta
TAM_PAGINA = 500
SD_FLAGS = 0x07                  # propietario, grupo y DACL (la SACL exige un privilegio que no pedimos)

OID_PAGINADO = "1.2.840.113556.1.4.319"
OID_SD_FLAGS = "1.2.840.113556.1.4.801"
OID_DOMAIN_SCOPE = "1.2.840.113556.1.4.1339"
OID_SEARCH_OPTIONS = "1.2.840.113556.1.4.1340"

# Atributos que bofhound / BloodHound esperan como cadenas canónicas (minúsculas, se compara sin distinguir mayúsculas).
_SID = frozenset({"objectsid", "securityidentifier", "sidhistory"})
_GUID = frozenset({"objectguid", "msexchmailboxguid", "msexcharchiveguid", "ms-ds-consistencyguid",
                   "msrtcsip-userroutinggroupid"})
# Binarios que pyldapsearch emite en base64. schemaidguid se queda en base64 (no como GUID), igual que pyldapsearch.
_BASE64 = frozenset({
    "ntsecuritydescriptor", "msds-generationid", "auditingpolicy", "dsasignature", "ms-ds-creatorsid", "logonhours",
    "cacertificate", "pkiexpirationperiod", "pkioverlapperiod", "pkikeyusage", "authorityrevocationlist",
    "certificaterevocationlist", "dnsrecord", "msds-allowedtoactonbehalfofotheridentity", "msds-groupmsamembership",
    "msexchmailboxsecuritydescriptor", "userparameters", "protocolsettings", "terminalserver", "crosscertificatepair",
    "schemaidguid", "msexchmbxafopublickey", "msexchmbxafoprivatekey", "thumbnaillogo",
    "msexchmailboxsecuritydescriptor2", "replpropertyguid", "repsfrom", "repsto", "repluptodatevector",
    "msds-trustforesttrustinfo", "msds-managedpasswordid", "msds-managedpasswordpreviousid", "msds-keycredentiallink",
    "gpcmachineextensionnames", "gpcuserextensionnames", "gpttmplfiles", "ipnetworkdata", "iphostnumber",
    "msexchuserattributeslink2", "securityoptions", "fipserverticketpolicy"})
# pyldapsearch descarta usercertificate; distinguishedname ya se escribe desde el objectName.
_OMITIR = frozenset({"usercertificate", "distinguishedname"})

# Subcódigos de AD que acompañan al error 49 (en el diagnosticMessage, «data 52e»…). No se copia el diagnóstico
# entero por si acaso: solo el subcódigo, que no lleva datos sensibles.
_SUBCODIGOS_49 = {
    "525": "el usuario no existe", "52e": "usuario o contraseña incorrectos",
    "530": "la cuenta no puede entrar a esta hora", "531": "la cuenta no puede entrar desde este equipo",
    "532": "la contraseña ha caducado", "533": "la cuenta está deshabilitada",
    "701": "la cuenta ha caducado", "773": "la cuenta debe cambiar la contraseña", "775": "la cuenta está bloqueada"}

_CODIGOS = {
    0: "correcto", 1: "error interno del DC", 8: "el DC exige cifrado o firma: activa TLS (LDAPS)",
    10: "el DC devolvió una referencia",
    12: "el DC no admite un control necesario", 32: "la base de búsqueda no existe",
    34: "la base de búsqueda no es válida", 49: "usuario o contraseña incorrectos",
    50: "la cuenta no tiene permiso para leer esto", 51: "el DC está ocupado",
    53: "el DC rechaza la operación (¿exige firma o cifrado LDAP?)"}


class LdapError(Exception):
    """Cualquier fallo al hablar con el DC. `codigo` es el resultCode de LDAP si lo hubo."""

    def __init__(self, mensaje: str, codigo: int | None = None):
        super().__init__(mensaje)
        self.codigo = codigo


class FueraDeAlcance(LdapError):
    """La comprobación de alcance de justo antes de conectar dijo que no: no se abrió ningún socket."""


class _CriticoRechazado(Exception):
    """Interno: el DC respondió 12 a un control marcado como crítico. El llamador reintenta sin criticidad."""


# -- BER (codificar) ----------------------------------------------------------------------------------------

def _longitud(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    cuerpo = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(cuerpo)]) + cuerpo


def _tlv(tag: int, contenido: bytes) -> bytes:
    return bytes([tag]) + _longitud(len(contenido)) + contenido


def _entero(n: int) -> bytes:
    return _tlv(0x02, n.to_bytes((n.bit_length() // 8) + 1, "big", signed=True))


def _enum(n: int) -> bytes:
    return _tlv(0x0A, n.to_bytes((n.bit_length() // 8) + 1, "big", signed=True))


def _octet(datos: bytes) -> bytes:
    return _tlv(0x04, datos)


def _booleano(valor: bool) -> bytes:
    return _tlv(0x01, b"\xff" if valor else b"\x00")


# -- BER (descodificar) -------------------------------------------------------------------------------------

def _leer_tlv(datos: bytes, i: int) -> tuple[int, bytes, int]:
    """(tag, contenido, posición siguiente) desde `i`. LdapError si está cortado o mal formado."""
    if i + 2 > len(datos):
        raise LdapError("Respuesta LDAP cortada.")
    tag = datos[i]
    primero = datos[i + 1]
    i += 2
    if primero < 0x80:
        longitud = primero
    else:
        k = primero & 0x7F
        if k == 0 or k > 4 or i + k > len(datos):
            raise LdapError("Longitud LDAP inválida.")
        longitud = int.from_bytes(datos[i:i + k], "big")
        i += k
    if longitud > MAX_MENSAJE or i + longitud > len(datos):
        raise LdapError("Respuesta LDAP mal formada.")
    return tag, datos[i:i + longitud], i + longitud


# -- Filtros (RFC 4515, lo justo: &, |, !, igualdad y presencia) --------------------------------------------

def _filtro_ber(texto: str) -> bytes:
    nodo, i = _filtro_nodo(texto, 0)
    if i != len(texto.strip()) and i < len(texto) and texto[i:].strip():
        raise ValueError(f"Filtro LDAP inválido: {texto!r}")
    return nodo


def _filtro_nodo(buf: str, i: int) -> tuple[bytes, int]:
    if i >= len(buf) or buf[i] != "(":
        raise ValueError(f"Filtro LDAP inválido: falta «(» en {buf!r}")
    i += 1
    if i >= len(buf):
        raise ValueError("Filtro LDAP cortado")
    op = buf[i]
    if op in "&|":
        i += 1
        subs = []
        while i < len(buf) and buf[i] == "(":
            nodo, i = _filtro_nodo(buf, i)
            subs.append(nodo)
        if i >= len(buf) or buf[i] != ")":
            raise ValueError("Filtro LDAP cortado")
        return _tlv(0xA0 if op == "&" else 0xA1, b"".join(subs)), i + 1
    if op == "!":
        i += 1
        nodo, i = _filtro_nodo(buf, i)
        if i >= len(buf) or buf[i] != ")":
            raise ValueError("Filtro LDAP cortado")
        return _tlv(0xA2, nodo), i + 1
    fin = buf.find(")", i)
    if fin < 0:
        raise ValueError("Filtro LDAP cortado")
    return _hoja(buf[i:fin]), fin + 1


# Tipos de comparación de un ítem simple, por el carácter que precede al primer «=» (RFC 4515):
# «attr>=v» greaterOrEqual [5], «attr<=v» lessOrEqual [6], «attr~=v» approxMatch [8].
_COMPARADORES = {">": 0xA5, "<": 0xA6, "~": 0xA8}


def _hoja(item: str) -> bytes:
    """Codifica un ítem simple del filtro (lo de entre paréntesis sin operador lógico).

    Admite igualdad `a=b`, presencia `a=*`, subcadena `a=x*y*z`, mayor/menor/aproximado `a>=b` `a<=b` `a~=b`
    y coincidencia extensible `a:regla:=b` / `a:dn:regla:=b` / `:regla:=b` (p. ej. el bitwise 1.2.840.113556.1.4.803
    o el transitivo 1.2.840.113556.1.4.1941 del cheatsheet). El primer «=» manda: en `memberOf:REGLA:=CN=...` el
    «=» de «:=» va antes que los del DN, así que el valor conserva sus «=»."""
    eq = item.find("=")
    if eq < 0:
        raise ValueError(f"Filtro LDAP inválido: {item!r}")
    anterior = item[eq - 1] if eq > 0 else ""
    valor = item[eq + 1:]
    if anterior == ":":
        return _extensible(item[:eq - 1], valor)
    if anterior in _COMPARADORES:
        attr = item[:eq - 1].strip()
        if not attr:
            raise ValueError("Filtro LDAP sin atributo")
        return _tlv(_COMPARADORES[anterior], _octet(attr.encode("utf-8")) + _octet(_desescapar(valor)))
    attr = item[:eq].strip()
    if not attr:
        raise ValueError("Filtro LDAP sin atributo")
    if valor == "*":
        return _tlv(0x87, attr.encode("utf-8"))                # present [7]
    if "*" in valor:
        return _subcadena(attr, valor)
    return _tlv(0xA3, _octet(attr.encode("utf-8")) + _octet(_desescapar(valor)))   # equalityMatch [3]


def _subcadena(attr: str, valor: str) -> bytes:
    """substrings [4]: parte el valor por los «*» en initial [0], any [1] y final [2]. Un «*» escapado (\\2a) es un
    carácter normal: `_desescapar` lo deja como «*» pero no parte aquí (el split es sobre el texto crudo)."""
    partes = valor.split("*")
    ultimo = len(partes) - 1
    trozos = []
    for idx, parte in enumerate(partes):
        if parte == "":
            continue
        etiqueta = 0x80 if idx == 0 else 0x82 if idx == ultimo else 0x81   # initial / final / any
        trozos.append(_tlv(etiqueta, _desescapar(parte)))
    if not trozos:
        raise ValueError(f"Filtro de subcadena vacío: {attr!r}")
    return _tlv(0xA4, _octet(attr.encode("utf-8")) + _tlv(0x30, b"".join(trozos)))


def _extensible(izquierda: str, valor: str) -> bytes:
    """extensibleMatch [9] de `attr[:dn][:regla]:=valor`. matchingRule [1] (OID o nombre), type [2] (atributo),
    matchValue [3] y dnAttributes [4] cuando aparece «:dn». Hace falta atributo o regla."""
    partes = izquierda.split(":")
    attr = partes[0].strip()
    dn_attrs = False
    regla = None
    for tok in partes[1:]:
        t = tok.strip()
        if t.lower() == "dn":
            dn_attrs = True
        elif t:
            regla = t
    if not attr and not regla:
        raise ValueError("Coincidencia extensible sin atributo ni regla")
    cuerpo = b""
    if regla is not None:
        cuerpo += _tlv(0x81, regla.encode("utf-8"))            # matchingRule [1]
    if attr:
        cuerpo += _tlv(0x82, attr.encode("utf-8"))             # type [2]
    cuerpo += _tlv(0x83, _desescapar(valor))                   # matchValue [3]
    if dn_attrs:
        cuerpo += _tlv(0x84, b"\xff")                          # dnAttributes [4] = TRUE
    return _tlv(0xA9, cuerpo)


def _desescapar(valor: str) -> bytes:
    """Deshace los escapes \\XX de RFC 4515 y devuelve los bytes del valor."""
    salida = bytearray()
    i = 0
    while i < len(valor):
        if valor[i] == "\\" and i + 3 <= len(valor) and _es_hex(valor[i + 1:i + 3]):
            salida.append(int(valor[i + 1:i + 3], 16))
            i += 3
        else:
            salida += valor[i].encode("utf-8")
            i += 1
    return bytes(salida)


def _es_hex(s: str) -> bool:
    return len(s) == 2 and all(c in "0123456789abcdefABCDEF" for c in s)


# -- Mensajes LDAP ------------------------------------------------------------------------------------------

def _bind_request(usuario: str, contrasena: str) -> bytes:
    cuerpo = _entero(3) + _octet(usuario.encode("utf-8")) + _tlv(0x80, contrasena.encode("utf-8"))
    return _tlv(0x60, cuerpo)   # BindRequest [APPLICATION 0], autenticación simple [0]


def _search_request(base: str, scope: int, filtro: bytes, attrs: list[str]) -> bytes:
    cuerpo = (_octet(base.encode("utf-8")) + _enum(scope) + _enum(0)      # derefAliases: nunca
              + _entero(0) + _entero(0) + _booleano(False) + filtro       # sizeLimit, timeLimit, typesOnly
              + _tlv(0x30, b"".join(_octet(a.encode("utf-8")) for a in attrs)))
    return _tlv(0x63, cuerpo)   # SearchRequest [APPLICATION 3]


def _control(oid: str, critico: bool, valor: bytes | None) -> bytes:
    cuerpo = _octet(oid.encode("ascii"))
    if critico:
        cuerpo += _booleano(True)
    if valor is not None:
        cuerpo += _octet(valor)
    return _tlv(0x30, cuerpo)


def _controles(cookie: bytes, critico: bool) -> bytes:
    paginado = _control(OID_PAGINADO, critico, _tlv(0x30, _entero(TAM_PAGINA) + _octet(cookie)))
    sd = _control(OID_SD_FLAGS, critico, _tlv(0x30, _entero(SD_FLAGS)))
    # Evitan que una búsqueda del dominio salga como referencia sin entradas. No críticos (como SharpHound).
    dominio = _control(OID_DOMAIN_SCOPE, False, None)
    opciones = _control(OID_SEARCH_OPTIONS, False, _tlv(0x30, _entero(1)))
    return _tlv(0xA0, paginado + sd + dominio + opciones)


# -- Conexión -----------------------------------------------------------------------------------------------

class _Conn:
    """Lee y escribe mensajes LDAP sobre un socket, con un contador de messageID."""

    def __init__(self, sock: socket.socket, timeout: float):
        self.sock = sock
        self.timeout = timeout
        self.buf = b""
        self.mid = 0

    def _exacto(self, n: int) -> bytes:
        while len(self.buf) < n:
            self.sock.settimeout(self.timeout)
            trozo = self.sock.recv(65536)
            if not trozo:
                raise LdapError("La conexión con el DC se cortó.")
            self.buf += trozo
            if len(self.buf) > MAX_MENSAJE:
                raise LdapError("El DC envió un mensaje LDAP demasiado grande.")
        salida, self.buf = self.buf[:n], self.buf[n:]
        return salida

    def _mensaje_crudo(self) -> bytes:
        tag = self._exacto(1)
        primero = self._exacto(1)[0]
        if primero < 0x80:
            longitud = primero
            cabecera = tag + bytes([primero])
        else:
            k = primero & 0x7F
            if k == 0 or k > 4:
                raise LdapError("Longitud LDAP inválida.")
            crudo = self._exacto(k)
            longitud = int.from_bytes(crudo, "big")
            cabecera = tag + bytes([primero]) + crudo
        if longitud > MAX_MENSAJE:
            raise LdapError("El DC envió un mensaje LDAP demasiado grande.")
        return cabecera + self._exacto(longitud)

    def enviar(self, protocolop: bytes, controles: bytes = b"") -> int:
        self.mid += 1
        mensaje = _entero(self.mid) + protocolop + controles
        self.sock.settimeout(self.timeout)
        self.sock.sendall(_tlv(0x30, mensaje))
        return self.mid

    def recibir(self) -> tuple[int, bytes, bytes]:
        """(tag del protocolOp, su contenido, bytes de los controles). Un único mensaje a la vez."""
        crudo = self._mensaje_crudo()
        tag, contenido, _ = _leer_tlv(crudo, 0)
        if tag != 0x30:
            raise LdapError("Respuesta LDAP mal formada.")
        _t, _mid, i = _leer_tlv(contenido, 0)      # messageID
        ptag, pcontenido, i = _leer_tlv(contenido, i)
        controles = b""
        if i < len(contenido):
            ctag, ccontenido, i = _leer_tlv(contenido, i)
            if ctag == 0xA0:
                controles = ccontenido
        return ptag, pcontenido, controles


def _conectar_directo(destino: tuple[str, int], timeout: float) -> socket.socket:
    return socket.create_connection(destino, timeout)


def _resultado(contenido: bytes) -> tuple[int, str]:
    """(resultCode, diagnosticMessage) de un LDAPResult."""
    _t, code, i = _leer_tlv(contenido, 0)
    codigo = int.from_bytes(code, "big")
    _t, _matched, i = _leer_tlv(contenido, i)
    _t, diag, i = _leer_tlv(contenido, i)
    return codigo, diag.decode("utf-8", "replace")


def _mensaje_codigo(codigo: int) -> str:
    return f"LDAP {codigo}: {_CODIGOS.get(codigo, 'el DC devolvió un error')}"


def _mensaje_bind(codigo: int, diag: str) -> str:
    if codigo == 49:
        m = re.search(r"data ([0-9a-fA-F]+)", diag)
        extra = _SUBCODIGOS_49.get(m.group(1).lower()) if m else None
        return "El DC rechazó la autenticación: " + (extra or "usuario o contraseña incorrectos") + "."
    return "El DC rechazó la autenticación — " + _mensaje_codigo(codigo)


# -- Entradas y formato del log -----------------------------------------------------------------------------

def _parse_entrada(contenido: bytes) -> tuple[str, list[tuple[str, list[bytes]]]]:
    _t, dnb, i = _leer_tlv(contenido, 0)
    dn = dnb.decode("utf-8", "replace")
    _t, attrs_seq, i = _leer_tlv(contenido, i)
    pares = []
    j = 0
    while j < len(attrs_seq):
        _t, attr, j = _leer_tlv(attrs_seq, j)
        _t, nb, k = _leer_tlv(attr, 0)
        nombre = nb.decode("utf-8", "replace")
        valores = []
        if k < len(attr):
            _t, valset, k = _leer_tlv(attr, k)
            m = 0
            while m < len(valset):
                _t, v, m = _leer_tlv(valset, m)
                valores.append(v)
        pares.append((nombre, valores))
    return dn, pares


def _sid(b: bytes) -> str | None:
    if len(b) < 8:
        return None
    revision, cuenta = b[0], b[1]
    autoridad = int.from_bytes(b[2:8], "big")
    subs, off = [], 8
    for _ in range(cuenta):
        if off + 4 > len(b):
            return None
        subs.append(int.from_bytes(b[off:off + 4], "little"))
        off += 4
    return f"S-{revision}-{autoridad}" + "".join(f"-{s}" for s in subs)


def _guid(b: bytes) -> str | None:
    if len(b) != 16:
        return None
    return str(uuid.UUID(bytes_le=b)).upper()


def _formato_valor(low: str, crudos: list[bytes]) -> str | None:
    """El valor de un atributo ya listo para el log, o None si no queda nada que escribir.

    Las fechas de AD (pwdlastset, lastlogon, accountexpires…) llegan como texto decimal y caen en la rama de texto:
    se escriben tal cual. (El adldapquery de referencia las interpretaba como entero binario y las dejaba en basura.)
    """
    if not crudos:
        return None
    if low in _SID:
        partes = [s for s in (_sid(b) for b in crudos) if s]
        return ", ".join(partes) if partes else None
    if low in _GUID:
        partes = [s for s in (_guid(b) for b in crudos) if s]
        return ", ".join(partes) if partes else None
    if low in _BASE64:
        return ", ".join(base64.b64encode(b).decode("ascii") for b in crudos)
    partes = []
    for b in crudos:
        try:
            s = b.decode("utf-8")
        except UnicodeDecodeError:
            partes.append(base64.b64encode(b).decode("ascii"))
        else:
            partes.append(_una_linea(s))
    return ", ".join(partes)


def _una_linea(texto: str) -> str:
    """Sin \x00 ni saltos de línea: lo que manda el DC no puede romper el formato «atributo: valor» de bofhound."""
    return texto.replace("\x00", "").replace("\r", " ").replace("\n", " ")


def _escribir_entrada(salida, contenido: bytes) -> None:
    dn, pares = _parse_entrada(contenido)
    lineas = [SEPARADOR, f"distinguishedName: {_una_linea(dn)}"]
    for nombre, valores in pares:
        nombre = _una_linea(nombre)
        if nombre.lower() in _OMITIR:
            continue
        valor = _formato_valor(nombre.lower(), valores)
        if valor is not None:
            lineas.append(f"{nombre}: {valor}")
    salida.write("\n".join(lineas) + "\n")


def _fila_entrada(contenido: bytes) -> dict:
    """Una entrada ya formateada para mostrar en el portal: `{"dn", "atributos": [[nombre, valor], ...]}`.

    Mismo formato de valores que el log (SID/GUID canónicos, binarios en base64, sin saltos de línea), pero sin
    descartar `usercertificate`: en una consulta interactiva, si pides un atributo, lo ves."""
    dn, pares = _parse_entrada(contenido)
    atributos = []
    for nombre, valores in pares:
        if nombre.lower() == "distinguishedname":
            continue                                   # el DN ya va aparte
        valor = _formato_valor(nombre.lower(), valores)
        if valor is not None:
            atributos.append([nombre, valor])
    return {"dn": dn, "atributos": atributos}


# -- Operaciones --------------------------------------------------------------------------------------------

def _bind(conn: _Conn, usuario: str, contrasena: str) -> None:
    conn.enviar(_bind_request(usuario, contrasena))
    ptag, pcontenido, _ = conn.recibir()
    if ptag != 0x61:
        raise LdapError("El DC no respondió a la autenticación.")
    codigo, diag = _resultado(pcontenido)
    if codigo != 0:
        raise LdapError(_mensaje_bind(codigo, diag), codigo=codigo)


def _root_dse(conn: _Conn) -> dict:
    attrs = ["defaultNamingContext", "configurationNamingContext", "schemaNamingContext", "dnsHostName"]
    conn.enviar(_search_request("", 0, _tlv(0x87, b"objectClass"), attrs))
    datos = {}
    while True:
        ptag, pcontenido, _ = conn.recibir()
        if ptag == 0x64:
            _dn, pares = _parse_entrada(pcontenido)
            for nombre, valores in pares:
                if valores:
                    datos[nombre.lower()] = valores[0].decode("utf-8", "replace")
        elif ptag == 0x65:
            codigo, _diag = _resultado(pcontenido)
            if codigo != 0:
                raise LdapError("No se pudo leer el rootDSE del DC — " + _mensaje_codigo(codigo), codigo=codigo)
            break
    return {k: datos.get(k.lower(), "") for k in attrs}


def _paged_cookie(controles: bytes) -> bytes:
    i = 0
    while i < len(controles):
        _t, ctrl, i = _leer_tlv(controles, i)
        _t, oid, j = _leer_tlv(ctrl, 0)
        if oid.decode("ascii", "replace") != OID_PAGINADO:
            continue
        while j < len(ctrl):
            t, v, j = _leer_tlv(ctrl, j)
            if t == 0x04:                       # controlValue: una OCTET STRING que envuelve SEQUENCE{size, cookie}
                _t, seq, _ = _leer_tlv(v, 0)
                _t, _size, k = _leer_tlv(seq, 0)
                _t, cookie, _ = _leer_tlv(seq, k)
                return cookie
    return b""


def _paginar(conn, base, scope, filtro, attrs, salida, total, parar, critico, consumidor=None) -> dict:
    cookie, objetos, referencias, detenida = b"", 0, 0, False
    while True:
        conn.enviar(_search_request(base, scope, filtro, attrs), _controles(cookie, critico))
        controles_fin = b""
        while True:
            ptag, pcontenido, ctrl = conn.recibir()
            if ptag == 0x64:              # SearchResultEntry
                objetos += 1
                total[0] += 1
                if consumidor is not None:
                    consumidor(pcontenido)
                else:
                    _escribir_entrada(salida, pcontenido)
            elif ptag == 0x73:            # SearchResultReference: no se persigue, se cuenta
                referencias += 1
            elif ptag == 0x65:            # SearchResultDone
                resultado, _diag = _resultado(pcontenido)
                controles_fin = ctrl
                break
        if resultado == 12 and critico:
            raise _CriticoRechazado()
        if resultado not in (0, 10):      # 10 = referencia: lo devuelto vale
            raise LdapError(_mensaje_codigo(resultado), codigo=resultado)
        cookie = _paged_cookie(controles_fin)
        if parar and parar():
            detenida = True
            break
        if not cookie:
            break
    return {"objetos": objetos, "referencias": referencias, "sin_criticidad": not critico, "detenida": detenida}


def _una_busqueda(conn, nombre, base, scope, filtro, attrs, salida, total, parar, aviso, consumidor=None) -> dict:
    try:
        return _paginar(conn, base, scope, filtro, attrs, salida, total, parar, critico=True, consumidor=consumidor)
    except _CriticoRechazado:
        if aviso:
            aviso(f"El DC rechazó los controles críticos en «{nombre}»; se reintenta sin ellos: pueden faltar las "
                  "ACL (nTSecurityDescriptor), y entonces bofhound no genera aristas de permisos.")
        return _paginar(conn, base, scope, filtro, attrs, salida, total, parar, critico=False, consumidor=consumidor)


def _fallo_de_red(ip: str, puerto: int, exc: OSError) -> LdapError:
    """El LdapError de un fallo de red a mitad: solo el tipo, nunca el texto ni nada de la petición (la contraseña)."""
    return LdapError(f"La conexión con {ip}:{puerto} falló a mitad de la consulta ({type(exc).__name__}).")


def consultar(ip: str, usuario: str, contrasena: str, salida, *, puerto: int = PUERTO, base: str | None = None,
              comprobar, conectar=None, tls: bool = True, timeout: float = 30.0, parar=None, aviso=None) -> dict:
    """Bind simple, rootDSE y las tres búsquedas (dominio, configuración, esquema), escribiendo el log en `salida`
    a medida que llegan las páginas.

    `comprobar(ip)` se llama justo antes de abrir el socket y lanza `FueraDeAlcance` si la IP ya no vale.
    `conectar(destino, timeout)` abre el TCP (None = directo); con `tls`, se envuelve en TLS sin verificar el
    certificado. `parar()` (True entre páginas) detiene; `aviso(texto)` recibe las advertencias.

    Devuelve `{"dns_host", "base", "busquedas": [{"nombre", "base", "objetos", "referencias", "sin_criticidad",
    "detenida", "error"}], "total", "detenida"}`. Contraseña o usuario vacíos: `LdapError` sin conectar. Fallo de
    conexión, de bind o de la búsqueda del dominio: `LdapError`. Fallo de configuración o esquema: se anota en su
    `error` y se sigue.
    """
    if not usuario or not usuario.strip():
        raise LdapError("Falta el usuario para la consulta LDAP.")
    if not contrasena:
        raise LdapError("La contraseña no puede estar vacía: un bind simple sin contraseña sería anónimo.")

    comprobar(ip)   # lanza FueraDeAlcance; aún no hay socket
    try:
        sock = (conectar or _conectar_directo)((ip, puerto), timeout)
    except FueraDeAlcance:
        raise
    except OSError as exc:
        raise LdapError(f"No se pudo conectar con {ip}:{puerto} ({type(exc).__name__}).") from None

    try:
        if tls:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE   # los DC de laboratorio rara vez tienen un certificado de confianza
            sock.settimeout(timeout)
            sock = ctx.wrap_socket(sock)
        conn = _Conn(sock, timeout)
        _bind(conn, usuario, contrasena)
        raiz = _root_dse(conn)
        base_dominio = base or raiz["defaultNamingContext"]

        plan = [
            ("dominio", base_dominio, "(objectClass=*)", ["*", "nTSecurityDescriptor"], True),
            ("configuracion", raiz["configurationNamingContext"], "(objectClass=*)", ["*", "nTSecurityDescriptor"], False),
            ("esquema", raiz["schemaNamingContext"], "(schemaIDGUID=*)", ["name", "schemaIDGUID"], False),
        ]
        total = [0]
        busquedas = []
        detenida = False
        for nombre, base_busqueda, filtro_txt, attrs, obligatoria in plan:
            registro = {"nombre": nombre, "base": base_busqueda, "objetos": 0, "referencias": 0,
                        "sin_criticidad": False, "detenida": False, "error": ""}
            if detenida:
                registro["error"] = "no se llegó a lanzar (la consulta se detuvo antes)"
                busquedas.append(registro)
                continue
            if not base_busqueda:
                registro["error"] = "el rootDSE del DC no dio esta base"
                busquedas.append(registro)
                if obligatoria:
                    raise LdapError("El DC no dio la base del dominio (defaultNamingContext); indica una con --base.")
                continue
            try:
                resultado = _una_busqueda(conn, nombre, base_busqueda, 2, _filtro_ber(filtro_txt), attrs,
                                          salida, total, parar, aviso)
            except LdapError as exc:
                if obligatoria:
                    raise
                registro["error"] = str(exc)
                busquedas.append(registro)
                continue
            registro.update(resultado)
            busquedas.append(registro)
            detenida = detenida or registro["detenida"]

        salida.write(f"Retrieved {total[0]} results total.\n")
        return {"dns_host": raiz.get("dnsHostName", ""), "base": base_dominio, "busquedas": busquedas,
                "total": total[0], "detenida": detenida}
    except OSError as exc:   # reset, TLS, tiempo agotado… ya conectados
        raise _fallo_de_red(ip, puerto, exc) from None
    finally:
        try:
            sock.close()
        except OSError:
            pass


ALCANCES = {"base": 0, "un_nivel": 1, "subarbol": 2}   # scope LDAP (RFC 4511): base, oneLevel, wholeSubtree
MAX_FILAS = 2000                                       # tope de filas que se devuelven para mostrar en el portal
OBJECTCLASS = "objectClass"


def _con_objectclass(attrs: list[str]) -> list[str]:
    """`attrs` con objectClass garantizado. bofhound necesita objectClass para clasificar cada objeto; sin él, en
    BloodHound todo sale como «Unknown Objects» y no da datos útiles. Si ya se piden todos los atributos
    («*») o objectClass ya figura (sin distinguir mayúsculas), se devuelve igual."""
    if any(a == "*" or a.lower() == OBJECTCLASS.lower() for a in attrs):
        return attrs
    return [*attrs, OBJECTCLASS]


def buscar(ip: str, usuario: str, contrasena: str, *, filtro: str = "(objectClass=*)",
           atributos: list[str] | None = None, scope: int = 2, puerto: int = PUERTO, base: str | None = None,
           comprobar, conectar=None, tls: bool = True, timeout: float = 30.0, parar=None, aviso=None,
           salida=None, max_filas: int = MAX_FILAS, incluir_objectclass: bool = True) -> dict:
    """Una sola búsqueda LDAP a medida (filtro, atributos y ámbito que elige quien llama) y devuelve las entradas ya
    formateadas para mostrarlas en el portal. Es la consulta interactiva, distinta del volcado de tres búsquedas de
    `consultar` para bofhound.

    El filtro se valida ANTES de conectar: un filtro inválido lanza `ValueError` sin abrir ningún socket. Luego, igual
    que `consultar`, `comprobar(ip)` se llama justo antes de abrir el socket y lanza `FueraDeAlcance` si la IP ya no
    vale. `atributos` None pide `["*"]`. Si `salida` no es None, además se escribe el log en formato ldapsearch (para
    pasarlo por bofhound). `max_filas` acota las filas que se devuelven (no el log).

    `incluir_objectclass` (por defecto, sí) añade objectClass a los atributos pedidos si no estaba, porque el log
    es para bofhound, que necesita objectClass para clasificar los objetos (sin él salen como «Unknown
    Objects»). Solo quien de verdad quiere omitirlo pasa `incluir_objectclass=False`.

    Devuelve `{"dns_host", "base", "scope", "filtro", "objetos", "referencias", "sin_criticidad", "detenida",
    "truncado", "filas": [{"dn", "atributos": [[nombre, valor], ...]}, ...]}`. Contraseña/usuario vacíos o filtro/scope
    inválidos: error sin conectar. Fallo de conexión, bind o búsqueda: `LdapError`.
    """
    if not usuario or not usuario.strip():
        raise LdapError("Falta el usuario para la consulta LDAP.")
    if not contrasena:
        raise LdapError("La contraseña no puede estar vacía: un bind simple sin contraseña sería anónimo.")
    if scope not in (0, 1, 2):
        raise ValueError("El ámbito de búsqueda tiene que ser base (0), un nivel (1) o subárbol (2).")
    filtro_ber = _filtro_ber(filtro)              # ValueError si el filtro no vale: aún no hay socket
    attrs = list(atributos) if atributos else ["*"]
    if incluir_objectclass:
        attrs = _con_objectclass(attrs)

    comprobar(ip)   # lanza FueraDeAlcance; aún no hay socket
    try:
        sock = (conectar or _conectar_directo)((ip, puerto), timeout)
    except FueraDeAlcance:
        raise
    except OSError as exc:
        raise LdapError(f"No se pudo conectar con {ip}:{puerto} ({type(exc).__name__}).") from None

    try:
        if tls:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE   # los DC de laboratorio rara vez tienen un certificado de confianza
            sock.settimeout(timeout)
            sock = ctx.wrap_socket(sock)
        conn = _Conn(sock, timeout)
        _bind(conn, usuario, contrasena)
        raiz = _root_dse(conn)
        base_busqueda = base or raiz["defaultNamingContext"]
        if not base_busqueda:
            raise LdapError("El DC no dio la base del dominio (defaultNamingContext); indica una base.")

        filas: list[dict] = []

        def consumidor(contenido: bytes) -> None:
            if salida is not None:
                _escribir_entrada(salida, contenido)
            if len(filas) < max_filas:
                filas.append(_fila_entrada(contenido))

        total = [0]
        resultado = _una_busqueda(conn, "consulta", base_busqueda, scope, filtro_ber, attrs,
                                  salida, total, parar, aviso, consumidor=consumidor)
        if salida is not None:
            salida.write(f"Retrieved {total[0]} results total.\n")
        return {"dns_host": raiz.get("dnsHostName", ""), "base": base_busqueda, "scope": scope, "filtro": filtro,
                "objetos": total[0], "referencias": resultado["referencias"],
                "sin_criticidad": resultado["sin_criticidad"], "detenida": resultado["detenida"],
                "truncado": total[0] > len(filas), "filas": filas}
    except OSError as exc:   # reset, TLS, tiempo agotado… ya conectados
        raise _fallo_de_red(ip, puerto, exc) from None
    finally:
        try:
            sock.close()
        except OSError:
            pass


def validar_log(datos: bytes) -> None:
    """ValueError si `datos` no parece un log de ldapsearch: UTF-8, y una línea de 20 guiones seguida de
    «atributo: valor». No lo parsea entero (eso lo hará bofhound)."""
    try:
        texto = datos.decode("utf-8")
    except UnicodeDecodeError:
        raise ValueError("El log no es texto UTF-8 válido.") from None
    lineas = texto.splitlines()
    for i, linea in enumerate(lineas):
        if linea == SEPARADOR and i + 1 < len(lineas) and re.match(r"^[A-Za-z0-9-]+: ", lineas[i + 1]):
            return
    raise ValueError("No parece un log de ldapsearch (falta un objeto con «--------------------» y «atributo: valor»).")
