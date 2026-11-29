"""Cliente LDAP: BER, filtros, formato del log y una consulta completa contra un DC falso sobre un socketpair.

Sin red ni TLS: el socket se inyecta con `conectar` y las pruebas usan `tls=False`.
"""
import base64
import io
import ssl
import socket
import threading
import unittest
import uuid

from keres import ldap
from keres.ldap import _enum, _entero, _octet, _tlv


# -- Lado servidor: construir mensajes LDAP (usa los codificadores del módulo para no duplicarlos) -----------

def _ldap_msg(mid: int, protocolop: bytes, controles: bytes = b"") -> bytes:
    return _tlv(0x30, _entero(mid) + protocolop + controles)


def _bind_response(code: int = 0, diag: bytes = b"") -> bytes:
    return _tlv(0x61, _enum(code) + _octet(b"") + _octet(diag))


def _entry(dn: str, attrs: list[tuple[str, list[bytes]]]) -> bytes:
    seq = b"".join(
        _tlv(0x30, _octet(n.encode()) + _tlv(0x31, b"".join(_octet(v) for v in vals))) for n, vals in attrs)
    return _tlv(0x64, _octet(dn.encode()) + _tlv(0x30, seq))


def _reference(uri: str = "ldap://otro/DC=x") -> bytes:
    return _tlv(0x73, _octet(uri.encode()))


def _paged_control(cookie: bytes) -> bytes:
    valor = _tlv(0x30, _entero(len(cookie)) + _octet(cookie))
    return _tlv(0xA0, _tlv(0x30, _octet(ldap.OID_PAGINADO.encode()) + _octet(valor)))


def _done(code: int = 0, cookie: bytes | None = None) -> tuple[bytes, bytes]:
    op = _tlv(0x65, _enum(code) + _octet(b"") + _octet(b""))
    return op, (_paged_control(cookie) if cookie is not None else b"")


class FakeDC:
    """Sirve, en orden, una lista de grupos de respuesta: por cada petición del cliente manda un grupo."""

    def __init__(self, grupos: list[list]):
        self.grupos = grupos
        self.peticiones = []            # cada SearchRequest/bind crudo recibido, en orden
        self.cliente, self.servidor = socket.socketpair()
        self.hilo = threading.Thread(target=self._servir, daemon=True)
        self.hilo.start()

    def conectar(self, destino, timeout):
        return self.cliente

    def _recibir(self) -> int:
        buf = b""

        def need(n):
            nonlocal buf
            while len(buf) < n:
                d = self.servidor.recv(65536)
                if not d:
                    raise ConnectionError
                buf += d
        need(2)
        primero = buf[1]
        if primero < 0x80:
            longitud, cab = primero, 2
        else:
            k = primero & 0x7F
            need(2 + k)
            longitud = int.from_bytes(buf[2:2 + k], "big")
            cab = 2 + k
        need(cab + longitud)
        mensaje = buf[:cab + longitud]
        self.peticiones.append(mensaje)
        _t, contenido, _ = ldap._leer_tlv(mensaje, 0)
        _t, mid, _ = ldap._leer_tlv(contenido, 0)
        return int.from_bytes(mid, "big")

    def _servir(self):
        try:
            for grupo in self.grupos:
                mid = self._recibir()
                for elem in grupo:
                    op, ctrl = elem if isinstance(elem, tuple) else (elem, b"")
                    self.servidor.sendall(_ldap_msg(mid, op, ctrl))
        except (ConnectionError, OSError):
            pass
        finally:
            self.servidor.close()

    def cerrar(self):
        try:
            self.cliente.close()
        except OSError:
            pass


def _sid_bytes(autoridad: int, subs: list[int]) -> bytes:
    return bytes([1, len(subs)]) + autoridad.to_bytes(6, "big") + b"".join(s.to_bytes(4, "little") for s in subs)


def _rootdse_grupo(dn_dominio="DC=lab,DC=local"):
    return [_entry("", [
        ("defaultNamingContext", [dn_dominio.encode()]),
        ("configurationNamingContext", [b"CN=Configuration,DC=lab,DC=local"]),
        ("schemaNamingContext", [b"CN=Schema,CN=Configuration,DC=lab,DC=local"]),
        ("dnsHostName", [b"dc01.lab.local"]),
    ]), _done(0)]


def _ok(**kw):
    return dict(comprobar=lambda ip: None, tls=False, **kw)


class ConsultaTests(unittest.TestCase):
    def setUp(self):
        self.guid = uuid.uuid4()
        self.sd = bytes(range(20))

    def _escenario_completo(self):
        sid = _sid_bytes(5, [21, 111, 222, 333, 1000])
        dominio_p1 = [
            _entry("CN=Ana,DC=lab,DC=local", [
                ("objectClass", [b"top", b"person", b"user"]),
                ("objectSid", [sid]),
                ("objectGUID", [self.guid.bytes_le]),
                ("pwdLastSet", [b"132456789012345678"]),
                ("nTSecurityDescriptor", [self.sd]),
                ("member", [b"CN=G1,DC=lab,DC=local", b"CN=G2,DC=lab,DC=local"]),
                ("userCertificate", [b"\x30\x82basura"]),
            ]),
            _reference(),
            _done(0, cookie=b"cont"),
        ]
        dominio_p2 = [_entry("CN=Bob,DC=lab,DC=local", [("objectClass", [b"user"])]), _done(0, cookie=b"")]
        config = [_entry("CN=T,CN=Configuration,DC=lab,DC=local", [("name", [b"Plantilla"])]), _done(0)]
        schema = [_entry("CN=user,CN=Schema,CN=Configuration,DC=lab,DC=local",
                         [("name", [b"user"]), ("schemaIDGUID", [self.guid.bytes_le])]), _done(0)]
        return [[_bind_response(0)], _rootdse_grupo(), dominio_p1, dominio_p2, config, schema]

    def test_consulta_completa_escribe_el_log_y_resume(self):
        dc = FakeDC(self._escenario_completo())
        self.addCleanup(dc.cerrar)
        salida = io.StringIO()
        avisos = []
        res = ldap.consultar("10.0.0.5", "ana@lab.local", "secreta", salida,
                             **_ok(conectar=dc.conectar, aviso=avisos.append))
        texto = salida.getvalue()

        self.assertEqual(res["total"], 4)
        self.assertEqual(res["dns_host"], "dc01.lab.local")
        self.assertEqual(res["base"], "DC=lab,DC=local")
        self.assertEqual([b["nombre"] for b in res["busquedas"]], ["dominio", "configuracion", "esquema"])
        self.assertEqual(res["busquedas"][0]["objetos"], 2)       # Ana (página 1) + Bob (página 2)
        self.assertEqual(res["busquedas"][0]["referencias"], 1)
        self.assertFalse(res["detenida"])

        self.assertEqual(texto.count(ldap.SEPARADOR), 4)          # Ana, Bob, T y user (el rootDSE no se escribe)
        self.assertIn("distinguishedName: CN=Ana,DC=lab,DC=local", texto)
        self.assertIn("objectSid: S-1-5-21-111-222-333-1000", texto)
        self.assertIn(f"objectGUID: {str(self.guid).upper()}", texto)
        self.assertIn("pwdLastSet: 132456789012345678", texto)    # fecha como texto, no basura binaria
        self.assertIn(f"nTSecurityDescriptor: {base64.b64encode(self.sd).decode()}", texto)
        self.assertIn("member: CN=G1,DC=lab,DC=local, CN=G2,DC=lab,DC=local", texto)
        self.assertNotIn("userCertificate", texto)                # pyldapsearch lo descarta
        self.assertIn(f"schemaIDGUID: {base64.b64encode(self.guid.bytes_le).decode()}", texto)  # base64, no GUID
        self.assertTrue(texto.rstrip().endswith("Retrieved 4 results total."))

    def test_comprobar_que_rechaza_impide_conectar(self):
        llamadas = []

        def conectar(destino, timeout):
            llamadas.append(destino)
            raise AssertionError("no debería conectar")

        def comprobar(ip):
            raise ldap.FueraDeAlcance("excluida")

        with self.assertRaises(ldap.FueraDeAlcance):
            ldap.consultar("10.0.0.5", "ana", "secreta", io.StringIO(), comprobar=comprobar, conectar=conectar, tls=False)
        self.assertEqual(llamadas, [])

    def test_contrasena_vacia_no_conecta(self):
        llamadas = []
        with self.assertRaises(ldap.LdapError):
            ldap.consultar("10.0.0.5", "ana", "", io.StringIO(),
                           comprobar=lambda ip: llamadas.append(ip), conectar=lambda *a: 1 / 0, tls=False)
        # ni siquiera se comprueba el alcance: no hay nada que conectar
        self.assertEqual(llamadas, [])

    def test_bind_rechazado_con_subcodigo_de_ad(self):
        dc = FakeDC([[_bind_response(49, b"80090308: LdapErr: ..., data 52e, v2580")]])
        self.addCleanup(dc.cerrar)
        with self.assertRaises(ldap.LdapError) as caja:
            ldap.consultar("10.0.0.5", "ana", "malademas", io.StringIO(), **_ok(conectar=dc.conectar))
        self.assertEqual(caja.exception.codigo, 49)
        self.assertIn("usuario o contraseña incorrectos", str(caja.exception))
        self.assertNotIn("malademas", str(caja.exception))        # la contraseña nunca en el mensaje

    def test_bind_sin_tls_que_exige_firma_sugiere_tls(self):
        dc = FakeDC([[_bind_response(8, b"00002028: LdapErr: DSID-0C090259, strongerAuthRequired")]])
        self.addCleanup(dc.cerrar)
        with self.assertRaises(ldap.LdapError) as caja:
            ldap.consultar("10.0.0.5", "ana", "x", io.StringIO(), **_ok(conectar=dc.conectar))
        self.assertEqual(caja.exception.codigo, 8)
        self.assertIn("TLS", str(caja.exception))

    def test_la_contrasena_no_aparece_en_el_log_ni_en_la_salida(self):
        dc = FakeDC(self._escenario_completo())
        self.addCleanup(dc.cerrar)
        salida = io.StringIO()
        ldap.consultar("10.0.0.5", "ana@lab.local", "S3cr3t!clave", salida, **_ok(conectar=dc.conectar))
        self.assertNotIn("S3cr3t!clave", salida.getvalue())

    def test_control_critico_rechazado_reintenta_sin_criticidad(self):
        grupos = [[_bind_response(0)], _rootdse_grupo(),
                  [_done(12)],                                     # el DC rechaza los controles críticos
                  [_entry("CN=Ana,DC=lab,DC=local", [("objectClass", [b"user"])]), _done(0)],  # reintento sin ellos
                  [_done(0)], [_done(0)]]                          # configuración y esquema vacíos
        dc = FakeDC(grupos)
        self.addCleanup(dc.cerrar)
        avisos = []
        res = ldap.consultar("10.0.0.5", "ana", "secreta", io.StringIO(), **_ok(conectar=dc.conectar, aviso=avisos.append))
        self.assertTrue(res["busquedas"][0]["sin_criticidad"])
        self.assertEqual(res["busquedas"][0]["objetos"], 1)
        self.assertTrue(any("control" in a.lower() for a in avisos))

    def test_parar_entre_paginas_detiene_la_consulta(self):
        sid = _sid_bytes(5, [21, 1])
        grupos = [[_bind_response(0)], _rootdse_grupo(),
                  [_entry("CN=Ana,DC=lab,DC=local", [("objectSid", [sid])]), _done(0, cookie=b"hay-mas")]]
        dc = FakeDC(grupos)
        self.addCleanup(dc.cerrar)
        res = ldap.consultar("10.0.0.5", "ana", "secreta", io.StringIO(), **_ok(conectar=dc.conectar, parar=lambda: True))
        self.assertTrue(res["detenida"])
        self.assertEqual(res["busquedas"][0]["objetos"], 1)
        self.assertEqual(res["busquedas"][1]["error"], "no se llegó a lanzar (la consulta se detuvo antes)")


class BuscarTests(unittest.TestCase):
    """La consulta interactiva a medida: filas estructuradas para el portal, filtro/atributos/ámbito propios."""

    def _escenario(self, entradas):
        return [[_bind_response(0)], _rootdse_grupo(), [*entradas, _done(0)]]

    def test_devuelve_filas_estructuradas_y_escribe_log(self):
        sid = _sid_bytes(5, [21, 1, 2, 3, 1104])
        entrada = _entry("CN=Ana,DC=lab,DC=local", [
            ("samAccountName", [b"ana"]),
            ("objectSid", [sid]),
            ("servicePrincipalName", [b"MSSQLSvc/db:1433"]),
        ])
        dc = FakeDC(self._escenario([entrada]))
        self.addCleanup(dc.cerrar)
        salida = io.StringIO()
        res = ldap.buscar("10.0.0.5", "ana@lab.local", "secreta",
                          filtro="(&(samAccountType=805306368)(servicePrincipalName=*))",
                          atributos=["samAccountName", "objectSid", "servicePrincipalName"],
                          salida=salida, **_ok(conectar=dc.conectar))
        self.assertEqual(res["objetos"], 1)
        self.assertEqual(res["base"], "DC=lab,DC=local")
        self.assertEqual(res["dns_host"], "dc01.lab.local")
        self.assertFalse(res["truncado"])
        fila = res["filas"][0]
        self.assertEqual(fila["dn"], "CN=Ana,DC=lab,DC=local")
        self.assertIn(["objectSid", "S-1-5-21-1-2-3-1104"], fila["atributos"])   # SID canónico, no binario
        self.assertIn(["samAccountName", "ana"], fila["atributos"])
        self.assertIn("MSSQLSvc/db:1433", salida.getvalue())                     # el log bofhound también

    def test_filtro_invalido_no_conecta(self):
        llamadas = []
        with self.assertRaises(ValueError):
            ldap.buscar("10.0.0.5", "ana", "secreta", filtro="(sin igual)",
                        comprobar=lambda ip: llamadas.append(ip), conectar=lambda *a: 1 / 0, tls=False)
        self.assertEqual(llamadas, [])                                           # ni alcance ni socket

    def test_fuera_de_alcance_no_conecta(self):
        llamadas = []

        def conectar(destino, timeout):
            llamadas.append(destino)
            raise AssertionError("no debería conectar")

        with self.assertRaises(ldap.FueraDeAlcance):
            ldap.buscar("10.0.0.5", "ana", "secreta",
                        comprobar=lambda ip: (_ for _ in ()).throw(ldap.FueraDeAlcance("x")),
                        conectar=conectar, tls=False)
        self.assertEqual(llamadas, [])

    def test_scope_invalido(self):
        with self.assertRaises(ValueError):
            ldap.buscar("10.0.0.5", "ana", "secreta", scope=9, comprobar=lambda ip: None, conectar=lambda *a: 1 / 0)

    def test_contrasena_no_aparece_en_filas_ni_log(self):
        entrada = _entry("CN=Ana,DC=lab,DC=local", [("samAccountName", [b"ana"])])
        dc = FakeDC(self._escenario([entrada]))
        self.addCleanup(dc.cerrar)
        salida = io.StringIO()
        res = ldap.buscar("10.0.0.5", "ana", "S3cr3t!clave", salida=salida, **_ok(conectar=dc.conectar))
        self.assertNotIn("S3cr3t!clave", salida.getvalue())
        self.assertNotIn("S3cr3t!clave", repr(res["filas"]))

    def test_base_explicita_no_exige_rootdse(self):
        entrada = _entry("CN=X,OU=T,DC=lab,DC=local", [("name", [b"X"])])
        # rootDSE sin defaultNamingContext: con base explícita, la búsqueda igual va.
        grupos = [[_bind_response(0)],
                  [_entry("", [("dnsHostName", [b"dc01.lab.local"])]), _done(0)],
                  [entrada, _done(0)]]
        dc = FakeDC(grupos)
        self.addCleanup(dc.cerrar)
        res = ldap.buscar("10.0.0.5", "ana", "secreta", base="OU=T,DC=lab,DC=local", **_ok(conectar=dc.conectar))
        self.assertEqual(res["base"], "OU=T,DC=lab,DC=local")
        self.assertEqual(res["objetos"], 1)

    def test_tope_de_filas_marca_truncado(self):
        entradas = [_entry(f"CN=U{n},DC=lab,DC=local", [("name", [str(n).encode()])]) for n in range(3)]
        dc = FakeDC(self._escenario(entradas))
        self.addCleanup(dc.cerrar)
        res = ldap.buscar("10.0.0.5", "ana", "secreta", max_filas=2, **_ok(conectar=dc.conectar))
        self.assertEqual(res["objetos"], 3)
        self.assertEqual(len(res["filas"]), 2)
        self.assertTrue(res["truncado"])

    def test_objectclass_se_anade_a_los_atributos_para_cerberus(self):
        # Sin objectClass, bofhound dejaría todo como «Unknown Objects»: buscar lo añade a los atributos pedidos.
        entrada = _entry("CN=Ana,DC=lab,DC=local", [("name", [b"ana"])])
        dc = FakeDC(self._escenario([entrada]))
        self.addCleanup(dc.cerrar)
        ldap.buscar("10.0.0.5", "ana", "secreta", filtro="(name=ana)", atributos=["name", "memberOf"],
                    **_ok(conectar=dc.conectar))
        busqueda = dc.peticiones[2]                 # bind, rootDSE y, en tercer lugar, la búsqueda a medida
        self.assertIn(b"objectClass", busqueda)     # va en la lista de atributos aunque no se pidiera

    def test_sin_objectclass_respeta_la_omision(self):
        entrada = _entry("CN=Ana,DC=lab,DC=local", [("name", [b"ana"])])
        dc = FakeDC(self._escenario([entrada]))
        self.addCleanup(dc.cerrar)
        ldap.buscar("10.0.0.5", "ana", "secreta", filtro="(name=ana)", atributos=["name"],
                    incluir_objectclass=False, **_ok(conectar=dc.conectar))
        self.assertNotIn(b"objectClass", dc.peticiones[2])

    def test_con_objectclass_helper(self):
        self.assertEqual(ldap._con_objectclass(["name", "memberOf"]), ["name", "memberOf", "objectClass"])
        self.assertEqual(ldap._con_objectclass(["*"]), ["*"])                      # «*» ya devuelve objectClass
        self.assertEqual(ldap._con_objectclass(["name", "OBJECTCLASS"]), ["name", "OBJECTCLASS"])  # ya está
        self.assertEqual(ldap._con_objectclass([]), ["objectClass"])


class _SocketQueFalla:
    """Un socket ya conectado que revienta al usarlo."""

    def __init__(self, error):
        self.error = error

    def settimeout(self, _):
        pass

    def sendall(self, _):
        raise self.error

    def close(self):
        pass


class FalloDeRedTests(unittest.TestCase):
    def test_un_oserror_tras_conectar_es_ldaperror_sin_la_contrasena(self):
        for error in (ConnectionResetError("S3cr3t!"), ssl.SSLError("S3cr3t!"), TimeoutError("S3cr3t!")):
            conectar = lambda destino, timeout, e=error: _SocketQueFalla(e)
            for llamada in (lambda: ldap.buscar("10.0.0.1", "ana", "S3cr3t!", conectar=conectar, **_ok()),
                            lambda: ldap.consultar("10.0.0.1", "ana", "S3cr3t!", io.StringIO(), conectar=conectar,
                                                   **_ok())):
                with self.subTest(error=type(error).__name__), self.assertRaises(ldap.LdapError) as caso:
                    llamada()
                self.assertIn(type(error).__name__, str(caso.exception))
                self.assertNotIn("S3cr3t!", str(caso.exception))

    def test_el_dn_y_el_nombre_de_atributo_no_rompen_el_log(self):
        salida = io.StringIO()
        entrada = _entry("CN=a\r\nobjectClass: falso\x00", [("na\r\nme\x00", [b"v"])])
        _t, contenido, _ = ldap._leer_tlv(entrada, 0)
        ldap._escribir_entrada(salida, contenido)
        self.assertEqual(salida.getvalue(), ldap.SEPARADOR + "\ndistinguishedName: CN=a  objectClass: falso\n"
                         "na  me: v\n")


class BerYFiltroTests(unittest.TestCase):
    def test_entero_ida_y_vuelta(self):
        for n in (0, 1, 127, 128, 255, 500, 65535, 16777216):
            tag, cont, fin = ldap._leer_tlv(_entero(n), 0)
            self.assertEqual(tag, 0x02)
            self.assertEqual(int.from_bytes(cont, "big"), n)
            self.assertEqual(fin, len(_entero(n)))

    def test_longitud_larga(self):
        datos = _octet(b"x" * 1000)
        tag, cont, _ = ldap._leer_tlv(datos, 0)
        self.assertEqual((tag, len(cont)), (0x04, 1000))

    def test_tlv_cortado_es_error(self):
        with self.assertRaises(ldap.LdapError):
            ldap._leer_tlv(b"\x04\x05ab", 0)

    def test_filtro_igualdad_y_presencia(self):
        ber = ldap._filtro_ber("(&(objectClass=user)(schemaIDGUID=*))")
        tag, cont, _ = ldap._leer_tlv(ber, 0)
        self.assertEqual(tag, 0xA0)                                # and
        t1, c1, i = ldap._leer_tlv(cont, 0)
        self.assertEqual(t1, 0xA3)                                 # equalityMatch
        t2, c2, i = ldap._leer_tlv(cont, i)
        self.assertEqual(t2, 0x87)                                 # present
        self.assertEqual(c2, b"schemaIDGUID")

    def test_filtro_con_escape(self):
        ber = ldap._filtro_ber(r"(cn=a\2ab)")
        _t, cont, _ = ldap._leer_tlv(ber, 0)
        _t, attr, i = ldap._leer_tlv(cont, 0)
        _t, val, _ = ldap._leer_tlv(cont, i)
        self.assertEqual((attr, val), (b"cn", b"a*b"))

    def test_filtro_invalido(self):
        with self.assertRaises(ValueError):
            ldap._filtro_ber("(sin igual)")

    def test_filtro_substring_inicial_medio_final(self):
        ber = ldap._filtro_ber("(cn=a*b*c)")
        tag, cont, _ = ldap._leer_tlv(ber, 0)
        self.assertEqual(tag, 0xA4)                                # substrings
        _t, attr, i = ldap._leer_tlv(cont, 0)
        self.assertEqual(attr, b"cn")
        _t, sub, _ = ldap._leer_tlv(cont, i)                      # SEQUENCE de trozos
        trozos, j = [], 0
        while j < len(sub):
            t, c, j = ldap._leer_tlv(sub, j)
            trozos.append((t, c))
        self.assertEqual(trozos, [(0x80, b"a"), (0x81, b"b"), (0x82, b"c")])

    def test_filtro_substring_solo_any(self):
        ber = ldap._filtro_ber("(name=*SQL*)")
        _t, cont, _ = ldap._leer_tlv(ber, 0)
        _t, _attr, i = ldap._leer_tlv(cont, 0)
        _t, sub, _ = ldap._leer_tlv(cont, i)
        t, c, _ = ldap._leer_tlv(sub, 0)
        self.assertEqual((t, c), (0x81, b"SQL"))

    def test_filtro_substring_inicial(self):
        ber = ldap._filtro_ber("(samaccountname=adm*)")
        _t, cont, _ = ldap._leer_tlv(ber, 0)
        _t, _attr, i = ldap._leer_tlv(cont, 0)
        _t, sub, _ = ldap._leer_tlv(cont, i)
        t, c, _ = ldap._leer_tlv(sub, 0)
        self.assertEqual((t, c), (0x80, b"adm"))

    def test_filtro_substring_asterisco_escapado_no_es_comodin(self):
        # \2a es un «*» literal: no parte la subcadena ni se trata como comodín.
        ber = ldap._filtro_ber(r"(cn=a\2ab*)")
        _t, cont, _ = ldap._leer_tlv(ber, 0)
        _t, _attr, i = ldap._leer_tlv(cont, 0)
        _t, sub, _ = ldap._leer_tlv(cont, i)
        t, c, _ = ldap._leer_tlv(sub, 0)
        self.assertEqual((t, c), (0x80, b"a*b"))

    def test_filtro_extensible_regla_bitwise(self):
        ber = ldap._filtro_ber("(userAccountControl:1.2.840.113556.1.4.803:=4194304)")
        tag, cont, _ = ldap._leer_tlv(ber, 0)
        self.assertEqual(tag, 0xA9)                                # extensibleMatch
        t1, regla, i = ldap._leer_tlv(cont, 0)
        self.assertEqual((t1, regla), (0x81, b"1.2.840.113556.1.4.803"))   # matchingRule [1]
        t2, tipo, i = ldap._leer_tlv(cont, i)
        self.assertEqual((t2, tipo), (0x82, b"userAccountControl"))        # type [2]
        t3, valor, i = ldap._leer_tlv(cont, i)
        self.assertEqual((t3, valor), (0x83, b"4194304"))                  # matchValue [3]
        self.assertEqual(i, len(cont))                                     # sin dnAttributes

    def test_filtro_extensible_transitivo_valor_con_igual(self):
        # El valor (un DN) lleva «=»: el primer «=» de verdad es el de «:=».
        ber = ldap._filtro_ber(
            "(memberOf:1.2.840.113556.1.4.1941:=CN=Domain Admins,CN=Users,DC=MEGACORP,DC=COM)")
        _tag, cont, _ = ldap._leer_tlv(ber, 0)
        t1, regla, i = ldap._leer_tlv(cont, 0)
        self.assertEqual((t1, regla), (0x81, b"1.2.840.113556.1.4.1941"))
        _t2, _tipo, i = ldap._leer_tlv(cont, i)
        t3, valor, _ = ldap._leer_tlv(cont, i)
        self.assertEqual((t3, valor), (0x83, b"CN=Domain Admins,CN=Users,DC=MEGACORP,DC=COM"))

    def test_filtro_extensible_dn_attributes(self):
        ber = ldap._filtro_ber("(cn:dn:2.5.13.5:=x)")
        _tag, cont, _ = ldap._leer_tlv(ber, 0)
        tags = []
        j = 0
        while j < len(cont):
            t, c, j = ldap._leer_tlv(cont, j)
            tags.append((t, c))
        self.assertIn((0x84, b"\xff"), tags)                       # dnAttributes [4] = TRUE
        self.assertIn((0x81, b"2.5.13.5"), tags)

    def test_filtro_mayor_o_igual(self):
        ber = ldap._filtro_ber("(badPwdCount>=3)")
        tag, cont, _ = ldap._leer_tlv(ber, 0)
        self.assertEqual(tag, 0xA5)                                # greaterOrEqual
        _t, attr, i = ldap._leer_tlv(cont, 0)
        _t, val, _ = ldap._leer_tlv(cont, i)
        self.assertEqual((attr, val), (b"badPwdCount", b"3"))

    def test_filtro_menor_o_igual(self):
        ber = ldap._filtro_ber("(x<=1)")
        tag, _cont, _ = ldap._leer_tlv(ber, 0)
        self.assertEqual(tag, 0xA6)                                # lessOrEqual

    def test_filtro_combinado_del_cheatsheet(self):
        # Caso real: AND de igualdad + extensibleMatch (AS-REP roastable).
        ber = ldap._filtro_ber(
            "(&(samAccountType=805306368)(userAccountControl:1.2.840.113556.1.4.803:=4194304))")
        tag, cont, _ = ldap._leer_tlv(ber, 0)
        self.assertEqual(tag, 0xA0)                                # and
        t1, _c1, i = ldap._leer_tlv(cont, 0)
        t2, _c2, _ = ldap._leer_tlv(cont, i)
        self.assertEqual((t1, t2), (0xA3, 0xA9))                   # equalityMatch, extensibleMatch


class FormatoTests(unittest.TestCase):
    def test_sid_malo_se_descarta(self):
        self.assertIsNone(ldap._sid(b"\x01\x05corto"))

    def test_guid_de_16_bytes_en_mayusculas(self):
        g = uuid.uuid4()
        self.assertEqual(ldap._guid(g.bytes_le), str(g).upper())
        self.assertIsNone(ldap._guid(b"corto"))

    def test_valor_no_utf8_sale_en_base64(self):
        self.assertEqual(ldap._formato_valor("algo", [b"\xff\xfe"]), base64.b64encode(b"\xff\xfe").decode())

    def test_salto_de_linea_no_rompe_el_formato(self):
        self.assertEqual(ldap._formato_valor("descripcion", [b"a\r\nb"]), "a  b")


class ValidarLogTests(unittest.TestCase):
    def test_log_valido(self):
        ldap.validar_log(b"--------------------\ndistinguishedName: CN=x\nRetrieved 1 results total.\n")

    def test_no_utf8(self):
        with self.assertRaises(ValueError):
            ldap.validar_log(b"\xff\xfe\x00")

    def test_sin_objetos(self):
        with self.assertRaises(ValueError):
            ldap.validar_log(b"hola\nsin objetos\n")


if __name__ == "__main__":
    unittest.main()
