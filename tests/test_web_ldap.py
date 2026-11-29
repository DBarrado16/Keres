"""Consultas LDAP en el portal: consulta interactiva (resultados + log guardado y descargable), importar y biblioteca.

El volcado completo salió del portal (vive en la CLI); aquí solo quedan la consulta interactiva y la importación."""
from contextlib import closing
import json
import tempfile
import unittest
from unittest.mock import patch
from pathlib import Path
import threading
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from keres import auditoria, web
from keres.web import Conflict, PortalServer, PortalStore
from tests.fake_socks import falso, puerto_sin_nadie

NMAP_636 = ('<?xml version="1.0"?><nmaprun><host><status state="up"/><address addr="10.10.5.3" addrtype="ipv4"/>'
            '<ports><port protocol="tcp" portid="636"><state state="open"/><service name="ldapssl"/></port>'
            '<port protocol="tcp" portid="389"><state state="open"/><service name="ldap"/></port></ports></host></nmaprun>')

LOG_IMPORTADO = ("--------------------\ndistinguishedName: CN=Externo,DC=lab,DC=local\nobjectClass: user\n"
                 "Retrieved 1 results total.\n")


class LdapPortalTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(self.temp.cleanup)
        self.store = PortalStore(self.temp.name)
        self.addCleanup(self.store.close)
        self.audit = self.store.create_audit({"nombre": "Cliente", "incluir": "10.10.0.0/17"})["id"]

    def _importar_636(self):
        self.store.create({"nombre": "DC", "archivos": [{"nombre": "dc.xml", "contenido": NMAP_636}],
                           "opciones": {"timeout": 5, "delay": 0}, "auditoria": self.audit})

    # -- Salida por túnel SOCKS --------------------------------------------------------------------------------

    def _consulta(self, **extra):
        return {"dc": "10.10.5.3", "usuario": "ana@lab.local", "contrasena": "S3cr3t!", "filtro": "(objectClass=*)",
                "tls": False} | extra

    def _salida(self, direccion, activo=True):
        self.store.set_audit_socks(self.audit, {"direccion": direccion, "activo": activo})

    def test_con_salida_activada_la_consulta_sale_por_el_tunel(self):
        puerta = falso(self, reenviar=False)
        self._salida(puerta.texto)
        directa = AssertionError("nunca directa")
        with patch("keres.ldap._conectar_directo", side_effect=directa), self.assertRaises(Conflict):
            self.store.buscar_ldap(self.audit, self._consulta(puerto=1389))   # la puerta falsa no es un DC
        self.assertEqual(puerta.conexiones(), [{"atyp": 1, "host": "10.10.5.3", "puerto": 1389}])

    def test_con_la_puerta_caida_no_se_conecta_con_nadie(self):
        self._salida(f"127.0.0.1:{puerto_sin_nadie()}")
        with patch("keres.web.ldap.buscar", side_effect=AssertionError("no debe consultar")), \
                self.assertRaises(Conflict) as caso:
            self.store.buscar_ldap(self.audit, self._consulta())
        self.assertEqual(str(caso.exception), web.SOCKS_CAIDO_LDAP)

    def test_fuera_de_alcance_no_se_pide_nada_a_la_puerta(self):
        puerta = falso(self, reenviar=False)
        self._salida(puerta.texto)
        with self.assertRaises(Conflict):
            self.store.buscar_ldap(self.audit, self._consulta(dc="192.0.2.7"))
        self.assertEqual(puerta.recibido, [])

    def test_si_la_salida_se_activa_antes_de_conectar_no_sale_directa(self):
        puerta = falso(self, reenviar=False)
        registro = {}
        fake = self._fake_buscar(registro)

        def activar_y_buscar(*args, **kwargs):
            self._salida(puerta.texto)
            return fake(*args, **kwargs)

        with patch("keres.web.ldap.buscar", activar_y_buscar), self.assertRaises(Conflict) as caso:
            self.store.buscar_ldap(self.audit, self._consulta())
        self.assertEqual(str(caso.exception), web.SOCKS_CAMBIO_LDAP)
        self.assertEqual(registro, {})

    # -- Registro y descarga -----------------------------------------------------------------------------------

    def test_la_consulta_del_portal_se_registra_como_consulta_sin_contrasena(self):
        with patch("keres.web.ldap.buscar", self._fake_buscar({})):
            res = self.store.buscar_ldap(self.audit, self._consulta(puerto=1389))
        fila = self.store.ldap_consultas(self.audit)["consultas"][0]
        self.assertEqual(
            {k: fila[k] for k in ("id", "origen", "dc", "usuario", "puerto", "tls", "filtro", "total")},
            {"id": res["ldap_id"], "origen": "consulta", "dc": "10.10.5.3", "usuario": "ana@lab.local",
             "puerto": 1389, "tls": False, "filtro": "(objectClass=*)", "total": 1})
        with closing(self.store.database()) as con:
            opciones = con.execute("SELECT opciones FROM ejecucion WHERE id = ?", (res["ldap_id"],)).fetchone()[0]
        self.assertNotIn("S3cr3t!", opciones)

    def test_el_log_solo_se_sirve_de_ejecuciones_ldap(self):
        with patch("keres.web.ldap.buscar", self._fake_buscar({})):
            ldap_id = self.store.buscar_ldap(self.audit, self._consulta())["ldap_id"]
        self.assertTrue(self.store.ldap_descarga(ldap_id))
        with closing(self.store.database()) as con, con:   # la misma evidencia colgando de otro tipo de ejecución
            con.execute("UPDATE ejecucion SET tipo = 'escaneo' WHERE id = ?", (ldap_id,))
        with self.assertRaises(FileNotFoundError):
            self.store.ldap_descarga(ldap_id)

    # -- Consulta interactiva (buscar_ldap) -----------------------------------------------------------------

    def _fake_buscar(self, registro, objetos=1):
        def fake(dc, usuario, contrasena, *, filtro, atributos, scope, base, comprobar, conectar=None, tls=True,
                 puerto=636, salida=None, aviso=None, incluir_objectclass=True):
            comprobar(dc)   # ejercita la comprobación de alcance en vivo
            registro.update(contrasena=contrasena, usuario=usuario, filtro=filtro, atributos=atributos, scope=scope,
                            tls=tls, puerto=puerto, base=base, incluir_objectclass=incluir_objectclass)
            filas = []
            if objetos and salida is not None:
                salida.write("--------------------\ndistinguishedName: CN=Ana,DC=lab,DC=local\nobjectSid: S-1-5-21-9\n")
                salida.write("Retrieved 1 results total.\n")
                filas = [{"dn": "CN=Ana,DC=lab,DC=local", "atributos": [["objectSid", "S-1-5-21-9"]]}]
            return {"dns_host": "dc01.lab.local", "base": "DC=lab,DC=local", "scope": scope, "filtro": filtro,
                    "objetos": objetos, "referencias": 0, "sin_criticidad": False, "detenida": False,
                    "truncado": False, "filas": filas}
        return fake

    def test_consulta_interactiva_devuelve_filas_y_guarda_el_log(self):
        registro = {}
        with patch("keres.web.ldap.buscar", self._fake_buscar(registro)):
            res = self.store.buscar_ldap(self.audit, {
                "dc": "10.10.5.3", "usuario": "ana@lab.local", "contrasena": "S3cr3t!",
                "filtro": "(&(samAccountType=805306368)(servicePrincipalName=*))",
                "atributos": ["samAccountName", "servicePrincipalName"], "scope": 2})
        self.assertEqual(res["objetos"], 1)
        self.assertEqual(res["filas"][0]["dn"], "CN=Ana,DC=lab,DC=local")
        self.assertEqual(registro["contrasena"], "S3cr3t!")
        self.assertEqual(registro["atributos"], ["samAccountName", "servicePrincipalName"])
        self.assertTrue(registro["tls"])
        self.assertNotIn("S3cr3t!", json.dumps(res))               # la contraseña nunca vuelve al navegador
        self.assertIsNotNone(res["ldap_id"])
        with closing(self.store.database()) as con:
            self.assertEqual(auditoria.ldap_status(con, res["ldap_id"])["estado"], "completa")
        self.assertIn(b"CN=Ana", self.store.ldap_descarga(res["ldap_id"])[0])
        # La contraseña no queda en ningún fichero de la carpeta de datos (base incluida).
        for fichero in Path(self.temp.name).rglob("*"):
            if fichero.is_file() and fichero.suffix != ".lock" and "lock" not in fichero.name:
                self.assertNotIn(b"S3cr3t!", fichero.read_bytes(), fichero)

    def test_consulta_interactiva_incluye_objectclass_por_defecto(self):
        registro = {}
        with patch("keres.web.ldap.buscar", self._fake_buscar(registro)):
            self.store.buscar_ldap(self.audit, {"dc": "10.10.5.3", "usuario": "ana", "contrasena": "x",
                                                "filtro": "(name=ana)", "atributos": ["name"]})
        self.assertTrue(registro["incluir_objectclass"])           # objectClass se garantiza salvo confirmación

    def test_consulta_interactiva_omitir_objectclass_confirmado(self):
        registro = {}
        with patch("keres.web.ldap.buscar", self._fake_buscar(registro)):
            self.store.buscar_ldap(self.audit, {"dc": "10.10.5.3", "usuario": "ana", "contrasena": "x",
                                                "filtro": "(name=ana)", "atributos": ["name"],
                                                "omitir_objectclass": True})
        self.assertFalse(registro["incluir_objectclass"])          # el operador lo quitó y confirmó el aviso

    def test_consulta_interactiva_por_defecto_636_con_tls(self):
        registro = {}
        with patch("keres.web.ldap.buscar", self._fake_buscar(registro)):
            self.store.buscar_ldap(self.audit, {"dc": "10.10.5.3", "usuario": "ana", "contrasena": "x",
                                                "filtro": "(name=ana)"})
        self.assertEqual(registro["puerto"], 636)
        self.assertIs(registro["tls"], True)

    def test_consulta_interactiva_puerto_y_tls_elegidos(self):
        registro = {}
        with patch("keres.web.ldap.buscar", self._fake_buscar(registro)):
            self.store.buscar_ldap(self.audit, {"dc": "10.10.5.3", "usuario": "ana", "contrasena": "x",
                                                "filtro": "(name=ana)", "puerto": 389, "tls": False})
        self.assertEqual(registro["puerto"], 389)
        self.assertIs(registro["tls"], False)

    def test_consulta_interactiva_puerto_o_tls_invalidos_no_conectan(self):
        llamadas = []
        invalidos = [{"puerto": 0}, {"puerto": 65536}, {"puerto": True}, {"puerto": "636"}, {"puerto": None},
                     {"puerto": 636.0}, {"tls": "false"}, {"tls": 0}, {"tls": None}]
        with patch("keres.web.ldap.buscar", lambda *a, **k: llamadas.append(1)):
            for extra in invalidos:
                with self.subTest(extra=extra), self.assertRaises(ValueError):
                    self.store.buscar_ldap(self.audit, {"dc": "10.10.5.3", "usuario": "ana", "contrasena": "x",
                                                        "filtro": "(name=ana)", **extra})
        self.assertEqual(llamadas, [])                              # ninguno llegó a conectar

    def test_consulta_interactiva_sin_resultados_no_guarda(self):
        with patch("keres.web.ldap.buscar", self._fake_buscar({}, objetos=0)):
            res = self.store.buscar_ldap(self.audit, {"dc": "10.10.5.3", "usuario": "ana", "contrasena": "x",
                                                      "filtro": "(objectClass=noexiste)"})
        self.assertEqual(res["objetos"], 0)
        self.assertIsNone(res["ldap_id"])
        with closing(self.store.database()) as con:
            self.assertIsNone(con.execute("SELECT 1 FROM ejecucion WHERE tipo = 'ldap'").fetchone())

    def test_consulta_interactiva_dc_fuera_de_alcance(self):
        with patch("keres.web.ldap.buscar", self._fake_buscar({})):
            with self.assertRaises(Conflict):
                self.store.buscar_ldap(self.audit, {"dc": "10.20.0.1", "usuario": "ana", "contrasena": "x",
                                                    "filtro": "(objectClass=*)"})

    def test_consulta_interactiva_filtro_invalido(self):
        # Sin mock: el filtro inválido lo caza ldap.buscar -> ValueError, sin conectar con nadie.
        with self.assertRaises(ValueError):
            self.store.buscar_ldap(self.audit, {"dc": "10.10.5.3", "usuario": "ana", "contrasena": "x",
                                                "filtro": "(sin igual)"})

    def test_consulta_interactiva_atributos_raros(self):
        with self.assertRaises(ValueError):
            self.store.buscar_ldap(self.audit, {"dc": "10.10.5.3", "usuario": "ana", "contrasena": "x",
                                                "filtro": "(objectClass=*)", "atributos": ["ok", "mal atributo"]})

    def test_controladores_propuestos_son_ips_en_alcance_con_636(self):
        self._importar_636()
        datos = self.store.ldap_consultas(self.audit)
        self.assertIn("10.10.5.3", datos["controladores"])
        self.assertIn("certificado", datos["aviso_certificado"].lower())

    def test_biblioteca_crto_disponible(self):
        datos = self.store.ldap_biblioteca()
        self.assertGreater(len(datos["biblioteca"]), 20)
        self.assertTrue(all("filtro" in e for e in datos["biblioteca"]))

    # -- Alcance, con ldap.buscar de verdad y el socket simulado --------------------------------------------

    PETICION = {"dc": "10.10.5.3", "usuario": "ana", "contrasena": "S3cr3t!", "filtro": "(name=ana)",
                "puerto": 389, "tls": False}

    def test_conecta_a_la_ip_comprobada_y_el_fallo_no_filtra_la_contrasena(self):
        with patch("keres.ldap.socket.create_connection", side_effect=OSError("sin red")) as conectar:
            with self.assertRaises(Conflict) as fallo:
                self.store.buscar_ldap(self.audit, dict(self.PETICION))
        self.assertEqual(conectar.call_args.args[0], ("10.10.5.3", 389))
        self.assertNotIn("S3cr3t!", str(fallo.exception))

    def test_fuera_de_alcance_al_pedir_no_abre_socket(self):
        with patch("keres.ldap.socket.create_connection") as conectar, self.assertRaises(Conflict):
            self.store.buscar_ldap(self.audit, {**self.PETICION, "dc": "10.20.0.1"})
        conectar.assert_not_called()

    def test_si_el_alcance_cambia_antes_de_conectar_no_abre_socket(self):
        real = web.ldap.buscar

        def excluir_y_buscar(*args, **kwargs):   # la exclusión llega entre la petición y el socket
            self.store.update_audit(self.audit, {"nombre": "Cliente", "incluir": "10.10.0.0/17", "excluir": "10.10.5.3/32"})
            return real(*args, **kwargs)

        with patch("keres.web.ldap.buscar", excluir_y_buscar), patch("keres.ldap.socket.create_connection") as conectar:
            with self.assertRaises(Conflict):
                self.store.buscar_ldap(self.audit, dict(self.PETICION))
        conectar.assert_not_called()

    # -- Rutas HTTP ------------------------------------------------------------------------------------------

    def test_rutas_http_descargan_el_log_y_el_post_exige_token(self):
        server = PortalServer(("127.0.0.1", 0), self.store)
        self.addCleanup(server.server_close)
        hilo = threading.Thread(target=server.serve_forever, daemon=True)
        hilo.start()
        self.addCleanup(server.shutdown)
        base = f"http://127.0.0.1:{server.server_address[1]}"
        url = f"{base}/api/audits/{self.audit}/ldap-importar"
        cuerpo = json.dumps({"nombre": "dc01.log", "contenido": LOG_IMPORTADO}).encode()
        with self.assertRaises(HTTPError) as sin_token:
            urlopen(Request(url, cuerpo, {"Content-Type": "application/json"}), timeout=10)
        self.assertEqual(sin_token.exception.code, 403)
        sin_token.exception.close()
        cabeceras = {"Content-Type": "application/json", "X-Keres-Token": self.store.token}
        with urlopen(Request(url, cuerpo, cabeceras), timeout=10) as resp:
            ldap_id = json.load(resp)["id"]
        with urlopen(f"{base}/api/ldap/{ldap_id}/log", timeout=10) as resp:
            self.assertIn("attachment", resp.headers["Content-Disposition"])
            self.assertEqual(resp.read(), LOG_IMPORTADO.encode())
        for ruta in ("/api/ldap-biblioteca", f"/api/audits/{self.audit}/ldap"):
            with urlopen(base + ruta, timeout=10) as resp:
                self.assertEqual(resp.status, 200)

    # -- Importar un log hecho fuera ------------------------------------------------------------------------

    def test_importar_un_log_hecho_fuera(self):
        res = self.store.importar_ldap(self.audit, {"nombre": "dc01.log", "contenido": LOG_IMPORTADO})
        self.assertEqual(res["estado"], "completa")
        self.assertEqual(self.store.ldap_descarga(res["id"])[0], LOG_IMPORTADO.encode())
        self.assertEqual([c["id"] for c in self.store.ldap_consultas(self.audit)["consultas"]], [res["id"]])

    def test_lo_demas_ignora_las_ejecuciones_ldap(self):
        self._importar_636()
        antes = (self.store.list(), self.store.audits()[0], self.store.paquete_ia(self.audit))
        self.store.importar_ldap(self.audit, {"nombre": "dc01.log", "contenido": LOG_IMPORTADO})
        paquete = self.store.paquete_ia(self.audit)
        self.assertEqual(self.store.list(), antes[0])
        self.assertEqual(self.store.audits()[0], antes[1])
        self.assertEqual(paquete.keys(), antes[2].keys())
        self.assertNotIn("CN=Externo", json.dumps(paquete))
        self.store.close()
        otro = PortalStore(self.temp.name)          # y al reiniciar el portal tampoco estorban
        self.addCleanup(otro.close)
        self.assertEqual(otro.migration_failures, [])
        self.assertEqual(len(otro.list()), len(antes[0]))

    def test_importar_un_log_que_no_lo_es_da_error(self):
        with self.assertRaises(ValueError):
            self.store.importar_ldap(self.audit, {"nombre": "x.txt", "contenido": "esto no es un log\n"})


if __name__ == "__main__":
    unittest.main()
