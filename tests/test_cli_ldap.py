"""El comando `keres ldap`: alcance, contraseña por la entrada estándar y log escrito (ldap.consultar simulado)."""
import io
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from keres import cli, ldap


def _busquedas():
    return [{"nombre": n, "base": "DC=lab", "objetos": 1, "referencias": 0, "sin_criticidad": False,
             "detenida": False, "error": ""} for n in ("dominio", "configuracion", "esquema")]


class CliLdapTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.rangos = self.root / "rangos.txt"
        self.rangos.write_text("10.10.0.0/17\n", encoding="utf-8")
        self.log = self.root / "dc.log"

    def _run(self, args, password="clave", patch_consultar=None):
        registro = {}

        def fake(dc, usuario, contrasena, salida, *, comprobar, **kw):
            comprobar(dc)
            registro["contrasena"] = contrasena
            registro["kw"] = kw
            salida.write("--------------------\ndistinguishedName: CN=x\nRetrieved 1 results total.\n")
            return {"dns_host": "dc01", "base": "DC=lab", "total": 1, "detenida": False, "busquedas": _busquedas()}

        with patch.object(cli.sys, "stdin", io.StringIO(password + "\n")), \
                patch("keres.ldap.consultar", patch_consultar or fake):
            cli.sys.stdin.isatty = lambda: False
            code = cli.main(args)
        return code, registro

    def test_consulta_escribe_el_log_y_pasa_la_contrasena(self):
        code, registro = self._run(["ldap", "--dc", "10.10.5.3", "-u", "ana@lab.local",
                                    "-r", str(self.rangos), "-o", str(self.log)])
        self.assertEqual(code, 0)
        self.assertEqual(registro["contrasena"], "clave")
        self.assertIn("distinguishedName: CN=x", self.log.read_text(encoding="utf-8"))

    def test_por_defecto_636_con_tls(self):
        code, registro = self._run(["ldap", "--dc", "10.10.5.3", "-u", "ana", "-r", str(self.rangos),
                                    "-o", str(self.log)])
        self.assertEqual(code, 0)
        self.assertEqual(registro["kw"]["puerto"], 636)
        self.assertIs(registro["kw"]["tls"], True)

    def test_sin_tls_y_otro_puerto(self):
        code, registro = self._run(["ldap", "--dc", "10.10.5.3", "-u", "ana", "-r", str(self.rangos),
                                    "-o", str(self.log), "--puerto", "389", "--sin-tls"])
        self.assertEqual(code, 0)
        self.assertEqual(registro["kw"]["puerto"], 389)
        self.assertIs(registro["kw"]["tls"], False)

    def test_un_dc_fuera_de_alcance_no_consulta(self):
        llamada = []
        code, _ = self._run(["ldap", "--dc", "8.8.8.8", "-u", "ana", "-r", str(self.rangos), "-o", str(self.log)],
                            patch_consultar=lambda *a, **k: llamada.append(1))
        self.assertEqual(code, 1)
        self.assertEqual(llamada, [])
        self.assertFalse(self.log.exists())

    def test_un_dc_que_es_un_nombre_se_rechaza(self):
        code, _ = self._run(["ldap", "--dc", "dc01.lab.local", "-u", "ana", "-r", str(self.rangos)],
                            patch_consultar=lambda *a, **k: 1 / 0)
        self.assertEqual(code, 2)

    def test_contrasena_vacia_no_consulta(self):
        llamada = []
        code, _ = self._run(["ldap", "--dc", "10.10.5.3", "-u", "ana", "-r", str(self.rangos)],
                            password="", patch_consultar=lambda *a, **k: llamada.append(1))
        self.assertEqual(code, 1)
        self.assertEqual(llamada, [])

    def test_un_fallo_de_ldap_devuelve_1(self):
        def rompe(dc, usuario, contrasena, salida, *, comprobar, **kw):
            comprobar(dc)
            raise ldap.LdapError("El DC rechazó la autenticación: usuario o contraseña incorrectos.", codigo=49)

        code, _ = self._run(["ldap", "--dc", "10.10.5.3", "-u", "ana", "-r", str(self.rangos), "-o", str(self.log)],
                            patch_consultar=rompe)
        self.assertEqual(code, 1)

    def test_biblioteca_lista_sin_conectar(self):
        salida = io.StringIO()
        with patch("keres.ldap.consultar", lambda *a, **k: 1 / 0), \
                patch("keres.ldap.buscar", lambda *a, **k: 1 / 0), \
                patch.object(cli.sys, "stdout", salida):
            code = cli.main(["ldap", "--biblioteca"])
        self.assertEqual(code, 0)
        self.assertIn("1.2.840.113556.1.4.803", salida.getvalue())    # salen los filtros del cheatsheet

    def test_consulta_a_medida_usa_buscar(self):
        registro = {}

        def fake_buscar(dc, usuario, contrasena, *, filtro, atributos, scope, comprobar, **kw):
            comprobar(dc)
            registro.update(filtro=filtro, atributos=atributos, scope=scope, contrasena=contrasena)
            if kw.get("salida") is not None:
                kw["salida"].write("--------------------\ndistinguishedName: CN=Ana\nRetrieved 1 results total.\n")
            return {"dns_host": "dc01", "base": "DC=lab", "scope": scope, "filtro": filtro, "objetos": 1,
                    "referencias": 0, "sin_criticidad": False, "detenida": False, "truncado": False,
                    "filas": [{"dn": "CN=Ana", "atributos": [["samAccountName", "ana"]]}]}

        salida = io.StringIO()
        with patch.object(cli.sys, "stdin", io.StringIO("clave\n")), \
                patch("keres.ldap.buscar", fake_buscar), \
                patch("keres.ldap.consultar", lambda *a, **k: 1 / 0), \
                patch.object(cli.sys, "stdout", salida):
            cli.sys.stdin.isatty = lambda: False
            code = cli.main(["ldap", "--dc", "10.10.5.3", "-u", "ana", "-r", str(self.rangos),
                             "--filtro", "(servicePrincipalName=*)", "--atributos", "samAccountName,objectSid",
                             "--scope", "un-nivel", "-o", str(self.log)])
        self.assertEqual(code, 0)
        self.assertEqual(registro["filtro"], "(servicePrincipalName=*)")
        self.assertEqual(registro["atributos"], ["samAccountName", "objectSid"])
        self.assertEqual(registro["scope"], 1)                        # un-nivel
        self.assertIn("CN=Ana", salida.getvalue())                    # las filas salen por stdout

    def _run_a_medida(self, extra):
        registro = {}

        def fake_buscar(dc, usuario, contrasena, *, filtro, atributos, scope, comprobar, **kw):
            comprobar(dc)
            registro["incluir_objectclass"] = kw.get("incluir_objectclass")
            registro["tls"], registro["puerto"] = kw.get("tls"), kw.get("puerto")
            return {"dns_host": "dc01", "base": "DC=lab", "scope": scope, "filtro": filtro, "objetos": 0,
                    "referencias": 0, "sin_criticidad": False, "detenida": False, "truncado": False, "filas": []}

        with patch.object(cli.sys, "stdin", io.StringIO("clave\n")), \
                patch("keres.ldap.buscar", fake_buscar), \
                patch("keres.ldap.consultar", lambda *a, **k: 1 / 0), \
                patch.object(cli.sys, "stdout", io.StringIO()):
            cli.sys.stdin.isatty = lambda: False
            code = cli.main(["ldap", "--dc", "10.10.5.3", "-u", "ana", "-r", str(self.rangos),
                             "--filtro", "(name=ana)", "--atributos", "name", "-o", str(self.log), *extra])
        return code, registro

    def test_a_medida_sin_tls_y_otro_puerto(self):
        code, registro = self._run_a_medida(["--puerto", "3268", "--sin-tls"])
        self.assertEqual(code, 0)
        self.assertEqual(registro["puerto"], 3268)
        self.assertIs(registro["tls"], False)

    def test_a_medida_anade_objectclass_por_defecto(self):
        code, registro = self._run_a_medida([])
        self.assertEqual(code, 0)
        self.assertTrue(registro["incluir_objectclass"])

    def test_sin_objectclass_omite_objectclass(self):
        code, registro = self._run_a_medida(["--sin-objectclass"])
        self.assertEqual(code, 0)
        self.assertFalse(registro["incluir_objectclass"])


if __name__ == "__main__":
    unittest.main()
