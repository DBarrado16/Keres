"""Consultas LDAP en la base: la ejecución `ldap` creada al consultar o importar un log, y su evidencia.

El volcado en cola vive solo en la CLI: el portal ya no lo lanza, así que la base no tiene ciclo en_cola/en_curso."""
from pathlib import Path
import json
import sqlite3
import tempfile
import unittest

from keres import auditoria, db

LOG = ("--------------------\ndistinguishedName: CN=Ana,DC=lab,DC=local\nobjectClass: top, person, user\n"
       "Retrieved 1 results total.\n").encode()


class LdapRunTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.con = db.connect(self.root)
        self.audit = auditoria.default_audit(self.con)

    def tearDown(self):
        self.con.close()
        self.temp.cleanup()

    def opciones(self, ldap_id):
        return json.loads(self.con.execute("SELECT opciones FROM ejecucion WHERE id = ?", (ldap_id,)).fetchone()[0])

    def test_la_migracion_admite_el_tipo_ldap(self):
        self.assertEqual(self.con.execute("PRAGMA user_version").fetchone()[0], 13)
        ldap_id = auditoria.import_ldap_log(self.con, self.audit, "dc01.log", LOG, self.root)
        fila = self.con.execute("SELECT tipo, estado FROM ejecucion WHERE id = ?", (ldap_id,)).fetchone()
        self.assertEqual((fila["tipo"], fila["estado"]), ("ldap", "completa"))

    def test_la_migracion_conserva_lo_que_habia(self):
        viejo = sqlite3.connect(":memory:")
        viejo.row_factory = sqlite3.Row
        for version in range(1, 13):
            viejo.executescript(f"BEGIN;\n{db.MIGRATIONS[version]}\nPRAGMA user_version = {version};\nCOMMIT;")
        viejo.execute("INSERT INTO auditoria (id, nombre, creada) VALUES ('a', 'A', 'x')")
        tipos = ["importacion", "captura", "descubrimiento", "analisis", "credenciales", "version", "vuln", "escaneo"]
        for tipo in tipos:
            viejo.execute("INSERT INTO ejecucion (id, auditoria_id, tipo, nombre, estado, creada, manifiesto_registrado) "
                          "VALUES (?, 'a', ?, 'n', 'completa', 'x', 1)", (tipo, tipo))
        viejo.commit()
        self.assertEqual(db.migrate(viejo), 13)
        filas = viejo.execute("SELECT tipo, manifiesto_registrado FROM ejecucion").fetchall()
        self.assertEqual({(f["tipo"], f["manifiesto_registrado"]) for f in filas}, {(t, 1) for t in tipos})
        viejo.close()

    def test_ldap_status_solo_mira_las_ejecuciones_ldap(self):
        scan_id = auditoria.start_scan(self.con, self.audit, {})
        self.assertIsNone(auditoria.ldap_status(self.con, scan_id))
        ldap_id = auditoria.import_ldap_log(self.con, self.audit, "dc01.log", LOG, self.root)
        self.assertEqual(auditoria.ldap_status(self.con, ldap_id)["estado"], "completa")

    def test_importar_un_log_crea_una_ejecucion_completa(self):
        ldap_id = auditoria.import_ldap_log(self.con, self.audit, "dc01.log", LOG, self.root)
        fila = self.con.execute("SELECT tipo, estado, nombre FROM ejecucion WHERE id = ?", (ldap_id,)).fetchone()
        self.assertEqual((fila["tipo"], fila["estado"]), ("ldap", "completa"))
        self.assertIn("dc01.log", fila["nombre"])
        self.assertEqual(self.opciones(ldap_id), {"origen": "importado", "fichero": "dc01.log"})
        self.assertEqual(auditoria.ldap_log(self.con, ldap_id, self.root).read_bytes(), LOG)

    def test_lista_de_consultas_de_la_ficha(self):
        uno = auditoria.import_ldap_log(self.con, self.audit, "uno.log", LOG, self.root)
        dos = auditoria.import_ldap_log(self.con, self.audit, "dos.log", LOG, self.root)
        filas = auditoria.ldap_runs(self.con, self.audit)
        self.assertEqual({f["id"] for f in filas}, {uno, dos})
        self.assertTrue(all(f["origen"] == "importado" for f in filas))


if __name__ == "__main__":
    unittest.main()
