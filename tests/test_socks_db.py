"""La ficha guarda su salida por túnel SOCKS (migración 12)."""

import sqlite3
import tempfile
import unittest
from pathlib import Path

from keres import auditoria, db


class MigracionSocksTests(unittest.TestCase):
    def test_una_base_en_la_11_migra_sin_salida_activada(self):
        with tempfile.TemporaryDirectory() as temporal:
            con = sqlite3.connect(Path(temporal) / "base.sqlite3")
            try:
                con.execute("PRAGMA foreign_keys = ON")
                for version in range(1, 12):
                    con.executescript(f"BEGIN;\n{db.MIGRATIONS[version]}\nPRAGMA user_version = {version};\nCOMMIT;")
                con.execute("INSERT INTO auditoria (id, nombre, creada) VALUES ('a1', 'Cliente', '2026-11-18T00:00:00Z')")
                con.commit()
                db.migrate(con)
                self.assertGreaterEqual(con.execute("PRAGMA user_version").fetchone()[0], 12)
                self.assertEqual(con.execute("SELECT socks, socks_activo FROM auditoria").fetchone(), ("", 0))
                with self.assertRaises(sqlite3.IntegrityError), con:
                    con.execute("UPDATE auditoria SET socks_activo = 2")
            finally:
                con.close()


class SalidaSocksFichaTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.con = db.connect(self.temp.name)
        self.audit = auditoria.create_audit(self.con, "Cliente", "10.0.0.0/24")

    def tearDown(self):
        self.con.close()
        self.temp.cleanup()

    def test_ficha_nueva_sin_salida(self):
        self.assertEqual(auditoria.socks(self.con, self.audit), ("", False))
        ficha = [a for a in auditoria.audits(self.con) if a["id"] == self.audit][0]
        self.assertEqual((ficha["socks"], ficha["socks_activo"]), ("", False))

    def test_activar_desactivar_y_cambiar(self):
        auditoria.set_socks(self.con, self.audit, " 127.0.0.1:1080 ", True)
        self.assertEqual(auditoria.socks(self.con, self.audit), ("127.0.0.1:1080", True))
        auditoria.set_socks(self.con, self.audit, "127.0.0.1:1080", False)     # desactivar no borra la dirección
        self.assertEqual(auditoria.socks(self.con, self.audit), ("127.0.0.1:1080", False))
        auditoria.set_socks(self.con, self.audit, "[::1]:9050", True)
        self.assertEqual(auditoria.socks(self.con, self.audit), ("[::1]:9050", True))
        ficha = [a for a in auditoria.audits(self.con) if a["id"] == self.audit][0]
        self.assertEqual((ficha["socks"], ficha["socks_activo"]), ("[::1]:9050", True))

    def test_vaciar_la_direccion_desactivada(self):
        auditoria.set_socks(self.con, self.audit, "127.0.0.1:1080", True)
        auditoria.set_socks(self.con, self.audit, "", False)
        self.assertEqual(auditoria.socks(self.con, self.audit), ("", False))

    def test_valores_invalidos_no_cambian_nada(self):
        auditoria.set_socks(self.con, self.audit, "127.0.0.1:1080", False)
        for direccion, activo in (("", True), ("10.0.0.1:1080", True), ("10.0.0.1:1080", False),
                                  ("127.0.0.1", False), (None, False), ("127.0.0.1:1080", "sí")):
            with self.subTest(direccion=direccion, activo=activo), self.assertRaises(ValueError):
                auditoria.set_socks(self.con, self.audit, direccion, activo)
        self.assertEqual(auditoria.socks(self.con, self.audit), ("127.0.0.1:1080", False))

    def test_ficha_inexistente(self):
        with self.assertRaises(FileNotFoundError):
            auditoria.set_socks(self.con, "f" * 32, "127.0.0.1:1080", True)
        with self.assertRaises(FileNotFoundError):
            auditoria.socks(self.con, "f" * 32)


if __name__ == "__main__":
    unittest.main()
