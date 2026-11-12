"""Instalaciones hechas con Dédalo 1.0: la base y las variables de entorno con el nombre antiguo."""
from contextlib import closing
import io
from pathlib import Path
import sqlite3
import tempfile
import unittest

from keres import cli, db

VIEJA = "dedalo.sqlite3"


def crear_base_antigua(carpeta: Path) -> None:
    """Una base con el esquema actual y una auditoría, como la dejó Dédalo 1.0."""
    with closing(sqlite3.connect(carpeta / VIEJA)) as con:
        con.execute("PRAGMA journal_mode = WAL")
        db.migrate(con)
        with con:
            con.execute("INSERT INTO auditoria (id, nombre, creada) VALUES ('a1', 'Cliente', '2026-09-28T00:00:00Z')")


class BaseAnteriorTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.carpeta = Path(self.temp.name)

    def tearDown(self):
        self.temp.cleanup()

    def nombres(self, con):
        return [fila[0] for fila in con.execute("SELECT nombre FROM auditoria ORDER BY nombre")]

    def test_copia_la_base_antigua_y_deja_el_original(self):
        crear_base_antigua(self.carpeta)
        with closing(db.connect(self.carpeta)) as con:
            self.assertEqual(self.nombres(con), ["Cliente"])
        self.assertTrue((self.carpeta / db.FILENAME).is_file())
        self.assertTrue((self.carpeta / VIEJA).is_file())
        with closing(sqlite3.connect(self.carpeta / VIEJA)) as original:
            self.assertEqual(self.nombres(original), ["Cliente"])

    def test_no_pisa_una_base_nueva(self):
        crear_base_antigua(self.carpeta)
        with closing(db.connect(self.carpeta)) as con:
            with con:
                con.execute("INSERT INTO auditoria (id, nombre, creada) VALUES ('a2', 'Nueva', '2026-11-12T00:00:00Z')")
        with closing(db.connect(self.carpeta)) as con:
            self.assertEqual(self.nombres(con), ["Cliente", "Nueva"])

    def test_sin_base_antigua_crea_una_vacia(self):
        with closing(db.connect(self.carpeta)) as con:
            self.assertEqual(self.nombres(con), [])
        self.assertFalse((self.carpeta / VIEJA).exists())

    def test_no_deja_restos_de_la_copia(self):
        crear_base_antigua(self.carpeta)
        with closing(db.connect(self.carpeta)):
            pass
        self.assertFalse(list(self.carpeta.glob("*copiando*")))

    def test_una_copia_fallida_no_deja_base_nueva_a_medias(self):
        (self.carpeta / VIEJA).write_bytes(b"esto no es una base SQLite" * 50)
        with self.assertRaises(sqlite3.DatabaseError):
            db.connect(self.carpeta)
        self.assertFalse((self.carpeta / db.FILENAME).exists())
        self.assertFalse(list(self.carpeta.glob("*copiando*")))


class VariablesAnterioresTests(unittest.TestCase):
    def aviso(self, entorno):
        salida = io.StringIO()
        cli.avisar_variables_anteriores(entorno, salida)
        return salida.getvalue()

    def test_avisa_con_el_nombre_nuevo_y_sin_el_valor(self):
        texto = self.aviso({"DEDALO_IA_CLAVE": "secreto-123"})
        self.assertIn("DEDALO_IA_CLAVE", texto)
        self.assertIn("KERES_IA_CLAVE", texto)
        self.assertNotIn("secreto-123", texto)

    def test_no_avisa_si_ya_esta_la_nueva(self):
        self.assertEqual(self.aviso({"DEDALO_MODELO": "x", "KERES_MODELO": "y"}), "")

    def test_no_avisa_sin_variables_antiguas(self):
        self.assertEqual(self.aviso({"KERES_MODELO": "y", "PATH": "z"}), "")


if __name__ == "__main__":
    unittest.main()
