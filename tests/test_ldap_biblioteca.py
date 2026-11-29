"""La biblioteca CRTO: cada consulta tiene que ser parseable por el cliente, o no sería ejecutable desde el portal."""
import unittest

from keres import ldap
from keres.ldap_biblioteca import biblioteca


class BibliotecaTests(unittest.TestCase):
    def setUp(self):
        self.entradas = biblioteca()

    def test_no_esta_vacia(self):
        self.assertGreater(len(self.entradas), 20)

    def test_cada_filtro_parsea(self):
        for e in self.entradas:
            with self.subTest(titulo=e["titulo"]):
                ldap._filtro_ber(e["filtro"])        # ValueError si el parser no lo admite

    def test_campos_y_tipos(self):
        for e in self.entradas:
            with self.subTest(titulo=e["titulo"]):
                self.assertTrue(e["seccion"] and e["titulo"] and e["filtro"])
                self.assertIsInstance(e["atributos"], list)
                self.assertIn(e["scope"], (0, 1, 2))
                self.assertIsInstance(e["base"], str)

    def test_las_reglas_de_coincidencia_estan_cubiertas(self):
        # Marcador de que el parser extendido sigue habilitando las consultas clave del cheatsheet.
        filtros = " ".join(e["filtro"] for e in self.entradas)
        self.assertIn("1.2.840.113556.1.4.803", filtros)     # bitwise (AS-REP, delegación)
        self.assertIn("1.2.840.113556.1.4.1941", filtros)    # transitivo (pertenencia anidada)
        self.assertIn("*SQL*", filtros)                      # subcadena


if __name__ == "__main__":
    unittest.main()
