"""Cliente SOCKS5 de la salida por túnel: dirección, saludo y conexión a la IP comprobada."""

import errno
import unittest

from keres import socks
from tests.fake_socks import falso, puerto_sin_nadie
from tests.test_proxy import ServidorDePrueba

ESPERA = 5


class DireccionTests(unittest.TestCase):
    def test_direcciones_locales_validas(self):
        self.assertEqual(socks.direccion("127.0.0.1:1080"), ("127.0.0.1", 1080))
        self.assertEqual(socks.direccion("[::1]:1080"), ("::1", 1080))
        # localhost se guarda como 127.0.0.1: no se resuelve en cada conexión.
        self.assertEqual(socks.direccion(" localhost:9050 "), ("127.0.0.1", 9050))
        self.assertEqual(socks.direccion("LOCALHOST:1"), ("127.0.0.1", 1))

    def test_direcciones_invalidas(self):
        for texto in ("", "127.0.0.1", "10.0.0.1:1080", "127.0.0.1:0", "127.0.0.1:70000", "127.0.0.1:abc",
                      "user@127.0.0.1:1080", "socks5://127.0.0.1:1080", "::1:1080", "127.0.0.2:1080",
                      "localhost.:1080", None, 1080):
            with self.subTest(texto=texto), self.assertRaises(ValueError):
                socks.direccion(texto)

    def test_texto(self):
        self.assertEqual(socks.texto(("127.0.0.1", 1080)), "127.0.0.1:1080")
        self.assertEqual(socks.texto(("::1", 1080)), "[::1]:1080")


class SaludoTests(unittest.TestCase):
    def test_saludo_solo_manda_el_saludo(self):
        puerta = falso(self)
        socks.saludar(puerta.direccion, timeout=ESPERA)
        self.assertEqual(puerta.recibido, [{"saludo": b"\x05\x01\x00"}])

    def test_puerta_caida(self):
        # Un puerto real sin nadie (en Windows tarda ~2 s en darse por rechazado); el resto usa saludo="cerrar".
        with self.assertRaises(socks.TunelCaido):
            socks.saludar(("127.0.0.1", puerto_sin_nadie()), timeout=ESPERA)

    def test_puerta_que_no_habla_socks(self):
        for saludo in ("basura", "sin_metodo", "cerrar"):
            with self.subTest(saludo=saludo), self.assertRaises(socks.TunelCaido):
                socks.saludar(falso(self, saludo=saludo).direccion, timeout=ESPERA)

    def test_puerta_muda(self):
        with self.assertRaises(socks.TunelCaido):
            socks.saludar(falso(self, saludo="mudo").direccion, timeout=0.3)

    def test_tunel_caido_no_es_un_puerto_cerrado(self):
        # El proxy distingue la puerta caída (tunel) de un objetivo que rechaza (rechazada).
        self.assertFalse(issubclass(socks.TunelCaido, ConnectionRefusedError))
        self.assertFalse(issubclass(socks.TunelCaido, TimeoutError))
        self.assertFalse(issubclass(socks.TunelCaido, PermissionError))


class ConectorTests(unittest.TestCase):
    def conectar(self, puerta, destino, timeout=ESPERA):
        conexion = socks.conector(puerta.direccion)(destino, timeout=timeout)
        self.addCleanup(conexion.close)
        return conexion

    def test_connect_lleva_la_ipv4(self):
        puerta = falso(self, reenviar=False)
        self.conectar(puerta, ("10.0.0.5", 443))
        self.assertEqual(puerta.conexiones(), [{"atyp": 1, "host": "10.0.0.5", "puerto": 443}])

    def test_connect_lleva_la_ipv6(self):
        puerta = falso(self, reenviar=False)
        self.conectar(puerta, ("fd00::5", 8443))
        self.assertEqual(puerta.conexiones(), [{"atyp": 4, "host": "fd00::5", "puerto": 8443}])

    def test_un_nombre_nunca_llega_a_la_puerta(self):
        puerta = falso(self)
        with self.assertRaises(ValueError):
            socks.conector(puerta.direccion)(("intranet.local", 443), timeout=ESPERA)
        self.assertEqual(puerta.recibido, [])

    def test_respuestas_de_error(self):
        for codigo, excepcion in {5: ConnectionRefusedError, 2: PermissionError, 6: TimeoutError}.items():
            with self.subTest(codigo=codigo), self.assertRaises(excepcion):
                self.conectar(falso(self, respuesta=codigo), ("10.0.0.5", 80))

    def test_inalcanzable(self):
        for codigo, numero in ((3, errno.ENETUNREACH), (4, errno.EHOSTUNREACH)):
            with self.subTest(codigo=codigo):
                with self.assertRaises(OSError) as contexto:
                    self.conectar(falso(self, respuesta=codigo), ("10.0.0.5", 80))
                self.assertEqual(contexto.exception.errno, numero)
                self.assertNotIsInstance(contexto.exception, socks.TunelCaido)

    def test_fallo_generico(self):
        for respuesta in (1, 7, 8, "cerrar"):
            with self.subTest(respuesta=respuesta):
                with self.assertRaises(OSError) as contexto:
                    self.conectar(falso(self, respuesta=respuesta), ("10.0.0.5", 80))
                for clase in (socks.TunelCaido, ConnectionRefusedError, PermissionError, TimeoutError):
                    self.assertNotIsInstance(contexto.exception, clase)
                self.assertIsNone(contexto.exception.errno)

    def test_destino_que_no_contesta_a_tiempo(self):
        with self.assertRaises(TimeoutError):
            self.conectar(falso(self, respuesta="mudo"), ("10.0.0.5", 80), timeout=0.3)

    def test_puerta_caida_o_que_no_habla_socks_es_tunel(self):
        for saludo in ("cerrar", "sin_metodo"):
            with self.subTest(saludo=saludo), self.assertRaises(socks.TunelCaido):
                self.conectar(falso(self, saludo=saludo), ("10.0.0.5", 80))

    def test_respuesta_con_otros_tipos_de_direccion(self):
        for atyp in (3, 4):
            with self.subTest(atyp=atyp):
                conexion = self.conectar(falso(self, reenviar=False, atyp_respuesta=atyp), ("10.0.0.5", 80))
                conexion.settimeout(0.2)
                with self.assertRaises(TimeoutError):
                    conexion.recv(1)    # no quedan bytes de la respuesta por leer

    def test_tunel_de_punta_a_punta(self):
        eco = ServidorDePrueba("eco")
        conexion = self.conectar(falso(self), ("127.0.0.1", eco.puerto))
        conexion.sendall(b"hola")
        self.assertEqual(conexion.recv(4), b"hola")
        conexion.close()
        eco.cerrar()


if __name__ == "__main__":
    unittest.main()
