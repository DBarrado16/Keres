"""Salida por túnel SOCKS de la ficha en el portal: rutas, estado, lanzamiento y lo que bloquea."""

from contextlib import closing, redirect_stderr
import io
import json
from pathlib import Path
import tempfile
import threading
import time
import unittest
from unittest.mock import patch
import urllib.error
import urllib.request

from keres import auditoria, escaneo, web
from keres.web import PortalServer, PortalStore
from tests.fake_socks import falso
from tests.test_escaneo import nmap_falso
from tests.test_web import payload


class Resultado:
    returncode = 0


class SocksPortalTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(self.temp.cleanup)
        base = Path(self.temp.name)
        (base / "bin").mkdir()
        self.store = PortalStore(base / "datos", nmap=nmap_falso(base / "bin"))
        self.addCleanup(self.store.close)
        self.server = PortalServer(("127.0.0.1", 0), self.store)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self.thread.join)
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.url = "http://127.0.0.1:" + str(self.server.server_address[1])
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        self.audit = self.store.create_audit({"nombre": "Cliente", "incluir": "10.10.0.0/17"})["id"]
        self.falso = falso(self, reenviar=False)

    def request(self, route, data=None, headers=None):
        values = {"Content-Type": "application/json", "X-Keres-Token": self.store.token}
        values.update(headers or {})
        request = urllib.request.Request(self.url + route, data=json.dumps(data).encode() if data is not None else None,
                                         headers=values)
        try:
            response = self.opener.open(request, timeout=10)
        except urllib.error.HTTPError as exc:
            response = exc
        with response:
            return response.status, json.loads(response.read() or b"null")

    def salida(self, direccion, activo):
        return self.request(f"/api/audits/{self.audit}/socks", {"direccion": direccion, "activo": activo})

    def estado(self):
        return self.request(f"/api/audits/{self.audit}/socks-estado")

    def importacion(self):
        status, job = self.request("/api/jobs", payload() | {"auditoria": self.audit})
        self.assertEqual(status, 201, job)
        return job

    @staticmethod
    def until(condition, timeout=10):
        limite = time.monotonic() + timeout
        while time.monotonic() < limite:
            if condition():
                return
            time.sleep(0.02)
        raise AssertionError("no llegó a cumplirse")

    def lanzar(self, job, run):
        with patch("keres.web.gowitness.find_gowitness", return_value="fake"), \
                patch("keres.web.gowitness.find_chrome", return_value="fake"), \
                patch("keres.web.subprocess.run", side_effect=run) as ejecutado, redirect_stderr(io.StringIO()):
            self.assertEqual(self.request("/api/jobs/" + job["id"] + "/start", {})[0], 202)
            self.until(lambda: self.store.detail(job["id"])["estado"] not in ("en_cola", "en_curso"))
        return ejecutado

    # --- Rutas y estado ---

    def test_guardar_activar_desactivar_y_cambiar(self):
        status, ficha = self.salida(self.falso.texto, True)
        self.assertEqual(status, 200, ficha)
        self.assertEqual((ficha["socks"], ficha["socks_activo"]), (self.falso.texto, True))
        self.assertNotIn("aviso", ficha)
        # La interfaz desactiva Nmap y el DNS con el mismo texto que daría el 409.
        self.assertEqual(ficha["bloqueos"], {"nmap": web.SOCKS_BLOQUEA_NMAP, "dns": web.SOCKS_BLOQUEA_DNS,
                                              "credenciales": web.SOCKS_BLOQUEA_CREDENCIALES})
        status, ficha = self.salida(self.falso.texto, False)
        self.assertEqual((ficha["socks"], ficha["socks_activo"]), (self.falso.texto, False))
        self.assertEqual(ficha["bloqueos"], {})
        status, ficha = self.salida("127.0.0.1:9050", True)
        self.assertEqual((ficha["socks"], ficha["socks_activo"]), ("127.0.0.1:9050", True))
        listada = next(a for a in self.store.audits() if a["id"] == self.audit)
        self.assertEqual((listada["socks"], listada["socks_activo"]), ("127.0.0.1:9050", True))

    def test_cargas_invalidas(self):
        for carga in ({"direccion": "10.0.0.1:1080", "activo": True}, {"direccion": "", "activo": True},
                      {"direccion": "127.0.0.1:1080", "activo": "sí"}, {"direccion": 1080, "activo": False}, []):
            with self.subTest(carga=carga):
                self.assertEqual(self.request(f"/api/audits/{self.audit}/socks", carga)[0], 400)
        self.assertEqual(self.request("/api/audits/" + "f" * 32 + "/socks",
                                      {"direccion": "127.0.0.1:1080", "activo": True})[0], 404)
        self.assertEqual(self.request(f"/api/audits/{self.audit}/socks", {"direccion": "127.0.0.1:1080", "activo": True},
                                      headers={"X-Keres-Token": "otro"})[0], 403)

    def test_estado_desactivada_no_toca_la_red(self):
        self.salida(self.falso.texto, False)
        with patch("keres.web.socks.saludar", side_effect=AssertionError("no debe saludar")):
            status, estado = self.estado()
        self.assertEqual((status, estado), (200, {"activo": False, "direccion": self.falso.texto, "estado": "desactivada"}))

    def test_estado_conectada_solo_saluda(self):
        self.salida(self.falso.texto, True)
        status, estado = self.estado()
        self.assertEqual((status, estado), (200, {"activo": True, "direccion": self.falso.texto, "estado": "conectada"}))
        self.assertEqual(self.falso.recibido, [{"saludo": b"\x05\x01\x00"}])

    def test_estado_sin_conexion(self):
        direccion = falso(self, saludo="cerrar").texto
        self.salida(direccion, True)
        self.assertEqual(self.estado(), (200, {"activo": True, "direccion": direccion, "estado": "sin_conexion"}))
        self.assertEqual(self.request("/api/audits/" + "f" * 32 + "/socks-estado")[0], 404)

    def test_probar_una_direccion_sin_guardarla(self):
        status, estado = self.request("/api/socks-probar", {"direccion": self.falso.texto})
        self.assertEqual((status, estado), (200, {"direccion": self.falso.texto, "estado": "conectada"}))
        self.assertEqual(self.falso.recibido, [{"saludo": b"\x05\x01\x00"}])
        caida = falso(self, saludo="cerrar").texto
        self.assertEqual(self.request("/api/socks-probar", {"direccion": caida}),
                         (200, {"direccion": caida, "estado": "sin_conexion"}))
        for carga in ({"direccion": "10.0.0.1:1080"}, {"direccion": ""}, {}, []):
            with self.subTest(carga=carga):
                self.assertEqual(self.request("/api/socks-probar", carga)[0], 400)
        self.assertEqual(self.request("/api/socks-probar", {"direccion": self.falso.texto},
                                      headers={"X-Keres-Token": "otro"})[0], 403)
        listada = next(a for a in self.store.audits() if a["id"] == self.audit)
        self.assertEqual((listada["socks"], listada["socks_activo"]), ("", False))

    # --- Lanzar la captura ---

    def test_captura_con_la_salida_activada_lleva_socks(self):
        self.salida(self.falso.texto, True)
        comandos = []
        self.lanzar(self.importacion(), lambda command, **kwargs: comandos.append(command) or Resultado())
        self.assertEqual(len(comandos), 1)
        self.assertEqual(comandos[0][comandos[0].index("--socks") + 1], self.falso.texto)

    def test_captura_con_la_salida_desactivada_no_lleva_socks(self):
        self.salida(self.falso.texto, False)
        comandos = []
        self.lanzar(self.importacion(), lambda command, **kwargs: comandos.append(command) or Resultado())
        self.assertNotIn("--socks", comandos[0])

    def test_captura_con_el_tunel_caido_no_se_lanza(self):
        self.salida(falso(self, saludo="cerrar").texto, True)
        job = self.importacion()
        ejecutado = self.lanzar(job, lambda command, **kwargs: Resultado())
        ejecutado.assert_not_called()
        detalle = self.store.detail(job["id"])
        self.assertEqual(detalle["estado"], "error")
        self.assertEqual(detalle["error"], web.SOCKS_CAIDO)
        with closing(self.store.database()) as con:
            fila = con.execute("SELECT estado, error FROM ejecucion WHERE id = ?",
                               (auditoria.capture_of(con, job["id"]),)).fetchone()
        self.assertEqual((fila["estado"], fila["error"]), ("error", web.SOCKS_CAIDO))

    def test_salida_ilegible_no_lanza_y_lo_dice(self):
        job = self.importacion()
        with patch("keres.web.auditoria.socks", side_effect=OSError("base bloqueada")):
            ejecutado = self.lanzar(job, lambda command, **kwargs: Resultado())
        ejecutado.assert_not_called()
        self.assertEqual(self.store.detail(job["id"])["error"], web.SOCKS_ILEGIBLE)

    def test_la_salida_se_lee_al_lanzar_y_avisa_de_la_captura_en_marcha(self):
        primera, segunda = self.importacion(), self.importacion()
        comandos, soltar, vista = [], threading.Event(), {}

        def run(command, **kwargs):
            comandos.append(command)
            if len(comandos) == 1:
                # Con la primera en marcha y la segunda en cola, se activa la salida.
                vista["respuesta"] = self.salida(self.falso.texto, True)
                soltar.wait(10)
            return Resultado()

        with patch("keres.web.gowitness.find_gowitness", return_value="fake"), \
                patch("keres.web.gowitness.find_chrome", return_value="fake"), \
                patch("keres.web.subprocess.run", side_effect=run), redirect_stderr(io.StringIO()):
            self.assertEqual(self.request("/api/jobs/" + primera["id"] + "/start", {})[0], 202)
            self.until(lambda: comandos)
            self.assertEqual(self.request("/api/jobs/" + segunda["id"] + "/start", {})[0], 202)
            self.until(lambda: "respuesta" in vista)
            soltar.set()
            self.until(lambda: self.store.detail(segunda["id"])["estado"] not in ("en_cola", "en_curso"))
        self.assertNotIn("--socks", comandos[0])                 # la que estaba en marcha sigue como empezó
        self.assertIn("--socks", comandos[1])                    # la de la cola toma la salida nueva
        status, ficha = vista["respuesta"]
        self.assertEqual(status, 200, ficha)
        self.assertIn("Prueba de portal", ficha["aviso"])

    # --- Lo que la salida bloquea ---

    def test_escanear_con_la_salida_activada_409(self):
        self.salida(self.falso.texto, True)
        status, cuerpo = self.request(f"/api/audits/{self.audit}/escanear",
                                      {"rangos": ["10.10.0.0/30"], "presets": ["rapido"], "capturar": False})
        self.assertEqual(status, 409)
        self.assertEqual(cuerpo["error"], web.SOCKS_BLOQUEA_NMAP)
        self.assertEqual(self.store.scans(self.audit)["escaneos"], [])

    def test_escaneo_en_cola_no_lanza_nmap_si_se_activa_la_salida(self):
        opciones = {"rangos": ["10.10.0.0/30"], "presets": ["rapido"], "capturar": False, "captura": {}}
        with closing(self.store.database()) as con:
            scan_id = auditoria.start_scan(con, self.audit, opciones)
            auditoria.set_socks(con, self.audit, self.falso.texto, True)
        with patch.object(escaneo, "escanear_trozo", side_effect=AssertionError("no debe lanzar Nmap")):
            self.store._run_scan(scan_id, self.audit)
        with closing(self.store.database()) as con:
            estado = auditoria.scan_status(con, scan_id)
        self.assertEqual((estado["estado"], estado["error"]), ("error", web.SOCKS_BLOQUEA_NMAP))

    # El DNS por ficha: sin servidor, con servidor elegido y por TCP, que es lo que podría parecer que cabe en el túnel.
    PETICIONES_DNS = ({"modo": "nombres"}, {"modo": "servidores"}, {"modo": "nombres", "servidor": "10.10.0.53"},
                      {"modo": "nombres", "servidor": "10.10.0.53", "tcp": True}, {"modo": "servidores", "tcp": True})

    def dns_en_cola(self, opciones):
        with closing(self.store.database()) as con:
            return auditoria.start_discovery(con, self.audit, {"rangos": ["10.10.0.0/30"]} | opciones, "DNS")

    def dns_estado(self, disc_id):
        with closing(self.store.database()) as con:
            estado = auditoria.discovery_status(con, disc_id)
        return estado["estado"], estado["error"]

    def test_descubrir_con_la_salida_activada_409(self):
        self.salida(self.falso.texto, True)
        for peticion in self.PETICIONES_DNS:
            with self.subTest(**peticion):
                status, cuerpo = self.request(f"/api/audits/{self.audit}/dns", peticion)
                self.assertEqual(status, 409)
                self.assertEqual(cuerpo["error"], web.SOCKS_BLOQUEA_DNS)
        with closing(self.store.database()) as con:
            self.assertIsNone(auditoria.discovery_of(con, self.audit))

    def test_descubrimiento_en_cola_no_consulta_si_se_activa_la_salida(self):
        for peticion in self.PETICIONES_DNS:
            with self.subTest(**peticion):
                self.store.set_audit_socks(self.audit, {"direccion": "", "activo": False})
                disc_id = self.dns_en_cola(peticion)
                self.activar()
                with patch("keres.web.descubrimiento.reverse_name", side_effect=AssertionError("no debe consultar")), \
                        patch("keres.web.descubrimiento.dns_server", side_effect=AssertionError("no debe consultar")):
                    self.store._run_discovery(self.audit, disc_id)
                self.assertEqual(self.dns_estado(disc_id), ("error", web.SOCKS_BLOQUEA_DNS))

    # --- Activar la salida a mitad ---

    def activar(self):
        self.store.set_audit_socks(self.audit, {"direccion": self.falso.texto, "activo": True})

    def test_nmap_en_marcha_se_para_y_no_lanza_mas_trozos(self):
        opciones = {"rangos": ["10.10.0.0/23"], "presets": ["rapido"], "capturar": False, "captura": {}}
        for durante in (True, False):     # activada mientras corre el trozo (lo para) o al acabarlo
            with self.subTest(durante=durante):
                self.store.set_audit_socks(self.audit, {"direccion": "", "activo": False})
                with closing(self.store.database()) as con:
                    scan_id = auditoria.start_scan(con, self.audit, opciones)
                trozos = []

                def trozo(*args, parar, **kwargs):
                    trozos.append(args)
                    self.assertFalse(parar())
                    self.activar()
                    if durante:
                        self.assertTrue(parar())
                    return {"relanzado": durante, "codigo": 1}

                with patch.object(escaneo, "escanear_trozo", side_effect=trozo):
                    self.store._run_scan(scan_id, self.audit)
                self.assertEqual(len(trozos), 1)
                with closing(self.store.database()) as con:
                    estado = auditoria.scan_status(con, scan_id)
                self.assertEqual((estado["estado"], estado["error"]), ("error", web.SOCKS_BLOQUEA_NMAP))

    def test_descubrimiento_en_marcha_deja_de_consultar(self):
        for peticion in ({"modo": "nombres"}, {"modo": "nombres", "servidor": "10.10.0.1", "tcp": True}):
            with self.subTest(**peticion):
                self.store.set_audit_socks(self.audit, {"direccion": "", "activo": False})
                disc_id = self.dns_en_cola(peticion | {"rangos": ["10.10.0.0/27"]})
                consultas = []

                def consulta(ip, *args, **kwargs):
                    consultas.append(ip)
                    self.activar()
                    return "", ""

                with patch("keres.web.descubrimiento.reverse_name", side_effect=consulta):
                    self.store._run_discovery(self.audit, disc_id)
                self.assertGreater(len(consultas), 0)
                self.assertLessEqual(len(consultas), 4)     # como mucho, las que ya habían pasado la comprobación (4 hilos)
                self.assertEqual(self.dns_estado(disc_id), ("error", web.SOCKS_BLOQUEA_DNS))

    # --- Credenciales ---

    def prueba_en_cola(self, job):
        with closing(self.store.database()) as con:
            return auditoria.start_credential_test(con, job["id"], {})

    def estado_credenciales(self, job):
        with closing(self.store.database()) as con:
            estado = auditoria.credential_status(con, job["id"])
        return estado["estado"], estado["error"]

    @staticmethod
    def objetivo(activo, entradas):
        return [{"puerto": 80, "protocolo": "tcp", "servicio": "http", "usuario": u, "clave": "x"} for u in ("a", "b")]

    def test_probar_credenciales_con_la_salida_activada_409(self):
        job = self.importacion()
        self.salida(self.falso.texto, True)
        with patch("keres.web.probador.probar", side_effect=AssertionError("no debe conectar")):
            status, cuerpo = self.request("/api/jobs/" + job["id"] + "/probar-credenciales", {})
        self.assertEqual((status, cuerpo["error"]), (409, web.SOCKS_BLOQUEA_CREDENCIALES))
        with closing(self.store.database()) as con:
            self.assertIsNone(auditoria.credential_status(con, job["id"]))

    def test_credenciales_en_cola_no_conectan_si_se_activa_la_salida(self):
        job = self.importacion()
        test_id = self.prueba_en_cola(job)
        self.activar()
        with patch("keres.web.credenciales.objetivos", side_effect=self.objetivo), \
                patch("keres.web.probador.probar", side_effect=AssertionError("no debe conectar")):
            self.store._run_credentials(job["id"], test_id)
        self.assertEqual(self.estado_credenciales(job), ("error", web.SOCKS_BLOQUEA_CREDENCIALES))

    def test_credenciales_en_marcha_no_siguen_si_se_activa_la_salida(self):
        job = self.importacion()
        test_id = self.prueba_en_cola(job)
        intentos = []

        def probar(ip, objetivo):
            intentos.append(ip)
            self.activar()
            return False

        with patch("keres.web.credenciales.objetivos", side_effect=self.objetivo), \
                patch("keres.web.time.sleep"), patch("keres.web.probador.probar", side_effect=probar), \
                redirect_stderr(io.StringIO()):
            self.store._run_credentials(job["id"], test_id)
        self.assertEqual(len(intentos), 1)
        self.assertEqual(self.estado_credenciales(job), ("error", web.SOCKS_BLOQUEA_CREDENCIALES))

    # --- Favicon (detección de versión) ---

    def detectar(self, manifiesto=None):
        """Una detección de versión con un servicio capturado en alcance; (descargas de favicon, servicios analizados)."""
        job = self.importacion()
        resultado = self.store.directory(job["id"]) / "resultado"
        resultado.mkdir(parents=True, exist_ok=True)
        (resultado / web.gowitness.DB_NAME).write_bytes(b"")
        if manifiesto:
            (resultado / web.report.MANIFEST).write_text(json.dumps(manifiesto), encoding="utf-8")
        with closing(self.store.database()) as con:
            version_id = auditoria.start_version(con, job["id"], {})
        analizados = []
        servicio = {"servicio_id": 1, "url": "http://10.10.5.10/"}
        with patch("keres.web.auditoria.capture_of", return_value="captura"), \
                patch("keres.web.auditoria.captured_services", return_value=[servicio]), \
                patch("keres.web.gowitness.read_fingerprint", return_value={}), \
                patch("keres.web.gowitness.find_result", return_value={"html": ""}), \
                patch.object(self.store, "_generator", return_value=None), \
                patch("keres.web.fingerprint.detectar", side_effect=lambda items, *a, **k: analizados.extend(items) or []), \
                patch("keres.web.favicones.descargar", return_value=None) as descargar:
            self.store._detect(job["id"], version_id, "openai", "modelo")
        return descargar.call_count, len(analizados)

    def test_deteccion_sin_salida_trae_el_favicon(self):
        self.assertEqual(self.detectar(), (1, 1))

    def test_deteccion_con_la_salida_activada_sigue_sin_favicon(self):
        self.activar()
        self.assertEqual(self.detectar(), (0, 1))

    def test_deteccion_de_una_captura_por_tunel_no_trae_el_favicon_aunque_se_desactive(self):
        self.assertEqual(self.detectar({"opciones": {"socks": "127.0.0.1:1080"}}), (0, 1))


if __name__ == "__main__":
    unittest.main()
