import argparse
from contextlib import closing, nullcontext, redirect_stderr, redirect_stdout
import csv
from datetime import datetime, timezone
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import socket
import sqlite3
import threading
import tempfile
import time
import unittest
from unittest.mock import MagicMock, patch
import urllib.error
import urllib.request
import zipfile

from keres import auditoria, cli, cve, escaneo, favicones, gowitness, report, web
from keres.web import PortalStore, PortalServer
from tests.test_keres import LEAKLESS_REASON, ROOT, blocked_gorod, fake_database
from tests.test_gowitness_fingerprint import build_gowitness_db


def first_image(results):
    """Primera captura guardada de un resultado: resultado/rango/subred/capturas/*.png."""
    return sorted(Path(results).glob("*/*/capturas/*.png"))[0]


def model_answering(level="alta"):
    """Modelo falso, sin red, que contesta lo mismo a cada host."""
    def model(prompt, name, host, timeout=120, schema=None, **_):
        return json.dumps({"rol": "R", "nivel": level, "motivo": "m", "siguiente": "s"})
    return model


def model_waiting_at(call, release, level="alta"):
    """Modelo falso que en la pregunta número `call` espera a `release`, como uno lento; anota cada pregunta."""
    def model(prompt, name, host, timeout=120, schema=None, **_):
        model.calls.append(prompt)
        if len(model.calls) == call:
            release.wait(10)
        return json.dumps({"rol": "R", "nivel": level, "motivo": "m", "siguiente": "s"})
    model.calls = []
    return model


def payload():
    return {"nombre": "Prueba de portal", "archivos": [{"nombre": "escaneo.xml", "contenido": (ROOT / "ejemplos/escaneo.xml").read_text()}],
            # Solo 80 y 443 (3 objetivos con el ejemplo): la mayoría de pruebas cuentan con ese reparto.
            # Que por defecto se incluyan también los puertos web detectados se prueba aparte.
            "opciones": {"timeout": 5, "delay": 0, "por_servicio": False}}


class PortalTests(unittest.TestCase):
    def setUp(self):
        # Sin red en los tests: la descarga de KEV y Exploit-DB se simula (se prueba aparte, en test_red_externa).
        parche = patch("keres.web.exploits.actualizar_fuentes")
        self.fuentes = parche.start()
        self.addCleanup(parche.stop)
        self.temp = tempfile.TemporaryDirectory()
        self.store = PortalStore(self.temp.name)
        self.server = PortalServer(("127.0.0.1", 0), self.store)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.url = "http://127.0.0.1:" + str(self.server.server_address[1])
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        # El ejemplo trae 10.10.5.10 (80, 443), 10.10.6.20 (80) y 192.168.1.8 (443), que queda fuera.
        self.audit = self.store.create_audit({"nombre": "Cliente de prueba", "incluir": "10.10.0.0/17"})

    def payload(self):
        return payload() | {"auditoria": self.audit["id"]}

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.store.close()
        self.thread.join()
        self.temp.cleanup()

    def request(self, route, data=None, headers=None):
        values = {"Content-Type": "application/json", "X-Keres-Token": self.store.token}
        values.update(headers or {})
        request = urllib.request.Request(self.url + route, data=json.dumps(data).encode() if data is not None else None, headers=values)
        try:
            response = self.opener.open(request, timeout=5)
        except urllib.error.HTTPError as exc:
            response = exc
        with response:
            content = response.read()
            return response.status, content

    def create(self):
        status, content = self.request("/api/jobs", self.payload())
        self.assertEqual(status, 201, content)
        return json.loads(content)

    def stored(self, job_id):
        with closing(self.store.database()) as con:
            return auditoria.has_execution(con, job_id)

    def assert_whole(self, job_id):
        """La ejecución sigue en el historial, en la base y con su carpeta."""
        self.assertIn(job_id, self.store.jobs)
        self.assertTrue(self.stored(job_id))
        self.assertTrue((self.store.directory(job_id) / "entradas" / "nmap-00.txt").is_file())

    def test_upload_preview_is_persistent_and_does_not_capture(self):
        with patch("keres.web.subprocess.run") as run:
            job = self.create()
            self.assertEqual(job["total"], 3)
            self.assertEqual(job["subredes"], 2)
            self.assertEqual(job["fuera_alcance"], {"fuera": 1, "excluida": 0})
            self.assertEqual(job["auditoria"], self.audit["id"])
            self.assertEqual(job["estado"], "preparada")
            run.assert_not_called()
        # El estado y las opciones están en la base, no en un trabajo.json.
        directory = self.store.directory(job["id"])
        self.assertFalse((directory / "trabajo.json").exists())
        self.assertFalse((directory / "resultado").exists())
        with closing(self.store.database()) as con:
            stored = auditoria.portal_options(con, job["id"])
        self.assertEqual((stored["archivos"], stored["captura"]["timeout"]), (["escaneo.xml"], 5))
        status, content = self.request("/api/jobs")
        self.assertEqual(json.loads(content)[0]["id"], job["id"])

    def test_invalid_upload_and_options(self):
        data = self.payload()
        data["archivos"][0]["contenido"] = "no es nmap"
        self.assertEqual(self.request("/api/jobs", data)[0], 400)
        data = self.payload()
        data["opciones"]["hilos"] = 999
        self.assertEqual(self.request("/api/jobs", data)[0], 400)
        data = self.payload()
        data["auditoria"] = "a" * 32
        self.assertEqual(self.request("/api/jobs", data)[0], 400)
        self.assertFalse(self.store.jobs)
        for scope in ({"nombre": "X", "incluir": "10.0.0.0/80"}, {"nombre": "", "incluir": "10.0.0.0/8"},
                      {"nombre": "X", "incluir": "10.0.0.0/8", "excluir": "no-es-ip"}):
            with self.subTest(scope=scope):
                self.assertEqual(self.request("/api/audits", scope)[0], 400)
        self.assertEqual(len(json.loads(self.request("/api/audits")[1])), 1)

    def test_delete_removes_only_selected_job_and_persists_after_restart(self):
        job, other = self.create(), self.create()
        directory = self.store.directory(job["id"])
        captures = directory / "resultado" / "capturas"
        captures.mkdir(parents=True)
        (captures / "test.png").write_bytes(b"test-image")
        route = "/api/jobs/" + job["id"]
        self.assertEqual(self.request(route + "/delete", {})[0], 200)
        self.assertFalse(directory.exists())
        self.assertEqual(self.request(route)[0], 404)
        self.assertEqual(self.request(route + "/delete", {})[0], 404)
        self.assertTrue((self.store.directory(other["id"]) / "entradas" / "nmap-00.txt").is_file())
        self.store.close()
        self.store = PortalStore(self.temp.name)
        self.server.store = self.store
        self.assertEqual([item["id"] for item in self.store.list()], [other["id"]])
        self.assertEqual(self.request("/api/jobs/" + other["id"] + "/delete", {})[0], 200)
        self.assertEqual(json.loads(self.request("/api/jobs")[1]), [])

    def test_delete_rejects_active_jobs_and_requires_same_origin_token(self):
        job = self.create()
        route = "/api/jobs/" + job["id"] + "/delete"
        for headers in ({"X-Keres-Token": "wrong"}, {"Origin": "https://example.org"}):
            self.assertEqual(self.request(route, {}, headers)[0], 403)
        self.assertEqual(self.request(route)[0], 404)
        for state in ("en_cola", "en_curso", "deteniendo"):
            with self.subTest(state=state):
                self.store.jobs[job["id"]]["estado"] = state
                self.assertEqual(self.request(route, {})[0], 409)
                self.assertTrue(self.store.directory(job["id"]).exists())
        self.store.jobs[job["id"]]["estado"] = "preparada"

    def test_delete_rejects_directory_alias_and_retains_job_on_disk_error(self):
        job, other = self.create(), self.create()
        route = "/api/jobs/" + job["id"] + "/delete"
        other_directory = self.store.directory(other["id"])
        with patch.object(self.store, "directory", return_value=other_directory), patch("keres.web.shutil.rmtree") as remove:
            self.assertEqual(self.request(route, {})[0], 400)
            remove.assert_not_called()
        with patch.object(Path, "rename", side_effect=PermissionError("Archivo ocupado")):
            self.assertEqual(self.request(route, {})[0], 500)
        self.assert_whole(job["id"])

    def test_delete_keeps_folder_and_job_when_database_fails(self):
        job = self.create()
        directory = self.store.directory(job["id"])
        route = "/api/jobs/" + job["id"] + "/delete"
        with patch("keres.web.auditoria.delete_execution", side_effect=sqlite3.OperationalError("database is locked")):
            self.assertEqual(self.request(route, {})[0], 500)
        # Sin borrar de la base no se borra nada, y se puede reintentar.
        self.assert_whole(job["id"])
        self.assertEqual(self.request(route, {})[0], 200)
        self.assertFalse(directory.exists())
        self.assertFalse(self.stored(job["id"]))

    def test_a_delete_that_cannot_remove_the_folder_tells_the_browser(self):
        job = self.create()
        with patch("keres.web.shutil.rmtree", side_effect=PermissionError("Archivo ocupado")), \
                redirect_stderr(io.StringIO()):
            status, content = self.request("/api/jobs/" + job["id"] + "/delete", {})
        self.assertEqual(status, 200, content)
        answer = json.loads(content)
        self.assertEqual(answer["eliminada"], job["id"])
        self.assertIn("carpeta", answer["aviso"])
        self.assertIn("se borrará al volver a abrir el portal", answer["aviso"])
        self.assertNotIn("aviso", json.loads(self.request("/api/jobs/" + self.create()["id"] + "/delete", {})[1]))
        # La página lo enseña como texto, nunca como HTML.
        self.assertIn(b"answer.aviso", self.request("/app.js")[1])
        self.reopen()  # el arranque termina el borrado
        self.assertEqual([p.name for p in Path(self.temp.name).iterdir() if p.is_dir()], [])

    def test_reopening_restores_a_run_whose_folder_could_not_go_back(self):
        job = self.create()
        rename, calls = Path.rename, []

        def fails_going_back(path, target):
            calls.append(target)
            if len(calls) > 1:
                raise PermissionError("Archivo ocupado")
            return rename(path, target)

        with patch.object(Path, "rename", fails_going_back), \
                patch("keres.web.auditoria.delete_execution", side_effect=sqlite3.OperationalError("database is locked")):
            self.assertEqual(self.request("/api/jobs/" + job["id"] + "/delete", {})[0], 500)
        self.assertFalse(self.store.directory(job["id"]).exists())
        self.reopen()
        self.assert_whole(job["id"])

    def test_a_run_whose_folder_is_gone_says_so_and_can_be_deleted(self):
        gone, healthy = self.create(), self.create()
        shutil.rmtree(self.store.directory(gone["id"]))
        with redirect_stderr(io.StringIO()):
            self.reopen()
        self.assertEqual({item["id"] for item in self.store.list()}, {gone["id"], healthy["id"]})
        detail = self.store.detail(gone["id"])
        self.assertEqual((detail["estado"], detail["total"]), ("error", 0))
        self.assertIn("su carpeta ya no está", detail["error"])
        # Borrarla quita de la base la ejecución y el Nmap que solo ella aportaba.
        self.assertEqual(self.request("/api/jobs/" + gone["id"] + "/delete", {})[0], 200)
        self.assertFalse(self.stored(gone["id"]))
        self.assert_whole(healthy["id"])
        # También si la carpeta desaparece con el portal abierto.
        shutil.rmtree(self.store.directory(healthy["id"]))
        self.assertEqual(self.request("/api/jobs/" + healthy["id"] + "/delete", {})[0], 200)
        self.assertFalse(self.stored(healthy["id"]))
        with closing(self.store.database()) as con:
            self.assertEqual(con.execute("SELECT COUNT(*) FROM activo").fetchone()[0], 0)

    def test_reopening_never_follows_a_link_named_like_a_set_aside_run(self):
        outside = Path(self.temp.name) / "fuera"
        outside.mkdir()
        (outside / "dato.txt").write_text("x", encoding="utf-8")
        link = Path(self.temp.name) / ("." + "a" * 32)
        if os.name == "nt":
            import _winapi
            _winapi.CreateJunction(str(outside), str(link))
        else:
            link.symlink_to(outside, target_is_directory=True)
        self.reopen()
        self.assertTrue((outside / "dato.txt").is_file())

    @staticmethod
    def until(condition):
        deadline = time.monotonic() + 10
        while not condition() and time.monotonic() < deadline:
            time.sleep(.02)

    def settled(self, job_id):
        """Espera a que el análisis de una ejecución deje de estar en marcha y devuelve el detalle."""
        self.until(lambda: self.store.detail(job_id)["analisis"]["estado"] not in ("en_cola", "en_curso", "deteniendo"))
        return self.store.detail(job_id)

    def analyse(self, job_id, model):
        """Lanza el análisis con un modelo falso y espera a que termine."""
        with patch("keres.web.modelo.generate", side_effect=model):
            status, content = self.request("/api/jobs/" + job_id + "/analizar", {})
            self.assertEqual(status, 202, content)
            return self.settled(job_id)

    def test_analysis_requires_the_session_token_and_same_origin(self):
        job = self.create()
        with patch("keres.web.modelo.generate") as model:
            for route in ("analizar", "detener-analisis"):
                for headers in ({"X-Keres-Token": "wrong"}, {"Origin": "https://example.org"}):
                    with self.subTest(route=route, headers=headers):
                        self.assertEqual(self.request("/api/jobs/" + job["id"] + "/" + route, {}, headers)[0], 403)
            self.assertIsNone(self.store.detail(job["id"])["analisis"])
        model.assert_not_called()

    def test_the_portal_lists_the_models_of_the_ai_server(self):
        models = [{"nombre": "fsec-analyst:latest"}]
        with patch("keres.web.modelo.list_models", return_value=models) as listed:
            status, content = self.request("/api/modelos")
        self.assertEqual((status, json.loads(content)), (200, {"modelos": models, "error": ""}))
        listed.assert_called_once_with(web.modelo.IA_URL, aceptado="", sin_internet=False)

    def test_the_model_list_explains_when_the_server_does_not_answer(self):
        with patch("keres.web.modelo.list_models", side_effect=ValueError("No se pudo hablar con el servidor de IA")):
            status, content = self.request("/api/modelos")
        self.assertEqual((status, json.loads(content)["modelos"], json.loads(content)["error"]),
                         (200, [], "No se pudo hablar con el servidor de IA"))

    def test_the_analysis_uses_the_model_chosen_in_the_portal(self):
        job, names = self.create(), []

        def model(prompt, name, host, timeout=120, schema=None, **_):
            names.append(name)
            return json.dumps({"rol": "R", "nivel": "media", "motivo": "m", "siguiente": "s"})

        status, content = self.request("/api/ia-config", {"modelo": "qwen3:8b"})
        self.assertEqual((status, json.loads(content)["modelo"]), (200, "qwen3:8b"))
        with patch("keres.web.modelo.generate", side_effect=model):
            status, content = self.request("/api/jobs/" + job["id"] + "/analizar", {})
            self.assertEqual(status, 202, content)
            self.settled(job["id"])
        self.assertEqual(set(names), {"qwen3:8b"})
        with closing(self.store.database()) as con:
            options = json.loads(con.execute("SELECT opciones FROM ejecucion WHERE tipo = 'analisis'").fetchone()[0])
        self.assertEqual(options["modelo"], "qwen3:8b")  # queda anotado con qué modelo se analizó

    def test_a_model_name_that_is_not_a_local_model_is_refused(self):
        for chosen in ("gpt-oss:120b-cloud", 7):  # la forma de cada nombre se prueba en test_modelo
            with self.subTest(chosen=chosen):
                self.assertEqual(self.request("/api/ia-config", {"modelo": chosen})[0], 400)
        self.assertEqual(self.store.ia_config()["modelo"], web.modelo.DEFAULT_MODEL)  # no se guardó ninguno

    def credential_probe(self, resultado):
        """Prueba de credenciales falsa, sin red: `resultado(ip, objetivo) -> bool`."""
        return patch("keres.web.probador.probar", side_effect=resultado)

    def settled_credentials(self, job_id):
        """Espera a que la prueba de credenciales deje de estar en marcha y devuelve el detalle."""
        self.until(lambda: self.store.detail(job_id)["credenciales"]["estado"] not in ("en_cola", "en_curso", "deteniendo"))
        return self.store.detail(job_id)

    def settled_discovery(self):
        """Espera a que el descubrimiento DNS de la ficha deje de estar en marcha y devuelve su vista."""
        self.until(lambda: self.store.dns(self.audit["id"])["descubrimiento"]["estado"]
                   not in ("en_cola", "en_curso", "deteniendo"))
        return self.store.dns(self.audit["id"])

    def descubrir(self, payload):
        return self.request(f"/api/audits/{self.audit['id']}/dns", payload)

    def test_credential_test_needs_the_token_and_same_origin(self):
        job = self.create()
        with patch("keres.web.probador.probar") as probar:
            for route in ("probar-credenciales", "detener-credenciales"):
                for headers in ({"X-Keres-Token": "wrong"}, {"Origin": "https://example.org"}):
                    self.assertEqual(self.request("/api/jobs/" + job["id"] + "/" + route, {}, headers)[0], 403)
            self.assertIsNone(self.store.detail(job["id"])["credenciales"])
        probar.assert_not_called()

    def test_running_a_credential_test_stores_what_got_in(self):
        job = self.create()
        def probar(ip, objetivo):
            return objetivo["clave"] == "admin"
        with self.credential_probe(probar):
            self.assertEqual(self.request("/api/jobs/" + job["id"] + "/probar-credenciales", {})[0], 202)
            detail = self.settled_credentials(job["id"])
        self.assertEqual(detail["credenciales"]["estado"], "completa")
        # al menos un «entró» si el laboratorio de prueba tiene un servicio web con admin/admin
        self.assertTrue(any(r["estado"] == "entrada" for r in detail["credenciales_resultados"]) or detail["credenciales_resultados"] == [])

    def test_a_credential_test_in_progress_is_not_restarted(self):
        job = self.create()
        self.store.jobs[job["id"]]["estado"] = "en_curso"
        self.assertEqual(self.request("/api/jobs/" + job["id"] + "/probar-credenciales", {})[0], 409)
        self.store.jobs[job["id"]]["estado"] = "preparada"

    def test_a_broken_catalog_does_not_stop_the_portal(self):
        with patch("keres.web.catalogo.cargar", side_effect=ValueError("catálogo roto")), redirect_stderr(io.StringIO()):
            self.reopen()  # _load vuelve a correr al reabrir el portal
        self.assertEqual(self.request("/api/jobs")[0], 200)  # el portal sigue en pie

    def test_credentials_need_the_scope_defined(self):
        audit = self.store.create_audit({"nombre": "Sin alcance", "incluir": ""})
        job = json.loads(self.request("/api/jobs", payload() | {"auditoria": audit["id"]})[1])
        self.assertEqual(self.request("/api/jobs/" + job["id"] + "/probar-credenciales", {})[0], 409)

    FTP_DOS = ("<?xml version='1.0'?><nmaprun>"
               "<host><status state='up'/><address addr='10.10.1.1' addrtype='ipv4'/><ports>"
               "<port protocol='tcp' portid='21'><state state='open'/><service name='ftp' product='vsftpd'/></port></ports></host>"
               "<host><status state='up'/><address addr='10.10.1.2' addrtype='ipv4'/><ports>"
               "<port protocol='tcp' portid='21'><state state='open'/><service name='ftp' product='vsftpd'/></port></ports></host>"
               "</nmaprun>")

    def test_a_host_excluded_mid_run_is_not_connected_to(self):
        contenido = [{"nombre": "dos.xml", "contenido": self.FTP_DOS}]
        job = json.loads(self.request("/api/jobs", {"nombre": "Dos FTP", "archivos": contenido,
                                                    "opciones": {}, "auditoria": self.audit["id"]})[1])
        conectados, started, release = [], threading.Event(), threading.Event()

        def probar(ip, objetivo):
            conectados.append(ip)
            if len(conectados) == 1:
                started.set(); release.wait(10)
            return False

        with patch("keres.web.probador.probar", side_effect=probar):
            self.assertEqual(self.request("/api/jobs/" + job["id"] + "/probar-credenciales", {})[0], 202)
            started.wait(10)  # está conectando al primer host
            self.store.update_audit(self.audit["id"], {"nombre": "Cliente de prueba", "incluir": "10.10.0.0/17", "excluir": "10.10.1.2"})
            release.set()
            self.settled_credentials(job["id"])
        # El segundo host, excluido a mitad, no se llega a conectar: el alcance se recomprueba en vivo.
        self.assertNotIn("10.10.1.2", conectados)
        self.assertIn("10.10.1.1", conectados)

    def test_discovery_needs_the_token_and_same_origin(self):
        self.create()
        with patch("keres.web.descubrimiento.sweep") as sweep:
            for route in ("dns", "dns-detener"):
                for headers in ({"X-Keres-Token": "wrong"}, {"Origin": "https://example.org"}):
                    url = f"/api/audits/{self.audit['id']}/{route}"
                    self.assertEqual(self.request(url, {"modo": "nombres"}, headers)[0], 403)
            self.assertIsNone(self.store.dns(self.audit["id"])["descubrimiento"])
        sweep.assert_not_called()

    def test_discovery_needs_the_scope_defined(self):
        audit = self.store.create_audit({"nombre": "Sin alcance", "incluir": ""})
        self.assertEqual(self.request(f"/api/audits/{audit['id']}/dns", {"modo": "nombres"})[0], 409)

    def test_dns_view_counts_by_range_and_launches_on_the_chosen_ones(self):
        self.create()
        self.store.update_audit(self.audit["id"], {"nombre": "Cliente de prueba",
                                                   "incluir": "10.10.0.0/17  # sede\n10.20.0.0/30"})
        llamadas = []
        def sweep(addresses, mode, domain="", *, scope=None, server=None, delay=0.0, tcp=False, stop=None, progress=None):
            llamadas.append(list(addresses))
            return [{"ip": addresses[0], "encontrado": True, "nombre": "dns.ejemplo.test", "detalle": "", "error": ""}]
        with patch("keres.web.descubrimiento.sweep", side_effect=sweep):
            self.assertEqual(self.descubrir({"modo": "nombres", "rangos": ["192.0.2.0/24"]})[0], 400)  # no es de la ficha
            self.assertEqual(self.descubrir({"modo": "otro"})[0], 400)
            self.assertEqual(llamadas, [])
            self.assertEqual(self.descubrir({"modo": "nombres", "rangos": ["10.20.0.0/30"]})[0], 202)
            self.settled_discovery()
        self.assertEqual(llamadas, [["10.20.0.1", "10.20.0.2"]])
        status, content = self.request(f"/api/audits/{self.audit['id']}/dns?rp=9")
        self.assertEqual(status, 200)
        vista = json.loads(content)
        self.assertEqual(vista["rangos"]["pagina"], 1)  # recortada a las páginas que hay
        rangos = {r["cidr"]: r for r in vista["rangos"]["filas"]}
        self.assertEqual((rangos["10.20.0.0/30"]["activos"], rangos["10.20.0.0/30"]["con_nombre"]), (1, 1))
        self.assertEqual(rangos["10.10.0.0/17"]["motivo"], "sede")
        self.assertEqual(vista["resultados"]["filas"],
                         [{"ip": "10.20.0.1", "modo": "nombres", "nombre": "dns.ejemplo.test", "detalle": ""}])

    def test_names_discovery_stores_results(self):
        self.create()
        def sweep(addresses, mode, domain="", *, scope=None, server=None, timeout=2.0, delay=0.0, workers=4, stop=None,
                  progress=None, tcp=False, conectar=None):
            return [{"ip": a, "encontrado": True, "nombre": "host-" + a.split(".")[-1], "detalle": "", "error": ""} for a in addresses[:1]]
        with patch("keres.web.descubrimiento.sweep", side_effect=sweep):
            self.assertEqual(self.descubrir({"modo": "nombres"})[0], 202)
            vista = self.settled_discovery()
        self.assertEqual(vista["descubrimiento"]["estado"], "completa")
        self.assertTrue(vista["resultados"]["filas"])
        self.assertTrue(all(r["modo"] == "nombres" for r in vista["resultados"]["filas"]))

    def test_discovery_server_transport_and_delay_are_checked_and_used(self):
        self.create()  # ficha con incluir 10.10.0.0/17
        llamadas = []
        def sweep(addresses, mode, domain="", *, scope=None, server=None, delay=0.0, tcp=False, stop=None, progress=None):
            llamadas.append((mode, server, tcp, delay))
            return [{"ip": addresses[0], "encontrado": True, "nombre": "", "detalle": "correcta", "error": ""}]
        url = f"/api/audits/{self.audit['id']}/dns"
        with patch("keres.web.descubrimiento.sweep", side_effect=sweep):
            # Preguntar a un servidor es conectar con él: fuera de alcance, no se encola.
            self.assertEqual(self.request(url, {"modo": "nombres", "servidor": "8.8.8.8"})[0], 409)
            for mal in ({"servidor": "no-es-ip"}, {"tcp": True}, {"tcp": "si"}, {"espera": 11}, {"espera": -1},
                        {"espera": True}):
                self.assertEqual(self.request(url, {"modo": "nombres"} | mal)[0], 400, mal)
            self.assertEqual(llamadas, [])
            self.assertEqual(self.request(url, {"modo": "nombres", "servidor": " 10.10.0.53 ", "tcp": True})[0], 202)
            self.settled_discovery()
            self.assertEqual(self.request(url, {"modo": "servidores", "tcp": True, "espera": 0.5})[0], 202)
            self.settled_discovery()
        self.assertEqual(llamadas, [("nombres", "10.10.0.53", True, 0.0), ("servidores", None, True, 0.5)])
        with closing(self.store.database()) as con:
            protocolos = [r["protocolo"] for r in con.execute(
                "SELECT s.protocolo FROM observacion o JOIN servicio s ON s.id = o.servicio_id "
                "JOIN ejecucion e ON e.id = o.ejecucion_id WHERE e.tipo = 'descubrimiento'")]
        self.assertEqual(protocolos, ["tcp"])

    def test_a_host_excluded_mid_sweep_is_not_queried(self):
        self.create()  # ficha con incluir 10.10.0.0/17
        consultados, started, release = [], threading.Event(), threading.Event()
        def sweep(addresses, mode, domain="", *, scope=None, server=None, timeout=2.0, delay=0.0, workers=4, stop=None,
                  progress=None, tcp=False, conectar=None):
            for ip in addresses:
                if scope.status(ip) != web.targets.Scope.IN:  # el portal pasa un alcance VIVO
                    continue
                consultados.append(ip)
                if len(consultados) == 1:
                    started.set(); release.wait(10)
            return [{"ip": ip, "encontrado": False, "nombre": "", "detalle": "", "error": ""} for ip in consultados]
        with patch("keres.web.descubrimiento.sweep", side_effect=sweep), \
                patch("keres.web.descubrimiento.expand", return_value=["10.10.0.1", "10.10.0.2"]):
            self.assertEqual(self.descubrir({"modo": "servidores"})[0], 202)
            started.wait(10)
            self.store.update_audit(self.audit["id"], {"nombre": "Cliente de prueba", "incluir": "10.10.0.0/17", "excluir": "10.10.0.2"})
            release.set()
            self.settled_discovery()
        self.assertNotIn("10.10.0.2", consultados)

    def test_networks_route_lists_detected_subnets(self):
        detectado = {"redes": ["10.30.4.0/24"], "vpn": [
            {"red": "100.70.0.2", "tipo": "maquina", "nombre": "portatil", "so": "windows", "dueno": "auditor@ejemplo.test",
             "en_linea": True, "ajena": False, "propuesta": True}]}
        with patch("keres.web.redes.detectar_todo", return_value=detectado):
            status, content = self.request("/api/redes")
        self.assertEqual((status, json.loads(content)), (200, detectado))

    def test_a_sweep_error_ends_the_discovery_in_error(self):
        self.create()
        with patch("keres.web.descubrimiento.sweep", side_effect=ValueError("Dominio inválido: 'x y'")), \
                redirect_stderr(io.StringIO()):
            self.assertEqual(self.descubrir({"modo": "servidores"})[0], 202)
            detail = self.settled_discovery()
        self.assertEqual(detail["descubrimiento"]["estado"], "error")
        self.assertIn("Dominio", detail["descubrimiento"]["error"])  # el mensaje de sweep, no un genérico

    def test_a_stopped_discovery_is_not_saved_as_complete(self):
        self.create()
        started, release = threading.Event(), threading.Event()
        release.set()  # el primer descubrimiento termina sin esperar
        def sweep(addresses, mode, domain="", *, scope=None, server=None, timeout=2.0, delay=0.0, workers=4, stop=None,
                  progress=None, tcp=False, conectar=None):
            started.set(); release.wait(10)
            # Como el sweep real: lo que no se consultó por la parada no aparece.
            return [] if stop() else [{"ip": a, "encontrado": True, "nombre": "host", "detalle": "", "error": ""} for a in addresses]
        with patch("keres.web.descubrimiento.sweep", side_effect=sweep), \
                patch("keres.web.descubrimiento.expand", return_value=["10.10.0.1", "10.10.0.2"]):
            self.assertEqual(self.descubrir({"modo": "nombres"})[0], 202)
            self.assertEqual(self.settled_discovery()["descubrimiento"]["estado"], "completa")
            started.clear(); release.clear()
            self.assertEqual(self.descubrir({"modo": "nombres"})[0], 202)
            started.wait(10)
            self.assertEqual(self.request(f"/api/audits/{self.audit['id']}/dns-detener", {})[0], 200)
            release.set()
            detail = self.settled_discovery()
        # A medias no es «completa» ni sustituye al anterior, que se sigue viendo (docs/CONTRATOS.md 0.4).
        self.assertEqual(detail["descubrimiento"]["estado"], "interrumpida")
        self.assertEqual(sorted(r["ip"] for r in detail["resultados"]["filas"]), ["10.10.0.1", "10.10.0.2"])

    def catalogo_temporal(self):
        tmp = Path(self.temp.name) / "credenciales.json"
        tmp.write_bytes(web.catalogo.RUTA.read_bytes())  # copia de la semilla: los tests NO tocan el real
        self.store.catalogo_ruta = tmp
        return tmp

    def test_catalogo_needs_the_token_and_same_origin(self):
        body = {"producto": "x", "servicio": "ftp", "credenciales": [{"usuario": "a", "clave": "b"}]}
        for headers in ({"X-Keres-Token": "wrong"}, {"Origin": "https://example.org"}):
            self.assertEqual(self.request("/api/catalogo", body, headers)[0], 403)

    def test_catalogo_adds_a_factory_credential_and_reloads(self):
        tmp = self.catalogo_temporal()
        body = {"fabricante": "ACME", "producto": "RouterOS", "version": "", "servicio": "ftp",
                "fuente": "manual del fabricante", "credenciales": [{"usuario": "admin", "clave": "admin"}]}
        self.assertEqual(self.request("/api/catalogo", body)[0], 200)
        self.assertIn("RouterOS", tmp.read_text("utf-8"))               # escrito en el fichero
        with closing(self.store.database()) as con:
            self.assertTrue(any(e["producto"] == "RouterOS" for e in web.catalogo.entradas(con)))  # recargado

    def test_catalogo_rejects_an_invalid_entry(self):
        self.catalogo_temporal()
        body = {"producto": "x", "servicio": "ssh", "credenciales": [{"usuario": "a", "clave": "b"}]}
        self.assertEqual(self.request("/api/catalogo", body)[0], 400)

    def test_progress_counts_the_hosts_already_answered(self):
        job, release = self.create(), threading.Event()
        model = model_waiting_at(2, release)
        with patch("keres.web.modelo.generate", side_effect=model):
            self.assertEqual(self.request("/api/jobs/" + job["id"] + "/analizar", {})[0], 202)
            self.until(lambda: len(model.calls) == 2)
            self.assertEqual(self.store.detail(job["id"])["analisis"]["progreso"], {"hechos": 1, "total": 2})
            release.set()
            detail = self.settled(job["id"])
        self.assertEqual(detail["analisis"]["estado"], "completa")
        self.assertNotIn("progreso", detail["analisis"])

    def test_a_running_analysis_stops_after_the_current_host_and_keeps_the_last_result(self):
        job, release = self.create(), threading.Event()
        before = self.analyse(job["id"], model_answering())["prioridades"]
        model = model_waiting_at(1, release, "baja")
        with patch("keres.web.modelo.generate", side_effect=model):
            self.assertEqual(self.request("/api/jobs/" + job["id"] + "/analizar", {})[0], 202)
            self.until(lambda: len(model.calls) == 1)
            status, content = self.request("/api/jobs/" + job["id"] + "/detener-analisis", {})
            self.assertEqual((status, json.loads(content)["analisis"]["estado"]), (200, "deteniendo"), content)
            release.set()
            detail = self.settled(job["id"])
        self.assertEqual(len(model.calls), 1)  # el segundo host ya no se pregunta
        self.assertEqual((detail["analisis"]["estado"], detail["prioridades"]), ("interrumpida", before))
        self.assertIn("Detenido", detail["analisis"]["error"])

    def test_a_stop_asked_during_the_last_host_lets_the_analysis_finish(self):
        job, release = self.create(), threading.Event()
        model = model_waiting_at(2, release)  # el segundo de dos hosts es el último
        with patch("keres.web.modelo.generate", side_effect=model):
            self.assertEqual(self.request("/api/jobs/" + job["id"] + "/analizar", {})[0], 202)
            self.until(lambda: len(model.calls) == 2)
            self.assertEqual(self.request("/api/jobs/" + job["id"] + "/detener-analisis", {})[0], 200)
            release.set()
            detail = self.settled(job["id"])
        self.assertEqual((detail["analisis"]["estado"], len(detail["prioridades"])), ("completa", 2))

    def test_deleting_the_run_stops_its_analysis_at_the_next_host(self):
        job, release = self.create(), threading.Event()
        model = model_waiting_at(1, release)
        errors = io.StringIO()
        with patch("keres.web.modelo.generate", side_effect=model), redirect_stderr(errors):
            self.assertEqual(self.request("/api/jobs/" + job["id"] + "/analizar", {})[0], 202)
            self.until(lambda: len(model.calls) == 1)
            self.assertEqual(self.request("/api/jobs/" + job["id"] + "/delete", {})[0], 200)
            release.set()
            self.until(lambda: not self.store.analysis_progress)
        self.assertEqual(len(model.calls), 1)  # el segundo host ya no se pregunta
        self.assertNotIn("Error del portal", errors.getvalue())

    def test_progress_is_dropped_when_an_analysis_does_not_complete(self):
        job = self.create()
        with redirect_stderr(io.StringIO()):
            self.analyse(job["id"], ValueError("¿Está arrancado Ollama?"))
        self.assertEqual(self.store.analysis_progress, {})

    def test_a_queued_analysis_is_cancelled_before_it_starts(self):
        first, second, third = self.create(), self.create(), self.create()
        release = threading.Event()
        model = model_waiting_at(1, release)
        with patch("keres.web.modelo.generate", side_effect=model):
            for job in (first, second, third):
                self.assertEqual(self.request("/api/jobs/" + job["id"] + "/analizar", {})[0], 202)
            self.until(lambda: len(model.calls) == 1)
            status, content = self.request("/api/jobs/" + second["id"] + "/detener-analisis", {})
            self.assertEqual((status, json.loads(content)["analisis"]["estado"]), (200, "cancelada"), content)
            release.set()
            self.settled(third["id"])  # la cola pasó por el segundo antes de llegar al tercero
        self.assertEqual(len(model.calls), 4)  # dos hosts del primero y dos del tercero; del segundo, ninguno
        self.assertEqual(self.store.detail(second["id"])["analisis"]["estado"], "cancelada")

    def test_only_an_analysis_in_progress_can_be_stopped(self):
        job = self.create()
        self.assertEqual(self.request("/api/jobs/" + job["id"] + "/detener-analisis", {})[0], 409)
        self.analyse(job["id"], model_answering())
        self.assertEqual(self.request("/api/jobs/" + job["id"] + "/detener-analisis", {})[0], 409)

    def test_analysis_prioritises_the_hosts_in_scope_with_the_local_model(self):
        job = self.create()
        self.assertIsNone(self.store.detail(job["id"])["analisis"])
        calls = []

        def model(prompt, name, host, timeout=120, schema=None, **_):
            calls.append((prompt, name, host, schema))
            level = "alta" if '"10.10.5.10"' in prompt else "media"
            return json.dumps({"rol": "Servidor web", "nivel": level, "motivo": "Por sus puertos.", "siguiente": "Revisar."})

        detail = self.analyse(job["id"], model)
        self.assertEqual((detail["analisis"]["estado"], detail["analisis"]["error"]), ("completa", ""))
        self.assertEqual([(p["ip"], p["nivel"]) for p in detail["prioridades"]], [("10.10.5.10", "alta"), ("10.10.6.20", "media")])
        self.assertFalse(any("192.168.1.8" in call[0] for call in calls))  # fuera de alcance: no se analiza
        self.assertEqual({(name, host) for _, name, host, _ in calls}, {(web.modelo.DEFAULT_MODEL, web.modelo.IA_URL)})
        self.assertTrue(all(schema == web.prioridad.ESQUEMA for *_, schema in calls))  # el modelo contesta con el esquema

    def test_analysis_gives_the_model_what_the_capture_saw_of_each_service(self):
        job = self.create()
        calls = []

        def model(prompt, name, host, timeout=120, schema=None, **_):
            calls.append(prompt)
            return json.dumps({"rol": "Servidor web", "nivel": "media", "motivo": "Por su web.", "siguiente": "Revisar."})

        vista = {("10.10.5.10", "tcp", 443): {"codigo_http": 200, "cabeceras": {"Server": "nginx/1.18.0"},
                                              "html": "<h1>Panel</h1><input type='password'>"}}
        with patch("keres.web.auditoria.web_por_servicio", return_value=vista):
            self.analyse(job["id"], model)
        prompt = next(p for p in calls if '"10.10.5.10"' in p)
        self.assertIn("nginx/1.18.0", prompt)
        self.assertIn('"formulario_login": true', prompt)
        self.assertFalse(any("nginx/1.18.0" in p for p in calls if '"10.10.6.20"' in p))  # solo el servicio capturado

    def test_analysis_without_the_model_ends_in_error_and_says_why(self):
        job = self.create()
        with redirect_stderr(io.StringIO()):
            detail = self.analyse(job["id"], ValueError("No se pudo usar el modelo. ¿Está arrancado Ollama?"))
        self.assertEqual(detail["analisis"]["estado"], "error")
        self.assertIn("Ollama", detail["analisis"]["error"])
        self.assertEqual(detail["prioridades"], [])
        self.assertEqual(self.request("/api/jobs")[0], 200)  # el portal sigue

    def test_hosts_without_open_ports_are_not_sent_to_the_model(self):
        xml = ('<nmaprun><host><status state="up"/><address addr="10.10.5.10" addrtype="ipv4"/><ports>'
               '<port protocol="tcp" portid="80"><state state="open"/><service name="http"/></port></ports></host>'
               '<host><status state="up"/><address addr="10.10.5.11" addrtype="ipv4"/></host></nmaprun>')
        status, content = self.request("/api/jobs", self.payload() | {
            "archivos": [{"nombre": "vivos.xml", "contenido": xml}]})
        self.assertEqual(status, 201, content)
        job, prompts = json.loads(content), []

        def model(prompt, name, host, timeout=120, schema=None, **_):
            prompts.append(prompt)
            return json.dumps({"rol": "R", "nivel": "media", "motivo": "m", "siguiente": "s"})

        detail = self.analyse(job["id"], model)
        self.assertEqual([p["ip"] for p in detail["prioridades"]], ["10.10.5.10"])
        self.assertFalse(any('"10.10.5.11"' in prompt for prompt in prompts))

    def test_a_host_taken_out_of_scope_leaves_the_prioritisation(self):
        job = self.create()

        self.assertEqual(len(self.analyse(job["id"], model_answering())["prioridades"]), 2)
        self.store.update_audit(self.audit["id"], {"nombre": "Cliente de prueba", "incluir": "10.10.0.0/17",
                                                   "excluir": "10.10.6.20"})
        self.assertEqual([p["ip"] for p in self.store.detail(job["id"])["prioridades"]], ["10.10.5.10"])

    def test_a_database_failure_in_one_analysis_does_not_stop_the_queue(self):
        first, second = self.create(), self.create()
        real, seen = auditoria.observed_hosts, []

        def flaky(con, job_id):
            seen.append(job_id)
            if len(seen) == 1:
                raise sqlite3.OperationalError("database is locked")
            return real(con, job_id)

        with patch("keres.web.auditoria.observed_hosts", side_effect=flaky), \
                patch("keres.web.modelo.generate", side_effect=model_answering()), redirect_stderr(io.StringIO()):
            for job in (first, second):
                self.assertEqual(self.request("/api/jobs/" + job["id"] + "/analizar", {})[0], 202)
            deadline = time.monotonic() + 10
            while self.store.detail(second["id"])["analisis"]["estado"] in ("en_cola", "en_curso") and time.monotonic() < deadline:
                time.sleep(.02)
        self.assertTrue(self.store.worker.is_alive())
        self.assertEqual(self.store.detail(second["id"])["analisis"]["estado"], "completa")
        self.assertEqual(self.store.detail(first["id"])["analisis"]["estado"], "error")

    def test_an_analysis_that_cannot_be_saved_ends_in_error(self):
        job = self.create()

        with patch("keres.web.auditoria.finish_analysis", side_effect=sqlite3.OperationalError("disk I/O error")), \
                redirect_stderr(io.StringIO()):
            detail = self.analyse(job["id"], model_answering())
        self.assertEqual(detail["analisis"]["estado"], "error")
        self.analyse(job["id"], model_answering())  # se puede volver a intentar

    def test_a_failed_reanalysis_keeps_showing_the_previous_result(self):
        job = self.create()
        before = self.analyse(job["id"], model_answering())["prioridades"]
        with redirect_stderr(io.StringIO()):
            detail = self.analyse(job["id"], ValueError("¿Está arrancado Ollama?"))
        self.assertEqual((detail["analisis"]["estado"], detail["analisis"]["error"]), ("error", "¿Está arrancado Ollama?"))
        self.assertEqual(detail["prioridades"], before)

    def test_an_interrupted_reanalysis_keeps_showing_the_previous_result(self):
        job = self.create()
        before = self.analyse(job["id"], model_answering())["prioridades"]
        self.pending_analysis(job["id"], "en_curso")  # el portal se cerró a mitad del segundo análisis
        self.reopen()
        detail = self.store.detail(job["id"])
        self.assertEqual((detail["analisis"]["estado"], detail["prioridades"]), ("interrumpida", before))

    def test_a_run_being_captured_is_not_analysed(self):
        job = self.create()
        self.store.jobs[job["id"]]["estado"] = "en_curso"
        self.assertEqual(self.request("/api/jobs/" + job["id"] + "/analizar", {})[0], 409)
        self.assertIsNone(self.store.detail(job["id"])["analisis"])
        self.store.jobs[job["id"]]["estado"] = "preparada"

    def pending_analysis(self, job_id, state="en_cola"):
        """Un análisis que quedó en la base sin terminar, sin pasar por la cola."""
        with closing(self.store.database()) as con:
            analysis = auditoria.start_analysis(con, job_id, {"modelo": "m"})
            auditoria.set_state(con, analysis, state)

    def test_a_second_analysis_waits_for_the_first(self):
        job = self.create()
        self.pending_analysis(job["id"])
        self.assertEqual(self.request("/api/jobs/" + job["id"] + "/analizar", {})[0], 409)
        self.assertEqual(self.store.detail(job["id"])["analisis"]["estado"], "en_cola")

    def test_an_analysis_cut_by_closing_the_portal_is_marked_interrupted(self):
        job = self.create()
        self.pending_analysis(job["id"], "en_curso")
        self.reopen()
        analysis = self.store.detail(job["id"])["analisis"]
        self.assertEqual(analysis["estado"], "interrumpida")
        self.assertTrue(analysis["error"])

    def test_closing_the_portal_stops_the_analysis_between_hosts(self):
        job = self.create()
        calls = []

        def model(prompt, name, host, timeout=120, schema=None, **_):
            calls.append(prompt)
            self.store.closing = True  # el usuario cierra el portal mientras el modelo contesta al primer host
            return json.dumps({"rol": "R", "nivel": "alta", "motivo": "m", "siguiente": "s"})

        detail = self.analyse(job["id"], model)
        self.assertEqual(len(calls), 1)  # el segundo host ya no se pregunta
        self.assertEqual((detail["analisis"]["estado"], detail["prioridades"]), ("interrumpida", []))

    def test_nothing_in_scope_means_an_empty_analysis_without_calling_the_model(self):
        other = self.store.create_audit({"nombre": "Otra ficha", "incluir": "172.16.0.0/16"})
        status, content = self.request("/api/jobs", payload() | {"auditoria": other["id"]})
        self.assertEqual(status, 201, content)
        detail = self.analyse(json.loads(content)["id"], AssertionError("no debería llamar al modelo"))
        self.assertEqual((detail["analisis"]["estado"], detail["prioridades"]), ("completa", []))

    def test_csrf_origin_host_and_body_size(self):
        self.assertEqual(self.request("/api/jobs", self.payload(), {"X-Keres-Token": "wrong"})[0], 403)
        self.assertEqual(self.request("/api/jobs", self.payload(), {"Origin": "https://example.org"})[0], 403)
        self.assertEqual(self.request("/api/jobs", headers={"Host": "example.org"})[0], 403)
        self.assertEqual(self.request("/api/jobs", self.payload(), {"Content-Length": str(40*1024*1024)})[0], 413)
        self.assertEqual(self.request("/api/jobs", self.payload(), {"Content-Type": "text/plain"})[0], 415)
        self.assertEqual(self.request("/api/jobs", self.payload(), {"Content-Length": "mucho"})[0], 400)

    def test_rejection_reaches_a_client_that_keeps_sending(self):
        # Un cliente que sigue subiendo tras el rechazo debe recibir la respuesta, no un
        # corte de conexión; y un Content-Length mayor que lo enviado no bloquea el hilo.
        port = self.server.server_address[1]
        for extra, status in (({"Content-Length": str(40 * 1024 * 1024)}, b" 413 "),
                              ({"Content-Length": "1000000", "X-Keres-Token": "wrong"}, b" 403 ")):
            headers = {"Host": f"127.0.0.1:{port}", "Content-Type": "application/json",
                       "X-Keres-Token": self.store.token} | extra
            with self.subTest(status=status), socket.create_connection(("127.0.0.1", port), timeout=5) as client:
                client.sendall(b"POST /api/jobs HTTP/1.1\r\n" +
                               b"".join(f"{k}: {v}\r\n".encode() for k, v in headers.items()) + b"\r\n")
                sender = threading.Thread(target=lambda: self._send_quietly(client, b"x" * 512 * 1024))
                started = time.monotonic()
                sender.start()
                response = b""
                while chunk := client.recv(65536):
                    response += chunk
                sender.join(5)
                self.assertIn(status, response.split(b"\r\n", 1)[0])
                self.assertIn(b'"error"', response)
                self.assertLess(time.monotonic() - started, 4)

    @staticmethod
    def _send_quietly(client, data):
        try:
            client.sendall(data)
        except OSError:
            pass

    def test_client_that_hangs_up_mid_response_gets_no_second_reply_or_traceback(self):
        # Si el navegador corta mientras el portal escribe (al recargar, por ejemplo), no se
        # intenta un 500 por el mismo socket ni se llena la terminal de trazas.
        port = self.server.server_address[1]
        for error in (ConnectionAbortedError, ConnectionResetError, BrokenPipeError):
            with self.subTest(error=error.__name__), \
                    patch.object(web.PortalHandler, "send_bytes", side_effect=error) as send, \
                    redirect_stderr(io.StringIO()) as stderr, \
                    socket.create_connection(("127.0.0.1", port), timeout=5) as client:
                client.sendall(f"GET /api/audits HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n".encode())
                self.assertEqual(client.recv(65536), b"")  # el portal cierra después de cualquier traza
                self.assertEqual([call.args[0] for call in send.call_args_list], [200])
                self.assertEqual(stderr.getvalue(), "")

    def test_images_and_downloads_are_scoped_to_job(self):
        job = self.create()
        meta = self.store.jobs[job["id"]]
        root = self.store.directory(job["id"]) / "resultado"
        group = meta["grupos"][0]
        directory = root / group["carpeta"]
        fake_database(directory, [group["objetivos"][0]["url"]])
        report.collect_group(root, group)
        manifest = {"version": 1, "grupos": [group]}
        report.write_index(root, manifest)
        status, content = self.request("/api/jobs/" + job["id"] + "/image/0/0")
        self.assertEqual(status, 200)
        self.assertEqual(content, b"test-image")
        self.assertEqual(self.request("/api/jobs/" + job["id"] + "/image/0/999")[0], 404)
        self.assertEqual(self.request("/api/jobs/" + job["id"] + "/download/csv")[0], 200)
        self.assertEqual(self.request("/api/jobs/" + job["id"] + "/download/../../trabajo.json")[0], 404)
        self.assertEqual(self.request("/api/jobs/" + "a"*32)[0], 404)
        self.assertEqual(self.request("/api/jobs/" + job["id"] + "/image/-1/0")[0], 404)

    def test_the_images_of_a_subnet_are_served_without_reading_everything_again(self):
        # Una página de la galería pide decenas de imágenes de la misma subred.
        job = self.create()
        root = self.store.directory(job["id"]) / "resultado"
        group = self.store.jobs[job["id"]]["grupos"][0]  # 10.10.5.10, puertos 80 y 443
        directory = root / group["carpeta"]
        fake_database(directory, [group["objetivos"][0]["url"]])
        report.collect_group(root, group)
        report.write_index(root, {"version": 1, "grupos": [group]})
        route = "/api/jobs/" + job["id"] + "/image/0/"
        with patch("keres.web.gowitness.read_results", wraps=gowitness.read_results) as read, \
             patch("keres.web.report.load_manifest", wraps=report.load_manifest) as load:
            for _ in range(3):
                self.assertEqual(self.request(route + "0"), (200, b"test-image"))
            self.assertEqual(self.request(route + "1")[0], 404)  # el 443 aún no tiene captura
            self.assertEqual((read.call_count, load.call_count), (1, 1))
            # Llega la captura que faltaba: la base de la subred cambia y se vuelve a leer.
            (directory / gowitness.DB_NAME).unlink()
            fake_database(directory, [target["url"] for target in group["objetivos"]])
            self.assertEqual(self.request(route + "1")[0], 200)
            self.assertEqual(read.call_count, 2)
            # Y un manifiesto nuevo también se vuelve a leer.
            report.write_index(root, {"version": 1, "grupos": []})
            self.assertEqual(self.request(route + "0")[0], 404)
            self.assertEqual(load.call_count, 3)
            # Una subred que aún se está capturando se lee cada vez: sus imágenes van llegando.
            report.write_index(root, {"version": 1, "grupos": [group | {"estado": "en_curso"}]})
            before = read.call_count
            for _ in range(2):
                self.assertEqual(self.request(route + "0")[0], 200)
            self.assertEqual(read.call_count, before + 2)
        # Una imagen vacía o que ya no está en disco deja de servirse aunque nada más haya cambiado.
        report.write_index(root, {"version": 1, "grupos": [group]})
        self.assertEqual(self.request(route + "0")[0], 200)
        (directory / "capturas" / "shot-0.png").write_bytes(b"")
        self.assertEqual(self.request(route + "0")[0], 404)
        (directory / "capturas" / "shot-0.png").unlink()
        self.assertEqual(self.request(route + "0")[0], 404)

    def test_target_captured_with_the_other_scheme_is_shown_served_and_not_duplicated(self):
        job = self.create()
        meta = self.store.jobs[job["id"]]
        root = self.store.directory(job["id"]) / "resultado"
        group = meta["grupos"][0]
        target = group["objetivos"][0]
        other = gowitness.other_scheme(target["url"])
        fake_database(root / group["carpeta"], [other])   # solo respondió el otro esquema
        report.collect_group(root, group)
        report.write_index(root, {"version": 1, "grupos": meta["grupos"]})
        self.assertEqual(group["resultados"][0]["url"], target["url"])
        # El portal lo da por capturado y sirve la imagen.
        status, content = self.request("/api/jobs/" + job["id"])
        self.assertEqual(status, 200)
        shown = json.loads(content)["grupos"][0]["objetivos"][0]
        self.assertEqual((shown["url"], shown["estado"]), (target["url"], "capturada"))
        self.assertTrue(shown["imagen"])
        self.assertEqual(self.request(shown["imagen"])[:1], (200,))
        self.assertEqual(self.request(shown["imagen"])[1], b"test-image")
        # El zip nombra la imagen con el esquema de la fila que respondió.
        with zipfile.ZipFile(io.BytesIO(self.request("/api/jobs/" + job["id"] + "/download/captures/0")[1])) as archive:
            scheme = other.split(":", 1)[0]
            self.assertIn(f"{target['ip']}_{target['port']}_{scheme}.png", archive.namelist())
        # En la base no queda una fila pendiente huérfana junto a otra capturada.
        with closing(self.store.database()) as con:
            capture = auditoria.start_capture(con, job["id"], {}, meta["grupos"])
            auditoria.record_captures(con, capture, {"grupos": meta["grupos"]}, root, self.store.root)
            rows = con.execute("SELECT url, estado FROM captura WHERE ejecucion_id = ? ORDER BY url", (capture,)).fetchall()
        self.assertEqual(len(rows), len({t["url"] for g in meta["grupos"] for t in g["objetivos"]}))
        self.assertEqual({r["url"]: r["estado"] for r in rows}[target["url"]], "capturada")
        self.assertNotIn(other, [r["url"] for r in rows])

    def test_detalle_lleva_los_cortes_del_proxy(self):
        job = self.create()
        meta = self.store.jobs[job["id"]]
        root = self.store.directory(job["id"]) / "resultado"
        group = meta["grupos"][0]
        target = group["objetivos"][0]
        fake_database(root / group["carpeta"], [target["url"]])
        report.collect_group(root, group)
        corte = {"destino": "10.20.0.5:443", "ip": "10.20.0.5", "puerto": 443, "motivo": "excluida"}
        suelto = {"destino": "10.20.0.9:80", "ip": "10.20.0.9", "puerto": 80, "motivo": "fuera_de_alcance"}
        group["resultados"][0]["bloqueos"] = [corte]
        group["bloqueos_sin_pagina"] = [suelto]
        report.write_index(root, {"version": 1, "grupos": meta["grupos"]})
        detalle = json.loads(self.request("/api/jobs/" + job["id"])[1])
        grupo = detalle["grupos"][0]
        self.assertEqual(grupo["objetivos"][0]["bloqueos"], [corte])
        self.assertEqual(grupo["bloqueos_sin_pagina"], [suelto])
        # Sin esos campos en el manifiesto (versiones antiguas) salen vacíos.
        for otro in grupo["objetivos"][1:]:
            self.assertEqual(otro["bloqueos"], [])
        # La tabla de objetivos marca, con texto, las filas con cortes (como las tarjetas).
        app = self.request("/app.js")[1].decode("utf-8")
        tabla = app[app.index('if (activeTab === "targets")'):]
        tabla = tabla[:tabla.index("return;")]
        self.assertIn("cutBadge(row.bloqueos)", tabla)
        marca = next(linea for linea in app.splitlines() if linea.startswith("const cutBadge"))
        self.assertIn("Conexiones cortadas", marca)
        self.assertIn("escapeHtml(", marca)

    def test_version_detection_reads_the_fingerprint_of_the_other_scheme(self):
        job = self.create()
        meta = self.store.jobs[job["id"]]
        root = self.store.directory(job["id"]) / "resultado"
        group = meta["grupos"][0]
        target = group["objetivos"][0]
        (root / group["carpeta"]).mkdir(parents=True, exist_ok=True)
        # gowitness solo guardó el otro esquema; el servicio consta como capturado con la URL del objetivo.
        build_gowitness_db(root / group["carpeta"] / gowitness.DB_NAME, gowitness.other_scheme(target["url"]))
        with closing(self.store.database()) as con:
            capture = auditoria.start_capture(con, job["id"], {}, meta["grupos"])
            with con:
                con.execute("UPDATE captura SET estado = 'capturada' WHERE ejecucion_id = ? AND url = ?",
                            (capture, target["url"]))
            version = auditoria.start_version(con, job["id"], {"engine": "ollama", "model": "m"})
        seen = []
        with patch.object(self.store, "_generator", return_value=lambda prompt: ""), \
                patch("keres.web.favicones.descargar", return_value=None), \
                patch("keres.web.fingerprint.detectar", side_effect=lambda items, *a, **k: seen.extend(items) or []):
            self.store._detect(job["id"], version, "ollama", "m")
        self.assertEqual([i["url"] for i in seen], [target["url"]])
        self.assertIn("nginx/1.18.0", seen[0]["datos"]["headers"].values())

    def _prepared_version(self):
        """Un trabajo con un servicio capturado con éxito y su detección lista; (job_id, version_id, target)."""
        job = self.create()
        meta = self.store.jobs[job["id"]]
        root = self.store.directory(job["id"]) / "resultado"
        group = meta["grupos"][0]
        target = group["objetivos"][0]
        (root / group["carpeta"]).mkdir(parents=True, exist_ok=True)
        build_gowitness_db(root / group["carpeta"] / gowitness.DB_NAME, target["url"])
        with closing(self.store.database()) as con:
            capture = auditoria.start_capture(con, job["id"], {}, meta["grupos"])
            with con:
                con.execute("UPDATE captura SET estado = 'capturada' WHERE ejecucion_id = ? AND url = ?",
                            (capture, target["url"]))
            version = auditoria.start_version(con, job["id"], {"engine": "ollama", "model": "m"})
        return job["id"], version, target

    def test_version_detection_identifies_the_favicon_against_the_catalog(self):
        job_id, version, target = self._prepared_version()
        contenido = b"favicon de prueba de la tarea 5"
        catalogo = {"mmh3": {favicones.mmh3_shodan(contenido): {"producto": "RouterOS", "version": "6.49",
                                                                 "fuente": "demo"}},
                    "sha256": {}}
        seen = []
        with patch.object(self.store, "_generator", return_value=lambda prompt: ""), \
                patch("keres.web.fingerprint.detectar", side_effect=lambda items, *a, **k: seen.extend(items) or []), \
                patch("keres.web.favicones.cargar", return_value=catalogo), \
                patch("keres.web.favicones.descargar", return_value=contenido) as descargar:
            self.store._detect(job_id, version, "ollama", "m")
        self.assertEqual(descargar.call_count, 1)
        self.assertEqual(len(seen), 1)
        self.assertEqual(seen[0]["datos"]["favicon"]["producto"], "RouterOS")

    def test_version_detection_does_not_download_the_favicon_when_out_of_scope_live(self):
        job_id, version, target = self._prepared_version()
        # El alcance cambia DESPUÉS de capturar: el servicio queda fuera justo antes de detectar.
        self.store.update_audit(self.audit["id"], {"nombre": "Cliente de prueba", "incluir": "192.0.2.0/24"})
        seen = []
        with patch.object(self.store, "_generator", return_value=lambda prompt: ""), \
                patch("keres.web.fingerprint.detectar", side_effect=lambda items, *a, **k: seen.extend(items) or []), \
                patch("keres.web.favicones.descargar") as descargar:
            self.store._detect(job_id, version, "ollama", "m")
        descargar.assert_not_called()
        self.assertEqual(len(seen), 1)
        self.assertNotIn("favicon", seen[0]["datos"])

    def test_with_favicon_rechecks_the_live_scope_on_every_call_without_connecting_when_out(self):
        _, _, target = self._prepared_version()
        item = {"servicio_id": 1, "url": target["url"],
                "datos": {"final_url": target["url"], "html": ""}}
        vivo = web._AlcanceVivo(self.store, self.audit["id"])
        contenido = b"favicon de prueba de la tarea 5"
        catalogo = {"mmh3": {favicones.mmh3_shodan(contenido): {"producto": "RouterOS"}}, "sha256": {}}
        with patch("keres.web.favicones.descargar", return_value=contenido) as descargar:
            self.assertEqual(self.store._with_favicon(vivo, item, catalogo)["datos"]["favicon"]["producto"], "RouterOS")
            self.assertEqual(descargar.call_count, 1)
            # El alcance cambia a mitad: la siguiente llamada, con el mismo objeto, ya no conecta.
            self.store.update_audit(self.audit["id"], {"nombre": "Cliente de prueba", "incluir": "192.0.2.0/24"})
            self.assertNotIn("favicon", self.store._with_favicon(vivo, item, catalogo)["datos"])
            self.assertEqual(descargar.call_count, 1)

    def test_subnet_zip_contains_only_that_subnet_captures(self):
        job = self.create()
        meta = self.store.jobs[job["id"]]
        root = self.store.directory(job["id"]) / "resultado"
        group = meta["grupos"][0]
        target = group["objetivos"][0]
        fake_database(root / group["carpeta"], [target["url"]])
        report.collect_group(root, group)
        report.write_index(root, {"version": 1, "grupos": meta["grupos"]})
        route = "/api/jobs/" + job["id"] + "/download/captures/"
        status, content = self.request(route + "0")
        self.assertEqual(status, 200)
        with zipfile.ZipFile(io.BytesIO(content)) as archive:
            scheme = target["url"].split(":", 1)[0]
            image = f"{target['ip']}_{target['port']}_{scheme}.png"
            self.assertEqual(sorted(archive.namelist()), sorted([image, "indice.csv"]))
            self.assertEqual(archive.read(image), b"test-image")
            index = list(csv.DictReader(io.StringIO(archive.read("indice.csv").decode("utf-8-sig"))))
        self.assertEqual((index[0]["archivo"], index[0]["url"], index[0]["titulo"]), (image, target["url"], "'=test"))
        self.assertEqual(self.request(route + "1")[0], 404)
        self.assertEqual(self.request(route + "99")[0], 404)
        self.assertEqual(self.request(route + "-1")[0], 404)
        self.assertEqual(self.request(route + "x")[0], 400)

    def test_queue_start_once_and_cancel_queued_job(self):
        first, second, third = self.create(), self.create(), self.create()
        begun, release = threading.Event(), threading.Event()
        def run(*args, **kwargs):
            begun.set()
            release.wait(5)
            class Result:
                returncode = 130
            return Result()
        try:
            with patch("keres.web.gowitness.find_gowitness", return_value="fake"), patch("keres.web.gowitness.find_chrome", return_value="fake"), patch("keres.web.subprocess.run", side_effect=run):
                self.assertEqual(self.request("/api/jobs/" + first["id"] + "/start", {})[0], 202)
                self.assertTrue(begun.wait(2))
                self.assertEqual(self.request("/api/jobs/" + first["id"] + "/start", {})[0], 409)
                self.assertEqual(self.request("/api/jobs/" + second["id"] + "/start", {})[0], 202)
                self.assertEqual(self.store.detail(second["id"])["estado"], "en_cola")
                self.assertEqual(self.request("/api/jobs/" + second["id"] + "/cancel", {})[0], 200)
                self.assertEqual(self.store.detail(second["id"])["estado"], "cancelada")
                self.assertEqual(self.request("/api/jobs/" + second["id"] + "/delete", {})[0], 200)
                self.assertEqual(self.request("/api/jobs/" + third["id"] + "/start", {})[0], 202)
                self.request("/api/jobs/" + first["id"] + "/cancel", {})
                self.assertTrue((self.store.directory(first["id"]) / "parar").exists())
                release.set()
                deadline = time.monotonic() + 3
                while self.store.detail(first["id"])["estado"] == "deteniendo" and time.monotonic() < deadline:
                    time.sleep(.02)
                self.assertEqual(self.store.detail(first["id"])["estado"], "interrumpida")
                while self.store.detail(third["id"])["estado"] in ("en_cola", "en_curso") and time.monotonic() < deadline:
                    time.sleep(.02)
                self.assertEqual(self.store.detail(third["id"])["estado"], "interrumpida")
                self.assertTrue(self.store.worker.is_alive())
        finally:
            release.set()

    def run_engine(self, job_id, stop_after_first=False, engine=None, binary="fake"):
        """Arranca la captura con el motor real de la consola y un gowitness simulado.

        Con stop_after_first se pulsa «Detener» durante la primera subred. engine sustituye
        al gowitness simulado y binary, a la ruta de gowitness."""
        def run(command, **kwargs):
            from contextlib import redirect_stdout
            def scan(binary, directory, urls, opts):
                fake_database(directory, urls)
                if stop_after_first:
                    Path(command[command.index("--stop-file") + 1]).touch()
            with patch("keres.cli.gowitness.scan_subnet", side_effect=engine or scan), redirect_stdout(io.StringIO()):
                code = cli.main(command[4:])  # sin «python -u -m keres»
            class Result:
                returncode = code
            return Result()
        with patch("keres.web.gowitness.find_gowitness", return_value=binary), \
                patch("keres.web.gowitness.find_chrome", return_value="fake"), \
                patch("keres.web.subprocess.run", side_effect=run):
            self.assertEqual(self.request("/api/jobs/" + job_id + "/start", {})[0], 202)
            deadline = time.monotonic() + 10
            while self.store.detail(job_id)["estado"] in ("en_cola", "en_curso") and time.monotonic() < deadline:
                time.sleep(.02)
        with closing(self.store.database()) as con:
            capture = auditoria.capture_of(con, job_id)
            deadline = time.monotonic() + 5
            while con.execute("SELECT estado FROM ejecucion WHERE id = ?", (capture,)).fetchone()[0] in ("en_cola", "en_curso") \
                    and time.monotonic() < deadline:
                time.sleep(.02)
        return capture

    def test_capture_is_recorded_in_the_database_with_its_evidence(self):
        job = self.create()
        capture = self.run_engine(job["id"])
        with closing(self.store.database()) as con:
            execution = con.execute("SELECT * FROM ejecucion WHERE id = ?", (capture,)).fetchone()
            self.assertEqual((execution["tipo"], execution["origen_id"], execution["estado"]), ("captura", job["id"], "completa"))
            self.assertTrue(execution["iniciada"] and execution["terminada"])
            self.assertEqual(json.loads(execution["opciones"])["timeout"], 5)
            rows = con.execute("SELECT c.url, c.estado, c.codigo_http, c.titulo, a.ip, s.puerto, e.ruta, e.sha256 FROM captura c "
                               "JOIN servicio s ON s.id = c.servicio_id JOIN activo a ON a.id = s.activo_id "
                               "JOIN evidencia e ON e.id = c.evidencia_id WHERE c.ejecucion_id = ? ORDER BY c.url", (capture,)).fetchall()
            # 192.168.1.8 queda fuera del alcance de la ficha: ni se captura ni se registra.
            self.assertEqual([(r["url"], r["estado"], r["codigo_http"], r["titulo"], r["ip"], r["puerto"]) for r in rows], [
                ("http://10.10.5.10/", "capturada", 200, "=test", "10.10.5.10", 80),
                ("http://10.10.6.20/", "capturada", 200, "=test", "10.10.6.20", 80),
                ("https://10.10.5.10/", "capturada", 200, "=test", "10.10.5.10", 443),
            ])
            for row in rows:
                image = Path(self.temp.name) / row["ruta"]
                self.assertEqual(row["sha256"], hashlib.sha256(image.read_bytes()).hexdigest())
            logs = [r[0] for r in con.execute("SELECT ruta FROM evidencia WHERE ejecucion_id = ? AND tipo = 'registro'", (capture,))]
            self.assertIn(job["id"] + "/proceso.log", logs)
        self.assertEqual(self.request("/api/jobs/" + job["id"] + "/delete", {})[0], 200)
        with closing(self.store.database()) as con:
            for table in ("ejecucion", "captura", "evidencia", "activo"):
                self.assertEqual(con.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0], 0, table)

    def test_los_registros_del_proxy_quedan_como_evidencia(self):
        job = self.create()
        corte = {"destino": "10.20.0.5:443", "ip": "10.20.0.5", "puerto": 443, "motivo": "excluida"}
        def scan(binary, directory, urls, opts):
            fake_database(directory, urls)
            (Path(directory) / gowitness.PROXY_LOG).write_text(json.dumps(corte) + "\n", encoding="utf-8")
        capture = self.run_engine(job["id"], engine=scan)
        with closing(self.store.database()) as con:
            logs = {r["ruta"]: r["sha256"] for r in con.execute(
                "SELECT ruta, sha256 FROM evidencia WHERE ejecucion_id = ? AND tipo = 'registro'", (capture,))}
        proxy_logs = [ruta for ruta in logs if ruta.endswith("/" + gowitness.PROXY_LOG)]
        self.assertTrue(proxy_logs, logs)
        for ruta in proxy_logs:
            self.assertEqual(logs[ruta], hashlib.sha256((Path(self.temp.name) / ruta).read_bytes()).hexdigest())
        # Los que no se escribieron (sin pasada de esquema ni de reintento) no se registran.
        self.assertFalse([ruta for ruta in logs if ruta.endswith(("/" + gowitness.SCHEME_PROXY_LOG,
                                                                   "/" + gowitness.RETRY_PROXY_LOG))])

    def test_blocked_gorod_is_explained_and_remembered(self):
        calls = []
        def captured(binary, directory, urls, opts, urls_file=gowitness.URLS_FILE, log_name=gowitness.LOG_NAME):
            calls.append((opts["driver"], log_name, list(urls)))
            fake_database(directory, urls)
        engine = blocked_gorod(calls, captured)
        def create_gorod():  # gorod ya no es el motor por defecto: se pide
            data = self.payload()
            data["opciones"]["driver"] = "gorod"
            status, content = self.request("/api/jobs", data)
            self.assertEqual(status, 201, content)
            return json.loads(content)
        with tempfile.TemporaryDirectory() as other:
            binary = Path(other) / "gowitness.exe"
            binary.write_bytes(b"gowitness 3.2.0")
            first = create_gorod()
            self.run_engine(first["id"], engine=engine, binary=str(binary))
            self.assertEqual(calls[0][0], "gorod")
            job = self.store.detail(first["id"])
            self.assertEqual(job["estado"], "completa")
            self.assertIn(LEAKLESS_REASON, job["aviso"])
            # La siguiente captura ya no intenta gorod y explica por qué.
            tried = len(calls)
            second = create_gorod()
            self.run_engine(second["id"], engine=engine, binary=str(binary))
            self.assertEqual({c[0] for c in calls[tried:]}, {"chromedp"})
            self.assertIn(LEAKLESS_REASON, self.store.detail(second["id"])["aviso"])
        # Repetir con chromedp no amplía el alcance: 192.168.1.8 queda fuera de la ficha.
        self.assertEqual({url for c in calls for url in c[2]}, {"http://10.10.5.10/", "https://10.10.5.10/", "http://10.10.6.20/"})

    def test_interrupted_capture_keeps_unreached_targets_pending(self):
        job = self.create()
        capture = self.run_engine(job["id"], stop_after_first=True)
        with closing(self.store.database()) as con:
            self.assertEqual(con.execute("SELECT estado FROM ejecucion WHERE id = ?", (capture,)).fetchone()[0], "interrumpida")
            rows = con.execute("SELECT url, estado, evidencia_id IS NOT NULL FROM captura WHERE ejecucion_id = ? ORDER BY url",
                               (capture,)).fetchall()
        self.assertEqual([tuple(r) for r in rows], [("http://10.10.5.10/", "capturada", 1),
                                                     ("http://10.10.6.20/", "pendiente", 0),
                                                     ("https://10.10.5.10/", "capturada", 1)])

    def test_cancelled_queued_capture_is_recorded_as_cancelled(self):
        first, second = self.create(), self.create()
        begun, release = threading.Event(), threading.Event()
        def run(*args, **kwargs):
            begun.set()
            release.wait(5)
            class Result:
                returncode = 130
            return Result()
        try:
            with patch("keres.web.gowitness.find_gowitness", return_value="fake"), \
                    patch("keres.web.gowitness.find_chrome", return_value="fake"), \
                    patch("keres.web.subprocess.run", side_effect=run):
                self.request("/api/jobs/" + first["id"] + "/start", {})
                self.assertTrue(begun.wait(2))
                self.request("/api/jobs/" + second["id"] + "/start", {})
                with closing(self.store.database()) as con:
                    ids = {job: auditoria.capture_of(con, job) for job in (first["id"], second["id"])}
                    state = lambda job: con.execute("SELECT estado, terminada FROM ejecucion WHERE id = ?", (ids[job],)).fetchone()
                    self.assertEqual(state(first["id"])["estado"], "en_curso")
                    self.assertEqual(tuple(state(second["id"])), ("en_cola", None))
                    self.assertEqual(con.execute("SELECT COUNT(*) FROM captura WHERE ejecucion_id = ? AND estado = 'pendiente'",
                                                 (ids[second["id"]],)).fetchone()[0], 3)
                    self.request("/api/jobs/" + second["id"] + "/cancel", {})
                    self.assertEqual(state(second["id"])["estado"], "cancelada")
                    self.assertTrue(state(second["id"])["terminada"])
                    self.request("/api/jobs/" + first["id"] + "/cancel", {})
                    self.assertEqual(state(first["id"])["estado"], "deteniendo")
        finally:
            release.set()

    def capture_finishing(self, job_id):
        """Lanza una captura cuyo motor acaba al instante y la retiene tras guardar su estado final.

        Es el hueco en que la base ya dice «completa» pero el portal aún no ha cerrado
        el trabajo en memoria. Devuelve el evento que la libera."""
        saved, release = threading.Event(), threading.Event()
        real_set_state = auditoria.set_state
        def set_state(con, execution_id, state, error=""):
            real_set_state(con, execution_id, state, error)
            if state in auditoria.FINAL:
                saved.set()
                release.wait(5)
        class Result:
            returncode = 0
        self.enterContext(patch("keres.web.gowitness.find_gowitness", return_value="fake"))
        self.enterContext(patch("keres.web.gowitness.find_chrome", return_value="fake"))
        self.enterContext(patch("keres.web.subprocess.run", return_value=Result()))
        self.enterContext(patch("keres.auditoria.set_state", side_effect=set_state))
        self.assertEqual(self.request("/api/jobs/" + job_id + "/start", {})[0], 202)
        self.assertTrue(saved.wait(5))
        return release

    def stored_capture(self, job_id):
        with closing(self.store.database()) as con:
            return con.execute("SELECT estado, terminada FROM ejecucion WHERE id = ?", (auditoria.capture_of(con, job_id),)).fetchone()

    def test_stop_after_the_final_state_was_saved_cannot_overwrite_it(self):
        job = self.create()
        release = self.capture_finishing(job["id"])
        try:
            self.assertEqual(self.stored_capture(job["id"])["estado"], "completa")
            status, content = self.request("/api/jobs/" + job["id"] + "/cancel", {})
        finally:
            release.set()
        deadline = time.monotonic() + 5
        while self.store.detail(job["id"])["estado"] in ("en_curso", "deteniendo") and time.monotonic() < deadline:
            time.sleep(.02)
        self.assertEqual(self.store.detail(job["id"])["estado"], "completa")
        row = self.stored_capture(job["id"])
        self.assertEqual(row["estado"], "completa")
        self.assertTrue(row["terminada"])
        # El «Detener» tardío se rechaza como cualquier otro de un trabajo que no corre.
        self.assertEqual(status, 409, content)
        self.assertIn("terminó", json.loads(content)["error"])
        self.assertFalse((self.store.directory(job["id"]) / "parar").exists())

    def test_closing_the_portal_while_a_capture_is_being_saved_waits_for_it_without_error(self):
        job = self.create()
        release = self.capture_finishing(job["id"])
        looped, errors = threading.Event(), io.StringIO()
        real_put = self.store.pending.put
        def put(item):
            real_put(item)
            looped.set()
        closer = threading.Thread(target=self.store.close)
        try:
            with patch.object(self.store.pending, "put", side_effect=put), redirect_stderr(errors):
                closer.start()
                self.assertTrue(looped.wait(5))  # close() ya recorrió los trabajos activos
        finally:
            release.set()
        closer.join(5)
        self.assertFalse(closer.is_alive())
        self.assertNotIn("Error del portal", errors.getvalue())
        self.assertEqual(self.stored_capture(job["id"])["estado"], "completa")
        self.assertEqual(self.store.detail(job["id"])["estado"], "completa")

    def test_stop_whose_state_cannot_be_saved_still_stops_the_engine_and_says_so(self):
        job = self.create()
        begun, release = threading.Event(), threading.Event()
        def run(*args, **kwargs):
            begun.set()
            release.wait(5)
            class Result:
                returncode = 130
            return Result()
        real_set_state = auditoria.set_state
        def set_state(con, execution_id, state, error=""):
            if state == "deteniendo":
                raise sqlite3.OperationalError("database is locked")
            real_set_state(con, execution_id, state, error)
        errors = io.StringIO()
        try:
            with patch("keres.web.gowitness.find_gowitness", return_value="fake"), \
                    patch("keres.web.gowitness.find_chrome", return_value="fake"), \
                    patch("keres.web.subprocess.run", side_effect=run), \
                    patch("keres.auditoria.set_state", side_effect=set_state), redirect_stderr(errors):
                self.assertEqual(self.request("/api/jobs/" + job["id"] + "/start", {})[0], 202)
                self.assertTrue(begun.wait(5))
                status, content = self.request("/api/jobs/" + job["id"] + "/cancel", {})
                self.assertEqual(status, 409, content)
                message = json.loads(content)["error"]
                self.assertIn("parada está pedida", message)
                self.assertIn("no se pudo guardar", message)
                # El fichero de parada va antes que la base: el motor para aunque la base falle.
                self.assertTrue((self.store.directory(job["id"]) / "parar").is_file())
                # Lo que se ve y lo que está guardado siguen coincidiendo.
                self.assertEqual(self.store.detail(job["id"])["estado"], "en_curso")
                self.assertEqual(self.stored_capture(job["id"])["estado"], "en_curso")
                self.assertIn("database is locked", errors.getvalue())
                release.set()
                deadline = time.monotonic() + 5
                while self.store.detail(job["id"])["estado"] == "en_curso" and time.monotonic() < deadline:
                    time.sleep(.02)
                self.assertEqual(self.store.detail(job["id"])["estado"], "interrumpida")
        finally:
            release.set()
        self.assertEqual(self.stored_capture(job["id"])["estado"], "interrumpida")

    def reopen(self):
        self.store.close()
        self.store = PortalStore(self.temp.name)
        self.server.store = self.store

    def test_reopening_after_a_crash_closes_the_capture_in_the_database(self):
        # Una captura que no llegó a empezar y otra que el motor terminó sin que el portal lo anotase.
        unstarted, finished = self.create(), self.create()
        finished_capture = self.run_engine(finished["id"])
        with closing(self.store.database()) as con:
            unstarted_capture = auditoria.start_capture(con, unstarted["id"], {}, self.store.jobs[unstarted["id"]]["grupos"])
            with con:
                con.execute("UPDATE ejecucion SET estado = 'en_curso', terminada = NULL WHERE id IN (?, ?)",
                            (unstarted_capture, finished_capture))
                con.execute("UPDATE captura SET estado = 'pendiente', evidencia_id = NULL WHERE ejecucion_id = ?", (finished_capture,))
        self.reopen()
        self.assertEqual(self.store.detail(unstarted["id"])["estado"], "interrumpida")
        self.assertEqual(self.store.detail(finished["id"])["estado"], "completa")
        with closing(self.store.database()) as con:
            row = con.execute("SELECT estado, error, terminada FROM ejecucion WHERE id = ?", (unstarted_capture,)).fetchone()
            self.assertEqual(row["estado"], "interrumpida")
            self.assertIn("se cerró", row["error"])
            self.assertTrue(row["terminada"])
            states = [r[0] for r in con.execute("SELECT estado FROM captura WHERE ejecucion_id = ?", (finished_capture,))]
            self.assertEqual(states, ["capturada"] * 3)

    def test_reopening_after_a_crash_tells_a_leftover_engine_to_stop(self):
        # Si el portal murió sin cerrarse, su motor puede seguir conectando: se le pide parar.
        active = {state: self.create() for state in ("en_cola", "en_curso", "deteniendo")}
        untouched = self.create()
        with closing(self.store.database()) as con:
            for state, job in active.items():
                capture = auditoria.start_capture(con, job["id"], {}, self.store.jobs[job["id"]]["grupos"])
                with con:
                    con.execute("UPDATE ejecucion SET estado = ?, terminada = NULL WHERE id = ?", (state, capture))
        stop_file = lambda job: self.store.directory(job["id"]) / "parar"
        self.assertFalse(any(stop_file(job).exists() for job in [*active.values(), untouched]))
        self.reopen()
        for state, job in active.items():
            with self.subTest(state=state):
                self.assertEqual(self.store.detail(job["id"])["estado"], "interrumpida")
                self.assertTrue(stop_file(job).is_file())
        self.assertFalse(stop_file(untouched).exists())

    @staticmethod
    def touch_later(path):
        """Adelanta dos segundos la fecha de modificación: como si el motor hubiera escrito después."""
        stat = path.stat()
        os.utime(path, ns=(stat.st_atime_ns, stat.st_mtime_ns + 2_000_000_000))

    def test_results_an_orphan_engine_writes_after_reopening_reach_the_database(self):
        # El portal murió con la captura en curso y su motor siguió vivo. Al reabrir, al manifiesto
        # aún le faltaba la última subred; el motor la termina después y el siguiente arranque la registra.
        job = self.create()
        capture = self.run_engine(job["id"])
        path = self.store.directory(job["id"]) / "resultado" / report.MANIFEST
        full = path.read_bytes()
        manifest = json.loads(full)
        last = manifest["grupos"][-1]
        last.update(estado="en_curso", resultados=[])
        manifest["estado"] = "en_curso"
        path.write_text(json.dumps(manifest), encoding="utf-8")
        with closing(self.store.database()) as con, con:
            con.execute("UPDATE ejecucion SET estado = 'en_curso', terminada = NULL WHERE id = ?", (capture,))
            con.execute("UPDATE captura SET estado = 'pendiente', evidencia_id = NULL WHERE ejecucion_id = ?", (capture,))
        self.reopen()
        _, rows = self.capture_rows(capture)
        self.assertEqual([r["estado"] for r in rows].count("pendiente"), len(last["objetivos"]))
        self.assertEqual(self.store.detail(job["id"])["estado"], "interrumpida")
        path.write_bytes(full)  # el motor huérfano escribe la subred que le faltaba
        self.touch_later(path)
        self.reopen()
        _, rows = self.capture_rows(capture)
        self.assertEqual([(r["estado"], r["evidencia"]) for r in rows], [("capturada", 1)] * 3)
        # El estado también sale del manifiesto: el motor terminó, no se interrumpió.
        self.assertEqual(self.store.detail(job["id"])["estado"], "completa")
        with closing(self.store.database()) as con:
            row = con.execute("SELECT estado, error FROM ejecucion WHERE id = ?", (capture,)).fetchone()
        self.assertEqual((row["estado"], row["error"]), ("completa", ""))
        # Registrado una vez, el siguiente arranque no vuelve a leer el manifiesto.
        with patch("keres.web.auditoria.record_captures", side_effect=AssertionError("ya estaba registrado")):
            self.reopen()

    def make_legacy(self, job_id):
        """Deja una ejecución como la guardaban las versiones anteriores: trabajo.json y nada en la base."""
        path = self.store.directory(job_id) / "trabajo.json"
        path.write_text(json.dumps(self.store.jobs[job_id], ensure_ascii=False), encoding="utf-8")
        with closing(self.store.database()) as con:
            auditoria.delete_execution(con, job_id)

    def test_an_old_capture_migrated_without_its_results_still_shows_its_captures(self):
        job = self.create()
        self.run_engine(job["id"])
        before = self.store.detail(job["id"])
        self.make_legacy(job["id"])
        # Su Nmap ya no trae 10.10.6.20:80, que el motor capturó: sus objetivos no casan con el inventario.
        entrada = self.store.directory(job["id"]) / "entradas" / "nmap-00.txt"
        texto = entrada.read_text(encoding="utf-8")
        quitado = '<port protocol="tcp" portid="80"><state state="open"/><service name="http"/></port>'
        self.assertEqual(texto.count(quitado), 1)
        entrada.write_text(texto.replace(quitado, ""), encoding="utf-8")
        with redirect_stderr(io.StringIO()) as errors:
            self.reopen()
        self.assertIn("se registra sin sus resultados", errors.getvalue())
        self.assertEqual(errors.getvalue().count(job["id"]), 1)  # un solo aviso: el arranque no lo reintenta
        detail = self.store.detail(job["id"])
        self.assertEqual({k: detail[k] for k in ("estado", "total", "subredes", "capturas")},
                         {k: before[k] for k in ("estado", "total", "subredes", "capturas")})
        self.assertEqual(detail["grupos"], before["grupos"])
        image = detail["grupos"][0]["objetivos"][0]["imagen"]
        self.assertEqual(self.request(image)[0], 200)
        # Al reabrir no se avisa otra vez: nada ha cambiado.
        with redirect_stderr(io.StringIO()) as errors:
            self.reopen()
        self.assertNotIn(job["id"], errors.getvalue())

    def test_migrated_captures_keep_the_date_of_their_manifest(self):
        dates = {"fin": "2024-03-01T10:00:00+00:00", "inicio": "2024-02-01T09:00:00+00:00"}
        jobs = {key: self.create() for key in dates}  # una con fin y otra que solo trae inicio
        for key, job in jobs.items():
            self.run_engine(job["id"])
            path = self.store.directory(job["id"]) / "resultado" / report.MANIFEST
            manifest = json.loads(path.read_text(encoding="utf-8"))
            manifest.pop("fin")
            manifest.update({key: dates[key]})
            path.write_text(json.dumps(manifest), encoding="utf-8")
            self.make_legacy(job["id"])
        self.reopen()
        with closing(self.store.database()) as con:
            for key, job in jobs.items():
                capture = auditoria.capture_of(con, job["id"])
                fechas = {r[0] for r in con.execute("SELECT fecha FROM captura WHERE ejecucion_id = ?", (capture,))}
                creadas = {r[0] for r in con.execute("SELECT creada FROM evidencia WHERE ejecucion_id = ?", (capture,))}
                self.assertEqual((fechas, creadas), ({dates[key]}, {dates[key]}), key)

    def test_scope_hint_says_how_to_authorize_all_ranges(self):
        page = self.request("/")[1]
        self.assertIn(b"0.0.0.0/0", page)
        self.assertIn("todos los rangos".encode(), page)

    def test_browser_engine_defaults_to_chromedp(self):
        # Decisión de Doro (2026-11-16): chromedp por defecto; gorod queda para el reintento y a elección.
        self.assertEqual(web.options_from({})["driver"], "chromedp")
        self.assertEqual(self.store.detail(self.create()["id"])["opciones"]["driver"], "chromedp")

    def test_url_bar_option_defaults_to_on(self):
        job = self.create()
        self.assertIs(self.store.detail(job["id"])["opciones"]["barra_url"], True)

    def test_capture_without_url_bar_passes_the_flag(self):
        p = self.payload()
        p["opciones"] = {**p["opciones"], "barra_url": False}
        job = json.loads(self.request("/api/jobs", p)[1])
        recibido = {}
        def run(command, **kwargs):
            recibido["cmd"] = command
            class R:
                returncode = 0
            return R()
        with patch("keres.web.gowitness.find_gowitness", return_value="fake"), \
             patch("keres.web.gowitness.find_chrome", return_value="fake"), \
             patch("keres.web.subprocess.run", side_effect=run):
            self.request("/api/jobs/" + job["id"] + "/start", {})
            self.until(lambda: self.store.detail(job["id"])["estado"] not in ("en_cola", "en_curso"))
        self.assertIn("--sin-barra-url", recibido["cmd"])

    def store_options(self, job_id, value):
        """Deja en la base las opciones de una ejecución tal cual: texto, o un valor que se guarda como JSON."""
        with closing(self.store.database()) as con, con:
            con.execute("UPDATE ejecucion SET opciones = ? WHERE id = ?",
                        (value if isinstance(value, str) else json.dumps(value), job_id))

    def capture_rows(self, capture):
        with closing(self.store.database()) as con:
            state = con.execute("SELECT estado, terminada FROM ejecucion WHERE id = ?", (capture,)).fetchone()
            rows = con.execute("SELECT estado, codigo_http, titulo, error, evidencia_id IS NOT NULL AS evidencia "
                               "FROM captura WHERE ejecucion_id = ? ORDER BY url", (capture,)).fetchall()
        return state, rows

    def test_old_options_missing_fields_get_the_defaults_of_a_new_run(self):
        healthy, old = self.create(), self.create()
        before = self.store.detail(healthy["id"])
        # Una ejecución ya migrada cuyas opciones no traen puertos, por_servicio ni los demás campos.
        self.store_options(old["id"], {"archivos": ["escaneo.xml"], "captura": {"timeout": 5, "delay": 0}})
        self.reopen()
        self.assertEqual({item["id"] for item in self.store.list()}, {healthy["id"], old["id"]})
        self.assertEqual(self.store.detail(healthy["id"]), before)
        detail = self.store.detail(old["id"])
        self.assertEqual((detail["estado"], detail["total"], detail["error"]), ("preparada", 4, ""))  # con el 8443 detectado por servicio
        self.assertEqual(detail["opciones"], web.options_from({"timeout": 5, "delay": 0}))

    def test_por_defecto_se_capturan_tambien_los_puertos_web_detectados_por_servicio(self):
        # 10.10.6.20 tiene un http con TLS en el 8443: nmap lo identifica como web, aunque no sea 80 ni 443.
        self.assertIs(web.options_from({})["por_servicio"], True)
        data = self.payload()
        data["opciones"] = {"timeout": 5, "delay": 0}
        status, content = self.request("/api/jobs", data)
        self.assertEqual(status, 201, content)
        job = json.loads(content)
        self.assertEqual(job["opciones"]["por_servicio"], True)
        urls = {t["url"] for g in job["grupos"] for t in g["objetivos"]}
        self.assertIn("https://10.10.6.20:8443/", urls)
        self.assertEqual(job["total"], 4)

    def test_por_servicio_se_puede_apagar_y_vuelven_solo_80_y_443(self):
        data = self.payload()
        data["opciones"] = {**data["opciones"], "por_servicio": False}
        status, content = self.request("/api/jobs", data)
        self.assertEqual(status, 201, content)
        job = json.loads(content)
        self.assertEqual(job["total"], 3)
        urls = {t["url"] for g in job["grupos"] for t in g["objetivos"]}
        self.assertNotIn("https://10.10.6.20:8443/", urls)

    def finish_without_engine(self, job_id):
        """Deja la ejecución lanzada y terminada en la base, con sus URL planificadas, sin pasar por el motor."""
        meta = self.store.jobs[job_id]
        with closing(self.store.database()) as con:
            capture = auditoria.start_capture(con, job_id, meta["opciones"], meta["grupos"])
            auditoria.set_state(con, capture, "completa")

    def test_runs_are_planned_when_opened_not_at_startup(self):
        prepared, launched = self.create(), self.create()
        self.finish_without_engine(launched["id"])
        self.reopen()
        expected = {job_id: self.store.detail(job_id) for job_id in (prepared["id"], launched["id"])}
        with patch("keres.web.cli.group_hosts", wraps=cli.group_hosts) as grouping:
            self.reopen()
            self.store.list()
            self.assertEqual(grouping.call_count, 0)  # ni arrancar ni el sondeo calculan planes
            for job_id, detail in expected.items():
                self.assertEqual(self.store.detail(job_id), detail)
                self.store.detail(job_id)
            self.assertEqual(grouping.call_count, 2)  # uno por ejecución abierta, y queda guardado

    def test_a_run_whose_plan_cannot_be_built_says_why_when_opened(self):
        job = self.create()
        self.finish_without_engine(job["id"])
        (self.store.directory(job["id"]) / "rangos.txt").write_text("no es una red\n", encoding="utf-8")
        self.reopen()
        with redirect_stderr(io.StringIO()) as errors:
            detail = self.store.detail(job["id"])
        self.assertIn(job["id"], errors.getvalue())
        self.assertEqual((detail["estado"], detail["total"], detail["grupos"]), ("completa", 0, []))
        self.assertTrue(detail["error"].startswith("No se pudo cargar esta ejecución"), detail["error"])

    def test_a_passing_failure_while_planning_does_not_mark_the_run_as_broken(self):
        job = self.create()
        self.reopen()
        with patch("keres.web.auditoria.observed_hosts", side_effect=PermissionError("Archivo ocupado")):
            with self.assertRaises(PermissionError):
                self.store.detail(job["id"])
        # Al volver a abrirla se calcula bien y se puede lanzar.
        detail = self.store.detail(job["id"])
        self.assertEqual((detail["estado"], detail["total"], detail["error"]), ("preparada", 3, ""))

    def test_editing_the_scope_plans_runs_loaded_without_a_plan(self):
        job = self.create()
        self.reopen()
        with patch("keres.web.cli.group_hosts", wraps=cli.group_hosts) as grouping:
            self.store.update_audit(self.audit["id"], {"nombre": "Cliente de prueba", "incluir": "10.10.5.0/24"})
            self.assertEqual(grouping.call_count, 0)  # sin abrir no se planifica: solo cambia su alcance en disco
        self.assertEqual((self.store.directory(job["id"]) / "rangos.txt").read_text(encoding="utf-8"), "10.10.5.0/24\n")
        self.assertEqual(self.store.detail(job["id"])["total"], 2)  # solo 10.10.5.10, con el 80 y el 443

    def test_a_run_loaded_without_a_plan_can_be_launched_without_opening_it(self):
        job = self.create()
        self.reopen()
        state, rows = self.capture_rows(self.run_engine(job["id"]))
        self.assertEqual((state["estado"], len(rows)), ("completa", 3))

    def test_opening_a_run_plans_it_without_blocking_the_portal(self):
        job = self.create()
        self.reopen()
        original, blocked = cli.group_hosts, []

        def grouping(*args, **kwargs):
            poll = threading.Thread(target=self.store.list)
            poll.start()
            poll.join(timeout=2)
            blocked.append(poll.is_alive())
            return original(*args, **kwargs)

        with patch("keres.web.cli.group_hosts", side_effect=grouping):
            self.assertEqual(self.store.detail(job["id"])["total"], 3)
        self.assertEqual(blocked, [False])  # el sondeo respondió mientras se calculaba el plan

    def test_a_scope_edited_while_a_run_is_being_planned_wins(self):
        job = self.create()
        self.reopen()
        original, edits = cli.group_hosts, []

        def grouping(*args, **kwargs):
            if not edits:
                edits.append(self.store.update_audit(self.audit["id"], {"nombre": "Cliente de prueba",
                                                                         "incluir": "10.10.5.0/24"}))
            return original(*args, **kwargs)

        with patch("keres.web.cli.group_hosts", side_effect=grouping):
            self.assertEqual(self.store.detail(job["id"])["total"], 2)

    def test_history_poll_returns_only_what_the_list_shows(self):
        job = self.create()
        with patch.object(PortalStore, "_manifest", side_effect=AssertionError("el sondeo no lee manifiestos")):
            items = self.store.list()
        self.assertEqual(items, [{"id": job["id"], "nombre": job["nombre"], "fecha": job["fecha"],
                                  "estado": "preparada", "auditoria": self.audit["id"]}])

    def test_one_run_that_cannot_be_loaded_does_not_stop_the_portal(self):
        healthy, broken = self.create(), self.create()
        before = self.store.detail(healthy["id"])
        for stored in ({"archivos": [], "captura": {"puertos": "8080"}}, {"archivos": [], "captura": "texto"},
                       {"archivos": [], "captura": None}, "esto no es json"):
            with self.subTest(stored=stored):
                self.store_options(broken["id"], stored)
                with redirect_stderr(io.StringIO()) as errors:
                    self.reopen()
                self.assertIn(broken["id"], errors.getvalue())
                self.assertEqual({item["id"] for item in self.store.list()}, {healthy["id"], broken["id"]})
                self.assertEqual(self.store.detail(healthy["id"]), before)
                detail = self.store.detail(broken["id"])
                self.assertEqual((detail["estado"], detail["total"], detail["grupos"]), ("error", 0, []))
                self.assertTrue(detail["error"].startswith("No se pudo cargar esta ejecución"), detail["error"])
                for technical in ("KeyError", "TypeError", "JSONDecodeError", "Traceback"):
                    self.assertNotIn(technical, detail["error"])
        self.assertEqual(self.request("/api/jobs/" + broken["id"] + "/delete", {})[0], 200)  # se puede quitar

    def test_an_active_capture_is_closed_even_if_its_run_cannot_be_loaded(self):
        job = self.create()
        with closing(self.store.database()) as con:
            capture = auditoria.start_capture(con, job["id"], {}, self.store.jobs[job["id"]]["grupos"])
            with con:
                con.execute("UPDATE ejecucion SET estado = 'en_curso', terminada = NULL WHERE id = ?", (capture,))
        self.store_options(job["id"], "esto no es json")
        with redirect_stderr(io.StringIO()):
            self.reopen()
        self.assertEqual(self.capture_rows(capture)[0]["estado"], "interrumpida")
        self.assertTrue((self.store.directory(job["id"]) / "parar").is_file())

    def test_capture_with_a_missing_image_still_gets_its_final_state(self):
        job = self.create()
        real_main = cli.main

        def main_then_lose_an_image(args):
            code = real_main(args)
            # El manifiesto ya cita las tres imágenes; una desaparece antes de registrarlas.
            first_image(Path(args[args.index("-o") + 1])).unlink()
            return code

        with patch.object(cli, "main", main_then_lose_an_image), redirect_stderr(io.StringIO()) as errors:
            capture = self.run_engine(job["id"])
        state, rows = self.capture_rows(capture)
        self.assertEqual(state["estado"], "completa")
        self.assertTrue(state["terminada"])
        self.assertEqual(sorted((r["estado"], r["evidencia"]) for r in rows),
                         [("capturada", 1), ("capturada", 1), ("sin_captura", 0)])
        lost = next(r for r in rows if r["estado"] == "sin_captura")
        self.assertEqual((lost["codigo_http"], lost["titulo"]), (200, "=test"))  # conserva lo que vio el motor
        self.assertIn("no está en disco", lost["error"])
        self.assertIn(job["id"], errors.getvalue())
        self.assertIn("no están en disco", errors.getvalue())
        self.assertEqual(self.store.detail(job["id"])["estado"], "completa")
        # Con la captura cerrada en la base, al reabrir no se vuelve a cerrar.
        self.reopen()
        self.assertEqual(self.store.detail(job["id"])["estado"], "completa")
        self.assertFalse((self.store.directory(job["id"]) / "parar").exists())

    def test_final_state_is_saved_even_if_the_results_cannot_be_recorded(self):
        job = self.create()
        with patch("keres.web.auditoria.record_captures", side_effect=OSError("disco lleno")), \
                redirect_stderr(io.StringIO()) as errors:
            capture = self.run_engine(job["id"])
        state, _ = self.capture_rows(capture)
        self.assertEqual((state["estado"], bool(state["terminada"])), ("completa", True))
        self.assertIn("disco lleno", errors.getvalue())
        self.assertEqual(self.store.detail(job["id"])["estado"], "completa")
        # El siguiente arranque los registra desde el manifiesto.
        self.reopen()
        state, rows = self.capture_rows(capture)
        self.assertEqual(state["estado"], "completa")
        self.assertEqual([(r["estado"], r["evidencia"]) for r in rows], [("capturada", 1)] * 3)

    def test_a_capture_recorded_before_the_upgrade_is_read_again_only_if_its_manifest_is_newer(self):
        job = self.create()
        capture = self.run_engine(job["id"])
        path = self.store.directory(job["id"]) / "resultado" / report.MANIFEST
        with closing(self.store.database()) as con, con:  # como la dejaban las versiones anteriores
            con.execute("UPDATE ejecucion SET manifiesto_registrado = NULL WHERE id = ?", (capture,))
        with patch("keres.web.auditoria.record_captures", side_effect=AssertionError("no hacía falta")):
            self.reopen()  # el manifiesto es anterior a su cierre: ya estaba registrado
        with closing(self.store.database()) as con, con:
            con.execute("UPDATE ejecucion SET manifiesto_registrado = NULL WHERE id = ?", (capture,))
            con.execute("UPDATE captura SET estado = 'pendiente', evidencia_id = NULL WHERE ejecucion_id = ?", (capture,))
        self.touch_later(path)  # un motor huérfano lo reescribió después de cerrarse
        self.reopen()
        _, rows = self.capture_rows(capture)
        self.assertEqual([(r["estado"], r["evidencia"]) for r in rows], [("capturada", 1)] * 3)

    def test_a_capture_whose_results_cannot_be_reconciled_does_not_stop_the_portal(self):
        job = self.create()
        capture = self.run_engine(job["id"])
        self.touch_later(self.store.directory(job["id"]) / "resultado" / report.MANIFEST)
        with patch("keres.web.auditoria.record_captures", side_effect=sqlite3.OperationalError("database is locked")), \
                redirect_stderr(io.StringIO()) as errors:
            self.reopen()
        self.assertIn(job["id"], errors.getvalue())
        self.assertEqual(self.store.detail(job["id"])["estado"], "completa")
        self.assertEqual(self.capture_rows(capture)[0]["estado"], "completa")

    def test_second_portal_cannot_claim_same_history(self):
        with self.assertRaisesRegex(ValueError, "Ya hay"):
            PortalStore(self.temp.name)

    def test_history_survives_portal_restart(self):
        job = self.create()
        self.store.close()
        self.store = PortalStore(self.temp.name)
        self.server.store = self.store
        detail = self.store.detail(job["id"])
        self.assertEqual(detail["estado"], "preparada")
        self.assertEqual(detail["total"], 3)
        self.assertEqual(detail["archivos"], ["escaneo.xml"])

    def test_inventory_is_available_before_capture_and_survives_restart(self):
        data = self.payload()
        data["archivos"] = [{"nombre": "inventario.xml", "contenido": (ROOT / "ejemplos/inventario.xml").read_text(encoding="utf-8")}]
        with patch("keres.web.subprocess.run") as run:
            status, content = self.request("/api/jobs", data)
            self.assertEqual(status, 201)
            job = json.loads(content)
            route = "/api/jobs/" + job["id"]
            status, content = self.request(route + "/inventory")
            self.assertEqual(status, 200)
            inventory = json.loads(content)
            self.assertEqual((inventory["activos_total"], inventory["servicios_total"]), (4, 9))
            # Sus IP de documentación no están en la ficha: se ven, pero no se capturan.
            self.assertEqual((job["total"], job["fuera_alcance"]["fuera"]), (0, 2))
            self.assertEqual({a["alcance"] for a in inventory["activos"]}, {"fuera"})
            self.assertEqual(self.request(route + "/download/inventory-json")[0], 200)
            status, content = self.request(route + "/download/inventory-csv")
            self.assertEqual(status, 200)
            self.assertIn(b"OpenSSH,9.6", content)
            run.assert_not_called()
        self.store.close()
        self.store = PortalStore(self.temp.name)
        self.server.store = self.store
        self.assertEqual(json.loads(self.request(route + "/inventory")[1]), inventory)

    def test_upload_is_stored_in_database_and_delete_removes_it(self):
        job, other = self.create(), self.create()
        with closing(self.store.database()) as con:
            evidence = con.execute("SELECT ruta, sha256, bytes FROM evidencia WHERE ejecucion_id = ?", (job["id"],)).fetchall()
            self.assertEqual([row["ruta"] for row in evidence], [job["id"] + "/entradas/nmap-00.txt"])
            original = (self.store.directory(job["id"]) / "entradas/nmap-00.txt").read_bytes()
            self.assertEqual((evidence[0]["sha256"], evidence[0]["bytes"]), (hashlib.sha256(original).hexdigest(), len(original)))
            # Dos subidas del mismo Nmap: los activos no se duplican, las observaciones sí.
            self.assertEqual(con.execute("SELECT COUNT(*) FROM activo").fetchone()[0], 3)
            self.assertEqual(con.execute("SELECT COUNT(*) FROM observacion").fetchone()[0], 14)
        self.assertEqual(self.request("/api/jobs/" + job["id"] + "/delete", {})[0], 200)
        with closing(self.store.database()) as con:
            self.assertFalse(auditoria.has_execution(con, job["id"]))
            self.assertEqual(con.execute("SELECT COUNT(*) FROM activo").fetchone()[0], 3)
            self.assertEqual(con.execute("SELECT COUNT(*) FROM observacion").fetchone()[0], 7)
        self.assertEqual(self.request("/api/jobs/" + other["id"] + "/delete", {})[0], 200)
        with closing(self.store.database()) as con:
            self.assertEqual(con.execute("SELECT COUNT(*) FROM activo").fetchone()[0], 0)

    def test_failed_import_leaves_no_job_behind(self):
        with patch("keres.web.auditoria.import_nmap", side_effect=sqlite3.OperationalError("disco lleno")):
            self.assertEqual(self.request("/api/jobs", self.payload())[0], 500)
        self.assertFalse(self.store.jobs)
        self.assertEqual([p.name for p in Path(self.temp.name).iterdir() if p.is_dir()], [])

    def test_long_import_does_not_block_the_portal_and_uses_the_latest_scope(self):
        started, release = threading.Event(), threading.Event()
        original = auditoria.import_nmap

        def slow_import(*args, **kwargs):
            started.set()
            release.wait(5)
            return original(*args, **kwargs)

        result = {}
        with patch("keres.web.auditoria.import_nmap", side_effect=slow_import):
            upload = threading.Thread(target=lambda: result.update(response=self.request("/api/jobs", self.payload())))
            upload.start()
            self.assertTrue(started.wait(5))
            # Con la importación en marcha, el portal responde y la ficha se puede editar.
            self.assertEqual(self.request("/api/jobs")[0], 200)
            status, _ = self.request("/api/audits/" + self.audit["id"], {"nombre": "Cliente", "incluir": "10.10.0.0/17",
                                                                        "excluir": "10.10.5.10"})
            self.assertEqual(status, 200)
            release.set()
            upload.join(10)
        status, content = result["response"]
        self.assertEqual(status, 201, content)
        job = json.loads(content)
        self.assertEqual((job["total"], job["fuera_alcance"]), (1, {"fuera": 1, "excluida": 2}))

    def test_failure_after_import_removes_it_from_the_database(self):
        with patch("keres.web.write_scope_files", side_effect=OSError("Archivo ocupado")):
            self.assertEqual(self.request("/api/jobs", self.payload())[0], 500)
        self.assertFalse(self.store.jobs)
        with closing(self.store.database()) as con:
            self.assertEqual(con.execute("SELECT COUNT(*) FROM ejecucion").fetchone()[0], 0)
            self.assertEqual(con.execute("SELECT COUNT(*) FROM activo").fetchone()[0], 0)

    def test_undoing_an_import_whose_database_also_fails_keeps_its_folder(self):
        # Base primero, carpeta después: si la base no deja deshacer, la ejecución sigue entera
        # (sale al reabrir y se puede borrar) en vez de quedar una fila sin carpeta.
        with patch("keres.web.write_scope_files", side_effect=OSError("Archivo ocupado")), \
                patch("keres.web.auditoria.delete_execution", side_effect=sqlite3.OperationalError("database is locked")), \
                redirect_stderr(io.StringIO()):
            self.assertEqual(self.request("/api/jobs", self.payload())[0], 500)
        with closing(self.store.database()) as con:
            job_id = con.execute("SELECT id FROM ejecucion").fetchone()[0]
        self.assertTrue((self.store.directory(job_id) / "entradas" / "nmap-00.txt").is_file())
        self.reopen()
        self.assertEqual(self.request("/api/jobs/" + job_id + "/delete", {})[0], 200)
        self.assertEqual([p.name for p in Path(self.temp.name).iterdir() if p.is_dir()], [])

    def test_upload_with_only_non_web_services_retains_inventory(self):
        data = self.payload()
        data["archivos"][0]["contenido"] = "Nmap scan report for 192.0.2.1\n22/tcp open ssh OpenSSH 9.6\n53/udp open domain\n"
        status, content = self.request("/api/jobs", data)
        self.assertEqual(status, 201)
        job = json.loads(content)
        self.assertEqual(job["total"], 0)
        self.assertEqual(self.store.inventory(job["id"])["servicios_total"], 2)

    def test_static_page_uses_local_assets(self):
        status, content = self.request("/")
        self.assertEqual(status, 200)
        self.assertIn(b"Nueva captura", content)
        self.assertEqual(self.request("/app.js")[0], 200)
        self.assertEqual(self.request("/style.css")[0], 200)

    def test_audit_scope_decides_what_is_captured_and_replans_prepared_jobs(self):
        job = self.create()
        directory = self.store.directory(job["id"])
        self.assertEqual((directory / "rangos.txt").read_text(), "10.10.0.0/17\n")
        route = "/api/audits/" + self.audit["id"]
        # Excluir 10.10.5.10 deja solo 10.10.6.20:80.
        status, content = self.request(route, {"nombre": "Cliente", "incluir": "10.10.0.0/17",
                                               "excluir": "10.10.5.10  # impresora"})
        self.assertEqual(status, 200, content)
        self.assertEqual(json.loads(content)["excluir"], [{"cidr": "10.10.5.10/32", "motivo": "impresora"}])
        detail = self.store.detail(job["id"])
        self.assertEqual((detail["total"], detail["fuera_alcance"]), (1, {"fuera": 1, "excluida": 2}))
        self.assertEqual((directory / "excluir.txt").read_text(), "10.10.5.10/32\n")
        inventory = {a["ip"]: a["alcance"] for a in self.store.inventory(job["id"])["activos"]}
        self.assertEqual(inventory, {"10.10.5.10": "excluida", "10.10.6.20": "en_alcance", "192.168.1.8": "fuera"})
        # Sin rangos incluidos no se puede lanzar nada.
        self.assertEqual(self.request(route, {"nombre": "Cliente", "incluir": ""})[0], 200)
        with patch("keres.web.gowitness.find_gowitness", return_value="fake"), patch("keres.web.gowitness.find_chrome", return_value="fake"):
            status, content = self.request("/api/jobs/" + job["id"] + "/start", {})
        self.assertEqual(status, 409)
        self.assertIn("alcance", json.loads(content)["error"])
        self.assertEqual(self.request("/api/audits/" + "b" * 32, {"nombre": "X", "incluir": ""})[0], 404)
        self.assertEqual(self.request("/api/audits/" + "b" * 32 + "/paquete-ia")[0], 404)
        status, content = self.request("/api/audits/" + self.audit["id"] + "/paquete-ia")
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(content)["version"], 1)

    def test_a_capture_in_progress_gets_the_scope_changes(self):
        # Regla 0.3.4: una exclusión hecha con la captura ya lanzada llega a su alcance vivo.
        job = self.create()
        seen, done = {}, threading.Event()
        def run(command, **kwargs):
            live = Path(command[command.index("--alcance-vivo") + 1])
            seen["al_lanzar"] = json.loads(live.read_text(encoding="utf-8"))
            self.store.update_audit(self.audit["id"], {"nombre": "Cliente de prueba", "incluir": "10.10.0.0/17",
                                                       "excluir": "10.10.6.20"})
            seen["despues"] = json.loads(live.read_text(encoding="utf-8"))
            done.set()
            class Result:
                returncode = 0
            return Result()
        with patch("keres.web.gowitness.find_gowitness", return_value="fake"), patch("keres.web.gowitness.find_chrome", return_value="fake"), \
             patch("keres.web.subprocess.run", side_effect=run):
            self.assertEqual(self.request("/api/jobs/" + job["id"] + "/start", {})[0], 202)
            self.assertTrue(done.wait(5))
        self.assertEqual(seen["al_lanzar"], {"incluir": ["10.10.0.0/17"], "excluir": []})
        self.assertEqual(seen["despues"], {"incluir": ["10.10.0.0/17"], "excluir": ["10.10.6.20/32"]})

    def exclude_while_capturing(self, job_id, during):
        """Lanza la captura y, con su motor ya en marcha, excluye 10.10.6.20 de la ficha; devuelve lo que vio el motor."""
        seen, done = {}, threading.Event()
        def run(command, **kwargs):
            live = Path(command[command.index("--alcance-vivo") + 1])
            with during, redirect_stderr(io.StringIO()), redirect_stdout(io.StringIO()):
                seen["respuesta"] = self.request("/api/audits/" + self.audit["id"],
                                                 {"nombre": "Cliente de prueba", "incluir": "10.10.0.0/17", "excluir": "10.10.6.20"})
                # Lo que el motor capturaría en su siguiente pasada con el alcance vivo que le queda.
                seen["motor"] = cli.in_live_scope(str(live), ["http://10.10.6.20:80/"])
            done.set()
            class Result:
                returncode = 0
            return Result()
        with patch("keres.web.gowitness.find_gowitness", return_value="fake"), patch("keres.web.gowitness.find_chrome", return_value="fake"), \
             patch("keres.web.subprocess.run", side_effect=run):
            self.assertEqual(self.request("/api/jobs/" + job_id + "/start", {})[0], 202)
            self.assertTrue(done.wait(5))
        return seen

    def test_a_capture_in_progress_stops_contacting_if_its_live_scope_cannot_be_written(self):
        # Regla 0.3.2: la exclusión ya está en la base; el motor no puede seguir con el alcance anterior.
        job = self.create()
        seen = self.exclude_while_capturing(job["id"], patch("keres.web.write_live_scope", side_effect=OSError("disco lleno")))
        status, content = seen["respuesta"]
        # La ficha sí se guardó: llega con ella un aviso que nombra la captura, no un error.
        self.assertEqual(status, 200, content)
        saved = json.loads(content)
        self.assertEqual(saved["excluir"], [{"cidr": "10.10.6.20/32", "motivo": ""}])
        self.assertIn("Prueba de portal", saved["aviso"])
        with closing(self.store.database()) as con:
            self.assertEqual(auditoria.scope(con, self.audit["id"]).status("10.10.6.20"), "excluida")
        self.assertEqual(seen["motor"], [])
        self.assertFalse((self.store.directory(job["id"]) / web.LIVE_SCOPE).exists())

    def test_removing_a_stale_live_scope_insists_while_the_engine_is_reading_it(self):
        # En Windows no se puede borrar un fichero abierto por otro proceso; la lectura del motor es breve.
        job = self.create()
        directory = self.store.directory(job["id"])
        with closing(self.store.database()) as con:
            scope = auditoria.scope(con, self.audit["id"])
        web.write_live_scope(directory, scope)
        unlink, attempts = Path.unlink, []
        def busy_twice(path, missing_ok=False):
            attempts.append(path.name)
            if len(attempts) <= 2:
                raise PermissionError("en uso por otro proceso")
            unlink(path, missing_ok=missing_ok)
        with patch("keres.web.write_live_scope", side_effect=OSError("disco lleno")), \
             patch.object(Path, "unlink", busy_twice), redirect_stderr(io.StringIO()):
            self.assertFalse(self.store._live_scope(job["id"], scope))
        self.assertEqual(attempts, [web.LIVE_SCOPE] * 3)
        self.assertFalse((directory / web.LIVE_SCOPE).exists())
        self.assertFalse((directory / "parar").exists())  # se retiró: no hizo falta pedir la parada

    def test_a_prepared_run_that_cannot_be_replanned_does_not_keep_the_scope_from_a_running_capture(self):
        broken, job = self.create(), self.create()
        shutil.rmtree(self.store.directory(broken["id"]))  # preparada y sin carpeta: su recálculo falla
        seen = self.exclude_while_capturing(job["id"], nullcontext())  # sin más fallo que el de esa ejecución
        self.assertEqual(seen["respuesta"][0], 200, seen["respuesta"][1])
        self.assertNotIn("aviso", json.loads(seen["respuesta"][1]))  # la captura en marcha sí se avisó
        self.assertEqual(seen["motor"], [])
        live = json.loads((self.store.directory(job["id"]) / web.LIVE_SCOPE).read_text(encoding="utf-8"))
        self.assertEqual(live["excluir"], ["10.10.6.20/32"])

    def test_a_queued_capture_is_not_launched_if_its_live_scope_cannot_be_written(self):
        job = self.create()
        with patch("keres.web.gowitness.find_gowitness", return_value="fake"), patch("keres.web.gowitness.find_chrome", return_value="fake"), \
             patch("keres.web.subprocess.run") as run, redirect_stderr(io.StringIO()), \
             patch("keres.web.write_live_scope", side_effect=OSError("disco lleno")):
            self.assertEqual(self.request("/api/jobs/" + job["id"] + "/start", {})[0], 202)
            self.until(lambda: self.store.detail(job["id"])["estado"] not in ("en_cola", "en_curso"))
            run.assert_not_called()
        detail = self.store.detail(job["id"])
        self.assertEqual(detail["estado"], "error")
        self.assertIn("alcance vigente", detail["error"])
        self.assertEqual(self.stored_capture(job["id"])["estado"], "error")

    def test_capture_command_enforces_scope(self):
        job = self.create()
        started = threading.Event()
        def run(command, **kwargs):
            self.command = command
            started.set()
            class Result:
                returncode = 0
            return Result()
        with patch("keres.web.gowitness.find_gowitness", return_value="fake"), patch("keres.web.gowitness.find_chrome", return_value="fake"), \
             patch("keres.web.subprocess.run", side_effect=run):
            self.assertEqual(self.request("/api/jobs/" + job["id"] + "/start", {})[0], 202)
            self.assertTrue(started.wait(3))
        directory = self.store.directory(job["id"])
        self.assertIn("--solo-rangos", self.command)
        self.assertEqual(self.command[self.command.index("--excluir") + 1], str(directory / "excluir.txt"))
        # Por defecto, chromedp y reintento con el otro motor.
        self.assertEqual(self.command[self.command.index("--driver") + 1], "chromedp")
        self.assertNotIn("--sin-reintento", self.command)

    def test_browser_engine_options_reach_the_engine(self):
        data = self.payload()
        data["opciones"].update(driver="gorod", reintentar=False)
        status, content = self.request("/api/jobs", data)
        self.assertEqual(status, 201, content)
        job = json.loads(content)
        self.assertEqual((job["opciones"]["driver"], job["opciones"]["reintentar"]), ("gorod", False))
        started = threading.Event()
        def run(command, **kwargs):
            self.command = command
            started.set()
            class Result:
                returncode = 0
            return Result()
        with patch("keres.web.gowitness.find_gowitness", return_value="fake"), patch("keres.web.gowitness.find_chrome", return_value="fake"), \
             patch("keres.web.subprocess.run", side_effect=run):
            self.assertEqual(self.request("/api/jobs/" + job["id"] + "/start", {})[0], 202)
            self.assertTrue(started.wait(3))
        self.assertEqual(self.command[self.command.index("--driver") + 1], "gorod")
        self.assertIn("--sin-reintento", self.command)
        for invalid in ({"driver": "firefox"}, {"reintentar": "si"}):
            data = self.payload()
            data["opciones"].update(invalid)
            with self.subTest(invalid=invalid):
                self.assertEqual(self.request("/api/jobs", data)[0], 400)


    # --- Ejecución `vuln` (cruce de vulnerabilidades por CPE) ---

    CPE_SSH = "cpe:/a:openbsd:openssh:9.6"
    CPE_WEB = "cpe:/a:igor_sysoev:nginx:1.24.0"

    def vuln_job(self):
        """Un trabajo con un CPE de Nmap en 10.10.5.10:22 y otro en 10.10.6.20:80, ambos hosts en alcance."""
        job = self.create()
        with closing(self.store.database()) as con, con:
            for ip, port, cpe in (("10.10.5.10", 22, self.CPE_SSH), ("10.10.6.20", 80, self.CPE_WEB)):
                con.execute("UPDATE observacion SET cpe = ? WHERE ejecucion_id = ? AND servicio_id = "
                            "(SELECT s.id FROM servicio s JOIN activo a ON a.id = s.activo_id "
                            "WHERE a.ip = ? AND s.protocolo = 'tcp' AND s.puerto = ?)", (json.dumps([cpe]), job["id"], ip, port))
        return job["id"]

    def service_of(self, ip, port):
        with closing(self.store.database()) as con:
            return con.execute("SELECT s.id FROM servicio s JOIN activo a ON a.id = s.activo_id "
                               "WHERE a.ip = ? AND s.protocolo = 'tcp' AND s.puerto = ?", (ip, port)).fetchone()[0]

    def seed_nvd(self, *items):
        """Una base NVD local completa (con su marca de actualización) con estas CVE de prueba."""
        with closing(self.store.database()) as con:
            cve.guardar_cves(con, list(items))
            auditoria.set_config(con, "nvd_actualizada", "2026-10-20T00:00:00+00:00")

    @staticmethod
    def nvd_item(cve_id, producto, vendor, v_fin, severidad="HIGH"):
        regla = {"parte": "a", "vendor": vendor, "producto": producto, "v_ini": None, "v_ini_incl": 1,
                 "v_fin": v_fin, "v_fin_incl": 0}
        return {"id": cve_id, "publicada": "2026-01-01T00:00:00Z", "severidad": severidad, "cvss": 7.5,
                "resumen": cve_id, "cpes": [regla]}

    def run_vuln(self, job_id):
        """Encola y ejecuta un cruce a mano (sin pasar por la cola) y devuelve lo guardado."""
        with closing(self.store.database()) as con:
            vuln = auditoria.start_vuln(con, job_id, {})
        self.store._cruzar_vulns(job_id, vuln)
        with closing(self.store.database()) as con:
            return auditoria.vuln_results(con, job_id)

    def crossed_rows(self, ip):
        with closing(self.store.database()) as con:
            return con.execute("SELECT COUNT(*) FROM vulnerabilidad v JOIN servicio s ON s.id = v.servicio_id "
                               "JOIN activo a ON a.id = s.activo_id WHERE a.ip = ?", (ip,)).fetchone()[0]

    def test_vuln_run_does_not_cross_nor_send_the_cpe_of_a_host_excluded_before_the_run(self):
        job_id = self.vuln_job()
        # Se excluye DESPUÉS de importar: el cruce lo recomprueba en vivo y su CPE no sale a internet.
        self.store.update_audit(self.audit["id"], {"nombre": "Cliente de prueba", "incluir": "10.10.0.0/17",
                                                   "excluir": "10.10.5.10"})
        online = {self.CPE_SSH: "CVE-2026-1111", self.CPE_WEB: "CVE-2026-2222"}
        with patch("keres.web.cve.actualizar_base"), \
                patch("keres.web.cve.consultar_online", side_effect=lambda cpe, sin: [{"id": online[cpe], "severidad": "HIGH"}]) as consultar, \
                patch("keres.web.exploits.buscar_github", return_value=[]) as github:
            self.run_vuln(job_id)
        self.assertEqual([c.args[0] for c in consultar.call_args_list], [self.CPE_WEB])
        self.assertEqual([c.args[0] for c in github.call_args_list], ["CVE-2026-2222"])
        self.assertEqual(self.crossed_rows("10.10.5.10"), 0)
        self.assertGreater(self.crossed_rows("10.10.6.20"), 0)

    def test_vuln_run_rechecks_the_scope_live_for_every_service(self):
        job_id = self.vuln_job()
        excluded = []

        def online(cpe, sin_internet):
            if not excluded:  # a mitad del cruce se excluye el segundo host
                excluded.append(self.store.update_audit(self.audit["id"], {
                    "nombre": "Cliente de prueba", "incluir": "10.10.0.0/17", "excluir": "10.10.6.20"}))
            return [{"id": "CVE-2026-1111", "severidad": "HIGH"}]
        with patch("keres.web.cve.actualizar_base"), patch("keres.web.cve.consultar_online", side_effect=online) as consultar, \
                patch("keres.web.exploits.buscar_github", return_value=[]):
            self.run_vuln(job_id)
        self.assertEqual([c.args[0] for c in consultar.call_args_list], [self.CPE_SSH])  # el CPE del excluido no salió
        self.assertEqual(self.crossed_rows("10.10.6.20"), 0)

    def test_vuln_run_stores_the_in_scope_services_with_exploit_level_and_marks_no_data(self):
        job_id = self.vuln_job()
        self.seed_nvd(self.nvd_item("CVE-2026-0001", "openssh", "openbsd", "9.7", "CRITICAL"))
        kev = self.store.root / "vulnerabilidades" / "kev.json"
        kev.parent.mkdir(exist_ok=True)
        kev.write_text(json.dumps({"vulnerabilities": [{"cveID": "CVE-2026-0001"}]}), encoding="utf-8")
        with patch("keres.web.cve.actualizar_base"), patch("keres.web.cve.consultar_online", return_value=None), \
                patch("keres.web.exploits.buscar_github", return_value=[]):
            results = {(r["ip"], r["puerto"], r["protocolo"]): r for r in self.run_vuln(job_id)}
        ssh = results[("10.10.5.10", 22, "tcp")]
        self.assertEqual(ssh["estado"], "ok")
        self.assertEqual([(v["cve"], v["exploit_nivel"], v["fuente_cpe"], v["cpe"]) for v in ssh["vulns"]],
                         [("CVE-2026-0001", "confirmado", "nmap", self.CPE_SSH)])
        # Con CPE y la base completa, sin CVE: limpio (ok), no «sin datos».
        self.assertEqual((results[("10.10.6.20", 80, "tcp")]["estado"], results[("10.10.6.20", 80, "tcp")]["vulns"]), ("ok", []))
        # Sin ningún CPE no hay con qué cruzar: sin_datos, que no se lee como limpio.
        self.assertEqual(results[("10.10.5.10", 80, "tcp")]["estado"], "sin_datos")
        self.assertNotIn(("192.168.1.8", 443, "tcp"), results)  # fuera de alcance: ni se cruza ni se guarda

    def test_vuln_run_without_a_local_base_and_without_internet_marks_every_service_no_data(self):
        job_id = self.vuln_job()
        self.store.sin_internet = True
        with patch("keres.web.cve.actualizar_base") as actualizar, patch("keres.web.cve.consultar_online") as consultar, \
                patch("keres.web.exploits.buscar_github") as github:
            results = self.run_vuln(job_id)
        self.assertTrue(results)
        self.assertEqual({r["estado"] for r in results}, {"sin_datos"})
        self.assertTrue(actualizar.call_args.args[2])  # el interruptor llega a la actualización de la base
        consultar.assert_not_called()
        github.assert_not_called()

    def test_vuln_run_builds_a_cpe_from_a_high_confidence_detection_with_a_clean_version_token(self):
        job_id = self.vuln_job()
        web80 = self.service_of("10.10.5.10", 80)
        with closing(self.store.database()) as con:
            version = auditoria.start_version(con, job_id, {})
            auditoria.begin_version(con, version)
            auditoria.finish_version(con, version, [
                {"servicio_id": web80, "origen": "ia", "producto": "nginx", "version": "1.24.0 (Ubuntu)", "confianza": 90, "detalle": ""},
                {"servicio_id": web80, "origen": "ia", "producto": "apache", "version": "2.4.1", "confianza": 50, "detalle": ""}])
        self.seed_nvd(self.nvd_item("CVE-2026-0003", "nginx", "f5", "1.25.0"),
                      self.nvd_item("CVE-2026-0004", "apache", "apache", "2.5"))
        with patch("keres.web.cve.actualizar_base"), patch("keres.web.cve.consultar_online", return_value=None), \
                patch("keres.web.exploits.buscar_github", return_value=[]):
            results = {(r["ip"], r["puerto"], r["protocolo"]): r for r in self.run_vuln(job_id)}
        vulns = results[("10.10.5.10", 80, "tcp")]["vulns"]
        self.assertEqual([(v["cve"], v["fuente_cpe"], v["cpe"]) for v in vulns],
                         [("CVE-2026-0003", "deteccion", "cpe:/a:*:nginx:1.24.0")])  # la de confianza 50 no cuenta

    def test_vuln_run_updates_the_nvd_base_before_crossing_unless_it_is_recent(self):
        job_id = self.vuln_job()
        order = []
        with patch("keres.web.cve.actualizar_base", side_effect=lambda *a, **k: order.append("actualizar")) as actualizar, \
                patch("keres.web.cve.consultar_online", side_effect=lambda *a: order.append("cruzar") or []), \
                patch("keres.web.exploits.buscar_github", return_value=[]):
            self.run_vuln(job_id)
        self.assertEqual(order[0], "actualizar")
        self.assertIn("cruzar", order)
        self.assertEqual(actualizar.call_count, 1)
        self.assertFalse(actualizar.call_args.args[2])
        self.assertEqual(Path(actualizar.call_args.args[1]).parent, self.store.root / "vulnerabilidades")
        # Con la base actualizada hace menos de un día, otro cruce no vuelve a descargar.
        with closing(self.store.database()) as con:
            auditoria.set_config(con, "nvd_actualizada", datetime.now(timezone.utc).isoformat(timespec="seconds"))
        with patch("keres.web.cve.actualizar_base") as again, patch("keres.web.cve.consultar_online", return_value=[]), \
                patch("keres.web.exploits.buscar_github", return_value=[]):
            self.run_vuln(job_id)
        again.assert_not_called()

    def test_vuln_run_reuses_the_answer_for_services_with_the_same_cpe(self):
        job_id = self.vuln_job()
        with closing(self.store.database()) as con, con:  # el mismo CPE en dos servicios en alcance
            con.execute("UPDATE observacion SET cpe = ? WHERE servicio_id = ?", (json.dumps([self.CPE_SSH]), self.service_of("10.10.6.20", 80)))
        with patch("keres.web.cve.actualizar_base"), patch("keres.web.cve.consultar_online", return_value=[]) as consultar, \
                patch("keres.web.exploits.buscar_github", return_value=[]):
            results = self.run_vuln(job_id)
        self.assertEqual(consultar.call_count, 1)
        self.assertEqual({(r["ip"], r["puerto"]) for r in results if r["estado"] == "ok"}, {("10.10.5.10", 22), ("10.10.6.20", 80)})

    def test_vuln_run_asks_github_once_per_cve_and_not_again_once_it_fails(self):
        job_id = self.vuln_job()
        with patch("keres.web.cve.actualizar_base"), \
                patch("keres.web.cve.consultar_online", return_value=[{"id": "CVE-2026-1111", "severidad": "HIGH"}]), \
                patch("keres.web.exploits.buscar_github", return_value=["https://github.com/x/poc"]) as github:
            self.run_vuln(job_id)
        self.assertEqual(github.call_count, 1)  # la misma CVE en los dos servicios: una sola búsqueda
        online = {self.CPE_SSH: "CVE-2026-1111", self.CPE_WEB: "CVE-2026-2222"}
        with patch("keres.web.cve.actualizar_base"), \
                patch("keres.web.cve.consultar_online", side_effect=lambda cpe, sin: [{"id": online[cpe], "severidad": "HIGH"}]), \
                patch("keres.web.exploits.buscar_github", return_value=None) as github:
            self.run_vuln(job_id)
        self.assertEqual(github.call_count, 1)  # GitHub no respondió: no se le pregunta por la otra CVE

    def test_a_stopped_vuln_run_is_interrupted_and_keeps_the_previous_good_result(self):
        job_id = self.vuln_job()
        with patch("keres.web.cve.actualizar_base"), patch("keres.web.cve.consultar_online", return_value=[]), \
                patch("keres.web.exploits.buscar_github", return_value=[]):
            first = self.run_vuln(job_id)
        self.assertTrue(first)

        def stop(cpe, sin_internet):
            with closing(self.store.database()) as con:
                auditoria.stop_vuln(con, job_id)  # «Detener» pulsado a mitad del cruce
            return []
        with patch("keres.web.cve.actualizar_base"), patch("keres.web.cve.consultar_online", side_effect=stop) as consultar, \
                patch("keres.web.exploits.buscar_github", return_value=[]):
            self.run_vuln(job_id)
        self.assertEqual(consultar.call_count, 1)  # no siguió con el segundo servicio
        with closing(self.store.database()) as con:
            self.assertEqual(auditoria.vuln_status(con, job_id)["estado"], "interrumpida")
            self.assertEqual(auditoria.vuln_results(con, job_id), first)

    def test_a_failing_vuln_run_ends_in_error_without_taking_the_queue_down(self):
        job_id = self.vuln_job()
        with closing(self.store.database()) as con:
            vuln = auditoria.start_vuln(con, job_id, {})
        with patch("keres.web.cve.actualizar_base"), \
                patch("keres.web.vulnerabilidades.cruzar_servicio", side_effect=RuntimeError("roto")), redirect_stderr(io.StringIO()):
            self.store._run_vulns(job_id, vuln)  # no propaga
        with closing(self.store.database()) as con:
            status = auditoria.vuln_status(con, job_id)
        self.assertEqual(status["estado"], "error")
        self.assertNotIn("roto", status["error"])

    def test_vuln_endpoint_queues_the_run_and_the_detail_shows_its_result(self):
        job_id = self.vuln_job()
        with patch("keres.web.cve.actualizar_base"), \
                patch("keres.web.cve.consultar_online", return_value=[{"id": "CVE-2026-1111", "severidad": "HIGH"}]), \
                patch("keres.web.exploits.buscar_github", return_value=[]):
            self.assertEqual(self.request("/api/jobs/" + job_id + "/cruzar-vulnerabilidades", {})[0], 202)
            self.until(lambda: (self.store.detail(job_id)["vuln"] or {}).get("estado") not in (None, "en_cola", "en_curso", "deteniendo"))
        detail = self.store.detail(job_id)
        self.assertEqual(detail["vuln"]["estado"], "completa")
        ssh = next(r for r in detail["vulnerabilidades"] if (r["ip"], r["puerto"]) == ("10.10.5.10", 22))
        self.assertEqual([v["cve"] for v in ssh["vulns"]], ["CVE-2026-1111"])

    def test_vuln_endpoints_need_the_token_and_same_origin(self):
        job_id = self.vuln_job()
        with patch("keres.web.cve.consultar_online") as consultar:
            for route in ("cruzar-vulnerabilidades", "detener-vulnerabilidades"):
                for headers in ({"X-Keres-Token": "wrong"}, {"Origin": "https://example.org"}):
                    self.assertEqual(self.request("/api/jobs/" + job_id + "/" + route, {}, headers)[0], 403)
        consultar.assert_not_called()
        self.assertIsNone(self.store.detail(job_id)["vuln"])

    def test_vuln_run_needs_the_scope_defined_and_no_capture_running(self):
        audit = self.store.create_audit({"nombre": "Sin alcance", "incluir": ""})
        job = json.loads(self.request("/api/jobs", payload() | {"auditoria": audit["id"]})[1])
        self.assertEqual(self.request("/api/jobs/" + job["id"] + "/cruzar-vulnerabilidades", {})[0], 409)
        other = self.create()
        self.store.jobs[other["id"]]["estado"] = "en_curso"
        self.assertEqual(self.request("/api/jobs/" + other["id"] + "/cruzar-vulnerabilidades", {})[0], 409)
        self.store.jobs[other["id"]]["estado"] = "preparada"

    def test_stopping_a_vuln_run_that_does_not_exist_is_a_conflict(self):
        job = self.create()
        self.assertEqual(self.request("/api/jobs/" + job["id"] + "/detener-vulnerabilidades", {})[0], 409)

    # --- Las vulnerabilidades en las exportaciones, el detalle y la priorización con IA ---

    def crossed_job(self):
        """Un trabajo ya cruzado: 10.10.5.10:22 con una CVE crítica con exploit confirmado, 10.10.6.20:80 limpio y el resto sin datos."""
        job_id = self.vuln_job()
        self.seed_nvd(self.nvd_item("CVE-2026-0001", "openssh", "openbsd", "9.7", "CRITICAL"))
        kev = self.store.root / "vulnerabilidades" / "kev.json"
        kev.parent.mkdir(exist_ok=True)
        kev.write_text(json.dumps({"vulnerabilities": [{"cveID": "CVE-2026-0001"}]}), encoding="utf-8")
        with patch("keres.web.cve.actualizar_base"), patch("keres.web.cve.consultar_online", return_value=None), \
                patch("keres.web.exploits.buscar_github", return_value=[]):
            self.run_vuln(job_id)
        return job_id

    def inventory_csv(self, job_id):
        status, content = self.request("/api/jobs/" + job_id + "/download/inventory-csv")
        self.assertEqual(status, 200)
        return {(r["ip"], r["puerto"]): r for r in csv.DictReader(io.StringIO(content.decode("utf-8-sig")))}

    def test_the_inventory_exports_carry_the_crossed_vulnerabilities_and_keep_no_data_apart_from_clean(self):
        job_id = self.crossed_job()
        rows = self.inventory_csv(job_id)
        ssh = rows[("10.10.5.10", "22")]
        self.assertEqual((ssh["vuln_estado"], ssh["vuln_cves"], ssh["vuln_severidades"], ssh["vuln_exploits"], ssh["vuln_prioridad"]),
                         ("con_vulnerabilidades", "CVE-2026-0001", "CRITICAL", "confirmado", "0"))
        self.assertEqual(rows[("10.10.6.20", "80")]["vuln_estado"], "sin_vulnerabilidades")  # miró y está limpio
        self.assertEqual(rows[("10.10.5.10", "80")]["vuln_estado"], "sin_datos")  # sin CPE: no se pudo mirar
        self.assertEqual(rows[("192.168.1.8", "443")]["vuln_estado"], "")  # fuera de alcance: no se cruzó
        inventario = json.loads(self.request("/api/jobs/" + job_id + "/inventory")[1])
        servicio = next(s for a in inventario["activos"] if a["ip"] == "10.10.5.10" for s in a["servicios"] if s["puerto"] == 22)
        self.assertEqual(([v["cve"] for v in servicio["vulnerabilidades"]], servicio["vuln_estado"], servicio["vuln_prioridad"]),
                         (["CVE-2026-0001"], "con_vulnerabilidades", 0))

    def test_a_host_excluded_after_the_crossing_leaves_the_exports_and_the_detail(self):
        job_id = self.crossed_job()
        self.store.update_audit(self.audit["id"], {"nombre": "Cliente de prueba", "incluir": "10.10.0.0/17", "excluir": "10.10.5.10"})
        row = self.inventory_csv(job_id)[("10.10.5.10", "22")]
        self.assertEqual((row["vuln_estado"], row["vuln_cves"]), ("", ""))
        self.assertNotIn("10.10.5.10", [s["ip"] for s in self.store.detail(job_id)["vulnerabilidades"]])
        self.assertNotIn("CVE-2026-0001", json.dumps(json.loads(self.request("/api/jobs/" + job_id + "/inventory")[1])))

    def test_the_detail_lists_the_services_in_the_deterministic_order_with_their_priority(self):
        job_id = self.crossed_job()
        servicios = self.store.detail(job_id)["vulnerabilidades"]
        self.assertEqual((servicios[0]["ip"], servicios[0]["puerto"], servicios[0]["prioridad"]), ("10.10.5.10", 22, 0))
        self.assertEqual(servicios[0]["vulns"][0]["enlace"], "https://nvd.nist.gov/vuln/detail/CVE-2026-0001")
        claves = [4 if s["prioridad"] is None else s["prioridad"] for s in servicios]  # sin datos cuenta como «nada» al ordenar
        self.assertEqual(claves, sorted(claves))
        self.assertIsNone(next(s for s in servicios if (s["ip"], s["puerto"]) == ("10.10.5.10", 80))["prioridad"])  # sin_datos

    def test_the_capture_index_download_adds_the_vulnerabilities_without_rewriting_the_file(self):
        job_id = self.crossed_job()
        root = self.store.directory(job_id) / "resultado"
        root.mkdir()
        grupos = self.store.jobs[job_id]["grupos"]
        report.write_index(root, {"version": 1, "grupos": grupos})
        antes = (root / "indice.csv").read_bytes()
        status, content = self.request("/api/jobs/" + job_id + "/download/csv")
        self.assertEqual(status, 200)
        filas = {(r["ip"], r["puerto"]): r for r in csv.DictReader(io.StringIO(content.decode("utf-8-sig")))}
        self.assertEqual(filas[("10.10.6.20", "80")]["vuln_estado"], "sin_vulnerabilidades")
        self.assertEqual(filas[("10.10.5.10", "80")]["vuln_estado"], "sin_datos")
        self.assertNotIn(("10.10.5.10", "22"), filas)  # el puerto 22 no es un objetivo web
        self.assertEqual((root / "indice.csv").read_bytes(), antes)  # el archivo del disco no cambia

    def test_a_host_excluded_after_the_crossing_has_its_vuln_columns_blank_in_the_index_but_keeps_its_capture_row(self):
        job_id = self.crossed_job()
        root = self.store.directory(job_id) / "resultado"
        root.mkdir()
        report.write_index(root, {"version": 1, "grupos": self.store.jobs[job_id]["grupos"]})
        antes = (root / "indice.csv").read_bytes()
        columnas = report.COLUMNAS_VULN
        # 10.10.6.20:80 es objetivo web y salió «sin_vulnerabilidades»: antes de excluirlo, la columna tiene valor.
        filas = {(r["ip"], r["puerto"]): r for r in csv.DictReader(io.StringIO(self.request("/api/jobs/" + job_id + "/download/csv")[1].decode("utf-8-sig")))}
        self.assertEqual(filas[("10.10.6.20", "80")]["vuln_estado"], "sin_vulnerabilidades")
        self.store.update_audit(self.audit["id"], {"nombre": "Cliente de prueba", "incluir": "10.10.0.0/17", "excluir": "10.10.6.20"})
        status, content = self.request("/api/jobs/" + job_id + "/download/csv")
        self.assertEqual(status, 200)
        filas = {(r["ip"], r["puerto"]): r for r in csv.DictReader(io.StringIO(content.decode("utf-8-sig")))}
        excluido = filas[("10.10.6.20", "80")]  # su fila de captura sigue, como siempre
        self.assertEqual(excluido["url"], "http://10.10.6.20/")
        self.assertEqual([excluido[c] for c in columnas], [""] * 6)  # pero sin nada del cruce
        self.assertEqual(filas[("10.10.5.10", "80")]["vuln_estado"], "sin_datos")  # el resto no cambia
        self.assertEqual((root / "indice.csv").read_bytes(), antes)  # y no se reescribe el fichero

    def test_the_capture_index_download_without_a_crossing_has_the_columns_empty(self):
        job = self.create()
        root = self.store.directory(job["id"]) / "resultado"
        root.mkdir()
        report.write_index(root, {"version": 1, "grupos": self.store.jobs[job["id"]]["grupos"]})
        content = self.request("/api/jobs/" + job["id"] + "/download/csv")[1]
        filas = list(csv.DictReader(io.StringIO(content.decode("utf-8-sig"))))
        self.assertTrue(filas)
        self.assertEqual({f["vuln_estado"] + f["vuln_cves"] for f in filas}, {""})

    def test_the_ai_prioritisation_gets_the_crossed_vulnerabilities_of_each_service(self):
        job_id = self.crossed_job()
        modelo = model_waiting_at(99, threading.Event())
        self.assertEqual(self.analyse(job_id, modelo)["analisis"]["estado"], "completa")
        con_cve = next(p for p in modelo.calls if '"ip": "10.10.5.10"' in p)
        sin_cve = next(p for p in modelo.calls if '"ip": "10.10.6.20"' in p)
        self.assertIn('{"cve": "CVE-2026-0001", "severidad": "CRITICAL", "exploit": "confirmado"}', con_cve)
        self.assertNotIn("vulnerabilidades", sin_cve)

    def test_the_nvd_update_in_the_background_respects_the_switch_and_the_base_is_updated_once(self):
        with patch("keres.web.cve.actualizar_base") as actualizar:
            thread = self.store.actualizar_nvd_en_segundo_plano()
            thread.join(5)
        self.assertEqual(actualizar.call_count, 1)
        self.assertFalse(actualizar.call_args.args[2])
        self.store.sin_internet = True
        with patch("keres.web.cve.actualizar_base") as actualizar:
            self.assertIsNone(self.store.actualizar_nvd_en_segundo_plano())  # con el interruptor, ni se intenta
        actualizar.assert_not_called()

    def test_the_exploit_sources_are_updated_with_the_nvd_in_the_same_background_thread(self):
        with patch("keres.web.cve.actualizar_base"):
            self.store.actualizar_nvd_en_segundo_plano().join(5)
        self.fuentes.assert_called_once()
        self.assertEqual(self.fuentes.call_args.args[0], Path(self.temp.name) / "vulnerabilidades")
        self.assertFalse(self.fuentes.call_args.args[1])
        self.fuentes.reset_mock()
        self.store.sin_internet = True
        self.store.actualizar_nvd()  # con el interruptor se pasa tal cual: actualizar_fuentes es el no-op
        self.assertTrue(self.fuentes.call_args.args[1])

    def test_a_failing_exploit_source_update_does_not_break_the_nvd_update_or_the_run(self):
        self.fuentes.side_effect = RuntimeError("fallo inesperado")
        with patch("keres.web.cve.actualizar_base") as actualizar:
            self.store.actualizar_nvd()
        self.assertEqual(actualizar.call_count, 1)

    def test_every_vuln_run_refreshes_the_exploit_sources_before_reading_them(self):
        job_id = self.vuln_job()
        with patch("keres.web.cve.actualizar_base"), patch("keres.web.cve.consultar_online", return_value=[]), \
                patch("keres.web.exploits.buscar_github", return_value=[]):
            self.assertEqual(self.request("/api/jobs/" + job_id + "/cruzar-vulnerabilidades", {})[0], 202)
            self.until(lambda: (self.store.detail(job_id)["vuln"] or {}).get("estado") not in (None, "en_cola", "en_curso", "deteniendo"))
        self.fuentes.assert_called()


class PortTests(unittest.TestCase):
    def test_second_portal_cannot_share_the_port(self):
        with tempfile.TemporaryDirectory() as first_data, tempfile.TemporaryDirectory() as second_data:
            store = PortalStore(first_data)
            server = PortalServer(("127.0.0.1", 0), store)
            try:
                args = argparse.Namespace(datos=second_data, gowitness="indicado", chrome=None, nmap=None,
                                          puerto=server.server_address[1], abrir=False,
                                          modelo=web.modelo.DEFAULT_MODEL, ollama=None, ia_url=web.modelo.IA_URL, arrancar_ollama=False,
                                          dns_dominio="example.com", catalogo=None, sin_internet=False)
                with self.assertRaisesRegex(ValueError, "ya está en uso"):
                    web.serve_portal(args)
            finally:
                server.server_close()
                store.close()
            # El portal que no pudo arrancar liberó su carpeta de datos.
            PortalStore(second_data).close()


class ModelOptionTests(unittest.TestCase):
    def test_a_cloud_model_in_the_environment_is_refused(self):
        errors = io.StringIO()
        with patch.dict(os.environ, {"KERES_MODELO": "gpt-oss:120b-cloud"}), redirect_stderr(errors), \
                self.assertRaises(SystemExit):
            cli.build_parser().parse_args(["web"])
        self.assertIn("nube", errors.getvalue())

    def test_the_model_server_must_be_on_this_machine(self):
        errors = io.StringIO()
        with redirect_stderr(errors), self.assertRaises(SystemExit):
            cli.build_parser().parse_args(["web", "--ollama", "http://10.0.0.5:11434"])
        self.assertIn("este equipo", errors.getvalue())

    def test_a_cloud_model_is_refused_at_startup(self):
        errors = io.StringIO()
        with redirect_stderr(errors), self.assertRaises(SystemExit):
            cli.build_parser().parse_args(["web", "--modelo", "gpt-oss:120b-cloud"])
        self.assertIn("nube", errors.getvalue())

    def test_the_one_click_launcher_starts_ollama_and_the_command_does_not_by_default(self):
        self.assertFalse(cli.build_parser().parse_args(["web"]).arrancar_ollama)
        self.assertIn(b"--arrancar-ollama", (ROOT / "iniciar_portal.cmd").read_bytes())

    def test_the_portal_starts_ollama_only_when_asked(self):
        class Stop(Exception):
            pass

        for flags, calls in (([], 0), (["--arrancar-ollama"], 1)):
            args = cli.build_parser().parse_args(["web", "--datos", "datos", *flags])
            with self.subTest(flags=flags), patch("keres.web.ensure_gowitness"), \
                    patch("keres.web.PortalStore", side_effect=Stop), redirect_stdout(io.StringIO()) as output, \
                    patch("keres.web.modelo.ensure_running", return_value=(True, "Ollama arrancado.")) as ensure:
                with self.assertRaises(Stop):
                    web.serve_portal(args)
            self.assertEqual(ensure.call_count, calls)
            self.assertEqual("Ollama arrancado." in output.getvalue(), bool(calls))

    def test_the_chosen_model_reaches_the_portal(self):
        args = cli.build_parser().parse_args(["web", "--datos", "datos", "--modelo", "qwen2.5:7b",
                                              "--ollama", "http://127.0.0.1:9999"])

        class Stop(Exception):
            pass

        with patch("keres.web.ensure_gowitness"), patch("keres.web.PortalStore", side_effect=Stop) as store:
            with self.assertRaises(Stop):
                web.serve_portal(args)
        self.assertEqual((store.call_args.kwargs["model"], store.call_args.kwargs["ia_url"]),
                         ("qwen2.5:7b", "http://127.0.0.1:9999/v1"))

    def test_the_ai_server_option_and_the_ollama_alias(self):
        parse = cli.build_parser().parse_args
        self.assertEqual((parse(["web"]).ia_url, parse(["web"]).ollama), (web.modelo.IA_URL, None))
        self.assertEqual(parse(["web", "--ia-url", "https://openrouter.ai/api/v1"]).ia_url, "https://openrouter.ai/api/v1")
        for flags in (["--ia-url", "https://usuario:clave@example.com/v1"], ["--ia-url", "http://10.0.0.5:8080/v1"]):
            with self.subTest(flags=flags), redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                parse(["web", *flags])

    def test_the_url_reaches_the_portal_and_the_ollama_alias_wins(self):
        class Stop(Exception):
            pass

        for flags, expected in ((["--ia-url", "http://127.0.0.1:8080/v1"], "http://127.0.0.1:8080/v1"),
                                (["--ollama", "http://127.0.0.1:9999/v1"], "http://127.0.0.1:9999/v1"),  # sin /v1/v1
                                (["--ia-url", "http://127.0.0.1:8080/v1", "--ollama", "http://127.0.0.1:9999"],
                                 "http://127.0.0.1:9999/v1")):
            args = cli.build_parser().parse_args(["web", "--datos", "datos", *flags])
            with self.subTest(flags=flags), patch("keres.web.ensure_gowitness"), \
                    patch("keres.web.PortalStore", side_effect=Stop) as store:
                with self.assertRaises(Stop):
                    web.serve_portal(args)
            self.assertEqual(store.call_args.kwargs["ia_url"], expected)

    def test_an_external_ai_server_is_refused_at_startup_with_sin_internet(self):
        for flags, env in ((["--sin-internet"], {}), ([], {"KERES_SIN_INTERNET": "1"})):
            args = cli.build_parser().parse_args(["web", "--datos", "datos", "--ia-url", "https://openrouter.ai/api/v1", *flags])
            with self.subTest(flags=flags, env=env), patch.dict(os.environ, env), patch("keres.web.ensure_gowitness"), \
                    patch("keres.web.PortalStore") as store:
                with self.assertRaisesRegex(ValueError, "sin-internet"):
                    web.serve_portal(args)
            store.assert_not_called()

    def test_ollama_is_only_started_when_the_url_is_ollamas(self):
        class Stop(Exception):
            pass

        for flags, expected in ((["--arrancar-ollama"], "http://127.0.0.1:11434"),
                                (["--arrancar-ollama", "--ollama", "http://127.0.0.1:11500"], "http://127.0.0.1:11500"),
                                (["--arrancar-ollama", "--ia-url", "http://127.0.0.1:8080/v1"], None),  # un llama-server
                                (["--arrancar-ollama", "--ia-url", "https://openrouter.ai/api/v1"], None)):
            args = cli.build_parser().parse_args(["web", "--datos", "datos", *flags])
            with self.subTest(flags=flags), patch("keres.web.ensure_gowitness"), \
                    patch("keres.web.PortalStore", side_effect=Stop), redirect_stdout(io.StringIO()), \
                    patch("keres.web.modelo.ensure_running", return_value=(False, "")) as ensure:
                with self.assertRaises(Stop):
                    web.serve_portal(args)
            if expected:
                ensure.assert_called_once_with(expected)
            else:
                ensure.assert_not_called()


class SinInternetTests(unittest.TestCase):
    """Interruptor global de salidas a internet: flag > variable de entorno > False."""

    def store(self, env=None, **kwargs):
        with tempfile.TemporaryDirectory() as temporary, patch.dict(os.environ):
            os.environ.pop("KERES_SIN_INTERNET", None)  # el equipo que pasa los tests puede tenerla puesta
            os.environ.update(env or {})
            store = PortalStore(temporary, **kwargs)
            try:
                return store.sin_internet
            finally:
                store.close()

    def test_by_default_the_portal_may_go_out(self):
        self.assertIs(self.store(), False)

    def test_the_environment_turns_it_on(self):
        for value in ("1", "true", "TRUE", "sí", "Si", " 1 "):
            with self.subTest(value=value):
                self.assertIs(self.store({"KERES_SIN_INTERNET": value}), True)

    def test_empty_or_zero_in_the_environment_stays_off(self):
        for value in ("", "0", "no", "false", "OFF", " 0 "):
            with self.subTest(value=value):
                self.assertIs(self.store({"KERES_SIN_INTERNET": value}), False)

    def test_any_other_value_in_the_environment_turns_it_on(self):
        # Quien la pone es porque no quiere salidas: un valor que no se reconoce falla en cerrado, no en abierto.
        for value in ("yes", "on", "y", "verdadero", "2"):
            with self.subTest(value=value):
                self.assertIs(self.store({"KERES_SIN_INTERNET": value}), True)

    def test_the_flag_wins_over_the_environment(self):
        self.assertIs(self.store(sin_internet=True), True)
        self.assertIs(self.store({"KERES_SIN_INTERNET": "0"}, sin_internet=True), True)

    def test_the_web_command_has_the_flag_and_passes_it_to_the_portal(self):
        self.assertFalse(cli.build_parser().parse_args(["web"]).sin_internet)
        args = cli.build_parser().parse_args(["web", "--datos", "datos", "--sin-internet"])
        self.assertTrue(args.sin_internet)

        class Stop(Exception):
            pass

        # serve_portal resuelve el interruptor una vez (flag, si no la variable) y se lo pasa ya resuelto al portal.
        sin_variable = {k: v for k, v in os.environ.items() if k != "KERES_SIN_INTERNET"}
        for flags, esperado in (([], False), (["--sin-internet"], True)):
            args = cli.build_parser().parse_args(["web", "--datos", "datos", *flags])
            with self.subTest(flags=flags), patch("keres.web.ensure_gowitness"), \
                    patch.dict(os.environ, sin_variable, clear=True), \
                    patch("keres.web.PortalStore", side_effect=Stop) as store:
                with self.assertRaises(Stop):
                    web.serve_portal(args)
            self.assertEqual(store.call_args.kwargs["sin_internet"], esperado)


    def test_the_portal_updates_the_nvd_base_in_the_background_only_once_it_is_listening(self):
        args = cli.build_parser().parse_args(["web", "--datos", "datos"])
        with patch("keres.web.ensure_gowitness"), patch("keres.web.PortalStore") as store, \
                patch("keres.web.PortalServer", side_effect=OSError("no se pudo enlazar")), self.assertRaises(OSError):
            web.serve_portal(args)
        store.return_value.actualizar_nvd_en_segundo_plano.assert_not_called()  # sin puerto, no descarga nada
        server = MagicMock()
        server.server_address = ("127.0.0.1", 1234)
        server.serve_forever.side_effect = KeyboardInterrupt
        with patch("keres.web.ensure_gowitness"), patch("keres.web.PortalStore") as store, \
                patch("keres.web.PortalServer", return_value=server), redirect_stdout(io.StringIO()):
            web.serve_portal(args)
        store.return_value.actualizar_nvd_en_segundo_plano.assert_called_once_with()

    def test_without_arguments_the_command_starts_the_portal_and_opens_it(self):
        with patch("keres.web.serve_portal", return_value=0) as serve:
            self.assertEqual(cli.main([]), 0)
        args = serve.call_args.args[0]
        self.assertEqual((args.command, args.abrir, args.arrancar_ollama), ("web", True, True))

    def test_in_wsl_the_portal_opens_in_the_windows_browser_without_a_shell(self):
        url = "http://127.0.0.1:8787"
        with tempfile.TemporaryDirectory() as temporary:
            explorador = Path(temporary) / "explorer.exe"
            explorador.touch()
            with patch("keres.web.platform.uname", return_value=MagicMock(release="6.6.87.2-microsoft-standard-WSL2")), \
                    patch("keres.web.EXPLORADOR_WSL", explorador), patch("keres.web.subprocess.run") as run, \
                    patch("keres.web.webbrowser.open") as navegador:
                web.abrir_navegador(url)
            self.assertEqual(run.call_args.args[0], [str(explorador), url])
            self.assertFalse(run.call_args.kwargs.get("shell"))
            navegador.assert_not_called()
            # Fuera de WSL, el navegador del propio sistema.
            with patch("keres.web.platform.uname", return_value=MagicMock(release="6.12.0-kali-amd64")), \
                    patch("keres.web.EXPLORADOR_WSL", explorador), patch("keres.web.subprocess.run") as run, \
                    patch("keres.web.webbrowser.open") as navegador:
                web.abrir_navegador(url)
            run.assert_not_called()
            navegador.assert_called_once_with(url)


class StopTests(unittest.TestCase):
    def test_cooperative_stop_leaves_pending_targets(self):
        with tempfile.TemporaryDirectory() as temporary:
            marker = Path(temporary) / "stop"
            output = Path(temporary) / "result"
            def scan(binary, directory, urls, opts):
                fake_database(directory, urls)
                marker.touch()
            from contextlib import redirect_stdout
            import io
            with patch("keres.cli.gowitness.find_gowitness", return_value="fake"), patch("keres.cli.gowitness.find_chrome", return_value="fake"), patch("keres.cli.gowitness.scan_subnet", side_effect=scan), redirect_stdout(io.StringIO()):
                result = cli.main(["capturar", str(ROOT / "ejemplos/escaneo.xml"), "-o", str(output), "--stop-file", str(marker)])
            self.assertEqual(result, 130)
            manifest = report.load_manifest(output)
            self.assertEqual(manifest["estado"], "interrumpida")
            self.assertEqual(manifest["grupos"][0]["capturas"], 2)
            self.assertEqual(manifest["grupos"][1]["estado"], "pendiente")


from keres import escaneo, parser
from tests.test_escaneo import nmap_falso


class PortalEscaneoTests(unittest.TestCase):
    def setUp(self):
        parche = patch("keres.web.exploits.actualizar_fuentes")
        parche.start()
        self.addCleanup(parche.stop)
        # ignore_cleanup_errors: en Windows el Nmap falso que se mata al relanzar un trozo deja su proceso
        # nieto huérfano un instante, aún con nmap.err abierto; no debe tumbar el borrado del temporal.
        self.temp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(self.temp.cleanup)
        base = Path(self.temp.name)
        binarios = base / "bin"
        binarios.mkdir()
        self.nmap = nmap_falso(binarios)
        self.store = PortalStore(base / "datos", nmap=self.nmap)
        self.addCleanup(self.store.close)
        self.audit = self.store.create_audit({"nombre": "Cliente", "incluir": "10.0.0.0/24"})

    def run_scan(self, **cambios):
        datos = {"rangos": ["10.0.0.0/30"], "presets": ["rapido"], "capturar": False}
        datos.update(cambios)
        return self.store.scan(self.audit["id"], datos)["id"]

    def wait_scan(self, scan_id, timeout=20):
        limite = time.monotonic() + timeout
        estado = None
        while time.monotonic() < limite:
            with closing(self.store.database()) as con:
                estado = auditoria.scan_status(con, scan_id)
            if estado and estado["estado"] not in web.ACTIVE:
                return estado
            time.sleep(0.05)
        self.fail(f"el escaneo no terminó: {estado}")

    def objetivos(self, scan_id):
        return list(self.store.directory(scan_id).glob("**/objetivos.txt"))

    def observados(self, import_id):
        with closing(self.store.database()) as con:
            return [h.ip for h in auditoria.observed_hosts(con, import_id)]

    def test_importacion_fallida_no_deja_huerfana_ni_enlace(self):
        # Si la importación falla tras registrarse en la base, se deshace entera y el escaneo queda
        # sin enlazar (reimportable al reabrir), no una importación a medias en el historial.
        scan_id = self.run_scan()
        with patch("keres.web.write_scope_files", side_effect=OSError("disco lleno")), \
                redirect_stderr(io.StringIO()):
            self.wait_scan(scan_id)
        with closing(self.store.database()) as con:
            tipos = [r[0] for r in con.execute("SELECT tipo FROM ejecucion").fetchall()]
            enlace = auditoria.scan_status(con, scan_id)["importacion"]
        self.assertNotIn("importacion", tipos)
        self.assertIsNone(enlace)

    def test_scan_con_nombre_lo_lleva_al_listado_y_a_su_importacion(self):
        scan_id = self.run_scan(nombre="  Red de servidores  ")
        estado = self.wait_scan(scan_id)
        fila = next(s for s in self.store.scans(self.audit["id"])["escaneos"] if s["id"] == scan_id)
        self.assertEqual(fila["nombre"], "Red de servidores")
        self.assertEqual(self.store.detail(estado["importacion"])["nombre"], "Red de servidores")

    def test_scan_sin_nombre_usa_el_de_siempre_y_rechaza_uno_invalido(self):
        scan_id = self.run_scan(nombre="   ")
        self.wait_scan(scan_id)
        fila = next(s for s in self.store.scans(self.audit["id"])["escaneos"] if s["id"] == scan_id)
        self.assertTrue(fila["nombre"].startswith("Escaneo Nmap · "))
        for malo in (7, "x" * 121):
            with self.subTest(nombre=malo), self.assertRaises(ValueError):
                self.run_scan(nombre=malo)

    def test_scan_se_descarga_el_xml_que_se_importo(self):
        scan_id = self.run_scan(nombre="Red de servidores")
        estado = self.wait_scan(scan_id)
        datos, nombre, tipo = self.store.scan_xml(scan_id)
        entradas = sorted((self.store.directory(estado["importacion"]) / "entradas").glob("nmap-*.txt"))
        self.assertEqual(len(entradas), 1)
        self.assertEqual((datos, nombre, tipo), (entradas[0].read_bytes(), "Red-de-servidores.xml", "application/xml"))
        self.assertIn(b"<nmaprun", datos)

    def test_scan_de_varios_trozos_se_descarga_en_zip(self):
        scan_id = self.run_scan(rangos=["10.0.0.0/30"], presets=["rapido", "vpn"])
        self.wait_scan(scan_id)
        datos, nombre, tipo = self.store.scan_xml(scan_id)
        self.assertTrue(nombre.endswith(".zip"))
        self.assertEqual(tipo, "application/zip")
        with zipfile.ZipFile(io.BytesIO(datos)) as paquete:
            self.assertEqual(paquete.namelist(), ["nmap-00.xml", "nmap-01.xml"])

    def test_scan_sin_importacion_no_tiene_xml(self):
        with self.assertRaises(FileNotFoundError):
            self.store.scan_xml("0" * 32)

    def test_scan_lleva_sus_opciones_de_captura_a_la_importacion(self):
        captura = {"hilos": 3, "timeout": 30, "delay": 2, "formato": "png", "puertos": "8080=http", "por_servicio": False,
                   "pagina_completa": True, "driver": "gorod", "reintentar": False, "barra_url": False}
        estado = self.wait_scan(self.run_scan(captura=captura))
        self.assertEqual(self.store.detail(estado["importacion"])["opciones"], web.options_from(captura))

    def test_scan_sin_opciones_de_captura_usa_las_de_siempre_y_rechaza_unas_invalidas(self):
        estado = self.wait_scan(self.run_scan())
        self.assertEqual(self.store.detail(estado["importacion"])["opciones"], web.options_from({}))
        for malas in ({"driver": "firefox"}, {"hilos": 99}, "texto"):
            with self.subTest(captura=malas), self.assertRaises(ValueError):
                self.run_scan(captura=malas)

    def test_scan_sin_incluir_no_lanza(self):
        vacia = self.store.create_audit({"nombre": "Vacía", "incluir": ""})
        with self.assertRaises(web.Conflict):
            self.store.scan(vacia["id"], {"rangos": [], "presets": ["rapido"], "capturar": False})

    def test_scan_solo_ipv6_no_lanza(self):
        v6 = self.store.create_audit({"nombre": "IPv6", "incluir": "2001:db8::/64"})
        with self.assertRaises(web.Conflict):
            self.store.scan(v6["id"], {"rangos": [], "presets": ["rapido"], "capturar": False})

    def test_scan_rechaza_mas_de_65536_direcciones(self):
        grande = self.store.create_audit({"nombre": "Grande", "incluir": "10.0.0.0/8"})
        with self.assertRaises(ValueError) as ctx:
            self.store.scan(grande["id"], {"rangos": ["10.0.0.0/15"], "presets": ["rapido"], "capturar": False})
        self.assertNotIsInstance(ctx.exception, web.Conflict)
        self.assertIn("65.536", str(ctx.exception))

    def test_scan_parada_del_usuario_importa_lo_terminado(self):
        llamadas = []
        real = escaneo.escanear_trozo

        def lento_el_segundo(*args, **kwargs):
            llamadas.append(args[1])
            if len(llamadas) == 2:
                os.environ["FAKE_NMAP_ESPERA"] = "20"  # el primer trozo ya terminó; el segundo se atasca
            return real(*args, **kwargs)

        with patch.dict(os.environ, {"FAKE_NMAP_ESPERA": "0"}), \
                patch.object(escaneo, "escanear_trozo", side_effect=lento_el_segundo):
            scan_id = self.run_scan(rangos=["10.0.0.0/30"], presets=["rapido", "vpn"])
            limite = time.monotonic() + 10
            while not list(self.store.directory(scan_id).glob("vpn-*/objetivos.txt")) \
                    and time.monotonic() < limite:
                time.sleep(0.02)
            self.assertTrue(list(self.store.directory(scan_id).glob("vpn-*/objetivos.txt")),
                            "el segundo trozo no llegó a arrancar")
            self.store.stop_scan(scan_id)
            estado = self.wait_scan(scan_id)
        self.assertEqual(estado["estado"], "parcial", estado)
        self.assertTrue(estado["importacion"])
        self.assertIn("10.0.0.1", self.observados(estado["importacion"]))
        self.assertFalse(list(self.store.directory(scan_id).glob("vpn-*/salida.xml")))

    def test_scan_parada_del_usuario_sin_nada_terminado_se_cancela(self):
        with patch.dict(os.environ, {"FAKE_NMAP_ESPERA": "20"}):
            scan_id = self.run_scan(rangos=["10.0.0.0/30"])
            limite = time.monotonic() + 10
            while not self.objetivos(scan_id) and time.monotonic() < limite:
                time.sleep(0.02)
            self.assertTrue(self.objetivos(scan_id), "el trozo no llegó a arrancar")
            self.store.stop_scan(scan_id)
            estado = self.wait_scan(scan_id)
        self.assertEqual(estado["estado"], "cancelada", estado)
        self.assertFalse(estado["importacion"])

    def test_scan_no_pasa_excluidas_a_nmap(self):
        self.store.update_audit(self.audit["id"],
                                {"nombre": "Cliente", "incluir": "10.0.0.0/24", "excluir": "10.0.0.5"})
        scan_id = self.run_scan(rangos=["10.0.0.0/24"])
        estado = self.wait_scan(scan_id)
        ficheros = self.objetivos(scan_id)
        self.assertTrue(ficheros)
        for fichero in ficheros:
            self.assertNotIn("10.0.0.5", fichero.read_text().split())
        self.assertTrue(estado["importacion"])
        self.assertNotIn("10.0.0.5", self.observados(estado["importacion"]))

    def test_scan_exclusion_a_mitad_relanza_el_trozo(self):
        with patch.dict(os.environ, {"FAKE_NMAP_ESPERA": "4"}):
            scan_id = self.run_scan(rangos=["10.0.0.0/30"])
            # Espera a que el trozo arranque: escanear_trozo escribe objetivos.txt antes de lanzar Nmap.
            limite = time.monotonic() + 10
            while not self.objetivos(scan_id) and time.monotonic() < limite:
                time.sleep(0.02)
            self.assertTrue(self.objetivos(scan_id), "el trozo no llegó a arrancar")
            # A mitad del escaneo se excluye una IP del trozo; el relanzamiento ya no espera.
            os.environ["FAKE_NMAP_ESPERA"] = "0"
            self.store.update_audit(self.audit["id"],
                                    {"nombre": "Cliente", "incluir": "10.0.0.0/24", "excluir": "10.0.0.1"})
            estado = self.wait_scan(scan_id)
        registro = json.loads((self.store.directory(scan_id) / "escaneo.json").read_text(encoding="utf-8"))
        self.assertTrue(any(t["relanzado"] for t in registro["trozos"]), registro)
        ultima = max(self.objetivos(scan_id), key=lambda p: p.stat().st_mtime)
        self.assertNotIn("10.0.0.1", ultima.read_text().split())
        self.assertTrue(estado["importacion"])
        self.assertNotIn("10.0.0.1", self.observados(estado["importacion"]))

    def test_scan_varios_presets_una_sola_importacion(self):
        scan_id = self.run_scan(rangos=["10.0.0.0/30"], presets=["rapido", "vpn"])
        estado = self.wait_scan(scan_id)
        self.assertTrue(estado["importacion"])
        xmls = list(self.store.directory(scan_id).glob("**/salida.xml"))
        self.assertEqual(len(xmls), 2)
        with closing(self.store.database()) as con:
            importaciones = con.execute("SELECT COUNT(*) FROM ejecucion WHERE tipo = 'importacion'").fetchone()[0]
        self.assertEqual(importaciones, 1)

    def test_scan_capturar_al_terminar_encola_captura(self):
        with patch.object(web.PortalStore, "start", autospec=True) as start:
            scan_id = self.run_scan(rangos=["10.0.0.0/30"], capturar=True)
            estado = self.wait_scan(scan_id)
        start.assert_called_once()
        self.assertEqual(start.call_args.args[1], estado["importacion"])

    def _procesos_nmap(self):
        """Envuelve Popen de escaneo para guardar los procesos que lanza."""
        procesos = []
        real = escaneo.subprocess.Popen

        def lanzar(*args, **kwargs):
            proc = real(*args, **kwargs)
            if "-iL" in args[0]:  # solo los escaneos, no la consulta de versión
                procesos.append(proc)
            return proc

        return procesos, patch.object(escaneo.subprocess, "Popen", side_effect=lanzar)

    def _esperar_trozo(self, scan_id, procesos):
        limite = time.monotonic() + 10
        while not (self.objetivos(scan_id) and procesos) and time.monotonic() < limite:
            time.sleep(0.02)
        self.assertTrue(self.objetivos(scan_id) and procesos, "el trozo no llegó a arrancar")

    def _estado_en_base(self, scan_id):
        with closing(self.store.database()) as con:
            return auditoria.scan_status(con, scan_id)

    def test_cerrar_con_escaneo_mata_nmap_y_deja_interrumpida(self):
        procesos, parche = self._procesos_nmap()
        with patch.dict(os.environ, {"FAKE_NMAP_ESPERA": "20"}), parche:
            scan_id = self.run_scan(rangos=["10.0.0.0/30"])
            self._esperar_trozo(scan_id, procesos)
            self.assertEqual(len(procesos), 1)
            self.assertIsNone(procesos[0].poll())
            self.store.close()
        self.assertIsNotNone(procesos[0].poll(), "Nmap sobrevivió al cierre del portal")
        estado = self._estado_en_base(scan_id)
        self.assertEqual(estado["estado"], "interrumpida", estado)

    def test_cerrar_no_arranca_los_escaneos_en_cola(self):
        procesos, parche = self._procesos_nmap()
        with patch.dict(os.environ, {"FAKE_NMAP_ESPERA": "20"}), parche:
            primero = self.run_scan(rangos=["10.0.0.0/30"])
            self._esperar_trozo(primero, procesos)
            segundo = self.run_scan(rangos=["10.0.0.4/30"])
            self.store.close()
        self.assertEqual(len(procesos), 1, "se lanzó Nmap para un escaneo que seguía en cola")
        self.assertFalse(self.objetivos(segundo))
        self.assertEqual(self._estado_en_base(segundo)["estado"], "interrumpida")

    def _escaneo_con_trozo(self, contenido=None):
        """Cierra el portal y deja en la base un escaneo en curso (portal caído) con un XML en su carpeta."""
        origen = self.run_scan(rangos=["10.0.0.0/30"])
        self.wait_scan(origen)
        xml = (self.store.directory(origen) / "rapido-000" / "salida.xml").read_text(encoding="utf-8")
        raiz = self.store.root
        self.store.close()
        with closing(self.store.database()) as con:
            scan_id = auditoria.start_scan(con, self.audit["id"],
                                           {"rangos": ["10.0.0.0/30"], "presets": ["rapido"], "capturar": False})
            auditoria.begin_scan(con, scan_id)
        carpeta = raiz / scan_id / "rapido-000"
        carpeta.mkdir(parents=True)
        (carpeta / "salida.xml").write_text(xml if contenido is None else contenido, encoding="utf-8")
        return raiz, scan_id

    def test_reabrir_importa_trozos_terminados(self):
        raiz, scan_id = self._escaneo_con_trozo()
        self.store = PortalStore(raiz, nmap=self.nmap)
        estado = self._estado_en_base(scan_id)
        self.assertEqual(estado["estado"], "parcial", estado)
        self.assertTrue(estado["importacion"])
        self.assertIn("10.0.0.1", self.observados(estado["importacion"]))
        self.assertIn(estado["importacion"], self.store.jobs)

    def test_reabrir_sin_trozos_terminados_queda_interrumpida(self):
        raiz, scan_id = self._escaneo_con_trozo(contenido='<?xml version="1.0"?><nmaprun><host>')
        self.store = PortalStore(raiz, nmap=self.nmap)
        estado = self._estado_en_base(scan_id)
        self.assertEqual(estado["estado"], "interrumpida", estado)
        self.assertFalse(estado["importacion"])

    # --- Lista de escaneos de la ficha, progreso y resumen previo (tarea 9) ---

    def test_escaneos_de_la_ficha_lista_el_terminado(self):
        scan_id = self.run_scan(rangos=["10.0.0.0/30"])
        estado = self.wait_scan(scan_id)
        datos = self.store.scans(self.audit["id"])
        self.assertTrue(datos["nmap"]["ok"], datos["nmap"])
        self.assertEqual([e["id"] for e in datos["escaneos"]], [scan_id])
        fila = datos["escaneos"][0]
        self.assertEqual((fila["estado"], fila["presets"], fila["rangos"]), ("completa", ["rapido"], ["10.0.0.0/30"]))
        self.assertEqual(fila["importacion"], estado["importacion"])
        self.assertNotIn("progreso", fila)

    def test_escaneos_solo_de_su_ficha(self):
        scan_id = self.run_scan(rangos=["10.0.0.0/30"])
        self.wait_scan(scan_id)
        otra = self.store.create_audit({"nombre": "Otra", "incluir": "10.9.0.0/24"})
        self.assertEqual(self.store.scans(otra["id"])["escaneos"], [])

    def test_escaneos_ficha_inexistente(self):
        with self.assertRaises(ValueError):
            self.store.scans("0" * 32)

    def test_escaneos_progreso_solo_si_esta_activo(self):
        with closing(self.store.database()) as con:
            scan_id = auditoria.start_scan(con, self.audit["id"],
                                           {"rangos": ["10.0.0.0/30"], "presets": ["rapido"], "capturar": False})
            auditoria.begin_scan(con, scan_id)
        self.store.scan_progress[scan_id] = {"preset": "Rápido", "trozo": 1, "total": 3}
        fila = self.store.scans(self.audit["id"])["escaneos"][0]
        self.assertEqual(fila["estado"], "en_curso")
        self.assertEqual(fila["progreso"], {"preset": "Rápido", "trozo": 1, "total": 3})
        with closing(self.store.database()) as con:
            auditoria.stop_scan(con, scan_id)
        self.assertEqual(self.store.scans(self.audit["id"])["escaneos"][0]["estado"], "deteniendo")

    def test_escaneos_interrumpida_lleva_su_error(self):
        with closing(self.store.database()) as con:
            scan_id = auditoria.start_scan(con, self.audit["id"],
                                           {"rangos": ["10.0.0.0/30"], "presets": ["rapido"], "capturar": False})
            auditoria.interrupt_scan(con, scan_id, "El portal se cerró antes de empezar el escaneo.")
        fila = self.store.scans(self.audit["id"])["escaneos"][0]
        self.assertEqual((fila["estado"], fila["error"]), ("interrumpida", "El portal se cerró antes de empezar el escaneo."))

    def test_escaneos_sin_nmap_avisa(self):
        sin = PortalStore(Path(self.temp.name) / "otro", nmap=str(Path(self.temp.name) / "no-existe"))
        self.addCleanup(sin.close)
        audit = sin.create_audit({"nombre": "X", "incluir": "10.0.0.0/24"})
        nmap = sin.scans(audit["id"])["nmap"]
        self.assertFalse(nmap["ok"])
        self.assertTrue(nmap["error"])

    def test_scan_publica_el_progreso_por_preset_y_trozo(self):
        vistas = []
        real = escaneo.escanear_trozo
        store = self.store

        def mirar(*args, **kwargs):
            vistas.append(dict(next(iter(store.scan_progress.values()))))
            return real(*args, **kwargs)

        with patch.object(escaneo, "escanear_trozo", side_effect=mirar):
            scan_id = self.run_scan(rangos=["10.0.0.0/30"], presets=["rapido", "vpn"])
            self.wait_scan(scan_id)
        self.assertEqual(vistas, [{"preset": "Rápido", "trozo": 1, "total": 2},
                                  {"preset": "Red difícil / VPN", "trozo": 2, "total": 2}])
        self.assertNotIn(scan_id, self.store.scan_progress)

    def test_resumen_cuenta_solo_lo_que_esta_en_alcance(self):
        audit = self.store.create_audit({"nombre": "Con exclusión", "incluir": "10.1.0.0/24", "excluir": "10.1.0.0/25"})
        resumen = self.store.scan_summary(audit["id"], ["10.1.0.0/24"], ["rapido"])
        self.assertEqual((resumen["ips"], resumen["trozos"]), (128, 1))
        self.assertIsInstance(resumen["estimacion"], str)
        self.assertEqual(resumen["aviso"], "")

    def test_resumen_avisa_de_vpn_o_completo_con_muchas_ip(self):
        audit = self.store.create_audit({"nombre": "Grande", "incluir": "10.2.0.0/21"})
        for preset in ("vpn", "completo"):
            self.assertTrue(self.store.scan_summary(audit["id"], [], [preset])["aviso"], preset)
        self.assertEqual(self.store.scan_summary(audit["id"], [], ["rapido"])["aviso"], "")
        pequena = self.store.create_audit({"nombre": "Pequeña", "incluir": "10.3.0.0/24"})
        self.assertEqual(self.store.scan_summary(pequena["id"], [], ["vpn"])["aviso"], "")

    def test_resumen_rechaza_rangos_fuera_de_la_ficha_y_presets_raros(self):
        with self.assertRaises(ValueError):
            self.store.scan_summary(self.audit["id"], ["192.168.0.0/24"], ["rapido"])
        with self.assertRaises(ValueError):
            self.store.scan_summary(self.audit["id"], [], ["inexistente"])


class RutasEscaneoTests(unittest.TestCase):
    def setUp(self):
        parche = patch("keres.web.exploits.actualizar_fuentes")
        parche.start()
        self.addCleanup(parche.stop)
        self.temp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(self.temp.cleanup)
        self.store = PortalStore(self.temp.name)
        self.addCleanup(self.store.close)
        self.server = PortalServer(("127.0.0.1", 0), self.store)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self.thread.join)
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.url = "http://127.0.0.1:" + str(self.server.server_address[1])
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        self.audit = self.store.create_audit({"nombre": "Cliente", "incluir": "10.0.0.0/24"})["id"]

    def request(self, route, data=None, headers=None):
        values = {"Content-Type": "application/json", "X-Keres-Token": self.store.token}
        values.update(headers or {})
        request = urllib.request.Request(self.url + route, data=json.dumps(data).encode() if data is not None else None,
                                         headers=values)
        try:
            response = self.opener.open(request, timeout=5)
        except urllib.error.HTTPError as exc:
            response = exc
        with response:
            return response.status, json.loads(response.read())

    def test_el_icono_de_la_pestana_es_cuadrado(self):
        import struct
        with self.opener.open(self.url + "/favicon.png", timeout=5) as respuesta:
            datos = respuesta.read()
        self.assertEqual(respuesta.status, 200)
        ancho, alto = struct.unpack(">II", datos[16:24])  # cabecera IHDR del PNG
        self.assertEqual(ancho, alto)

    def test_bootstrap_trae_la_version_para_el_panel(self):
        import keres
        estado, cuerpo = self.request("/api/bootstrap")
        self.assertEqual(estado, 200)
        self.assertEqual(cuerpo["version"], keres.__version__)

    def test_escanear_llama_a_scan_con_la_carga(self):
        carga = {"rangos": ["10.0.0.0/24"], "presets": ["rapido"], "capturar": False}
        with patch.object(PortalStore, "scan", autospec=True, return_value={"id": "abc"}) as scan:
            estado, cuerpo = self.request(f"/api/audits/{self.audit}/escanear", carga)
        self.assertEqual((estado, cuerpo), (202, {"id": "abc"}))
        scan.assert_called_once_with(self.store, self.audit, carga)

    def test_detener_llama_a_stop_scan(self):
        scan_id = "a" * 32
        with patch.object(PortalStore, "stop_scan", autospec=True, return_value={"id": scan_id}) as stop:
            estado, _ = self.request(f"/api/escaneos/{scan_id}/detener", {})
        self.assertEqual(estado, 200)
        stop.assert_called_once_with(self.store, scan_id)

    def test_las_rutas_de_escaneo_exigen_token_y_origen(self):
        scan_id = "a" * 32
        rutas = [f"/api/audits/{self.audit}/escanear", f"/api/escaneos/{scan_id}/detener",
                 f"/api/audits/{self.audit}/escaneos/resumen"]
        with patch.object(PortalStore, "scan") as scan, patch.object(PortalStore, "stop_scan") as stop, \
                patch.object(PortalStore, "scan_summary") as resumen:
            for ruta in rutas:
                for cabeceras in ({"X-Keres-Token": "wrong"}, {"Origin": "https://example.org"}):
                    with self.subTest(ruta=ruta, cabeceras=cabeceras):
                        self.assertEqual(self.request(ruta, {"presets": ["rapido"]}, cabeceras)[0], 403)
        scan.assert_not_called()
        stop.assert_not_called()
        resumen.assert_not_called()

    def test_lista_de_escaneos_de_la_ficha(self):
        estado, cuerpo = self.request(f"/api/audits/{self.audit}/escaneos")
        self.assertEqual(estado, 200)
        self.assertEqual(cuerpo["escaneos"], [])
        self.assertIn("ok", cuerpo["nmap"])

    def test_lista_de_una_ficha_inexistente_es_400(self):
        self.assertEqual(self.request("/api/audits/" + "0" * 32 + "/escaneos")[0], 400)

    def test_resumen_por_la_ruta(self):
        estado, cuerpo = self.request(f"/api/audits/{self.audit}/escaneos/resumen",
                                      {"rangos": ["10.0.0.0/24"], "presets": ["rapido"]})
        self.assertEqual(estado, 200)
        self.assertEqual((cuerpo["ips"], cuerpo["trozos"]), (256, 1))


class ServePortalNmapTests(unittest.TestCase):
    def test_serve_portal_pasa_nmap_al_almacen(self):
        with tempfile.TemporaryDirectory() as temp:
            args = cli.build_parser().parse_args(["web", "--datos", temp, "--gowitness", "x", "--nmap", "/ruta/nmap"])
            with patch.object(web, "PortalStore") as almacen, patch.object(web, "PortalServer", side_effect=RuntimeError("stop")):
                with self.assertRaises(RuntimeError):
                    web.serve_portal(args)
        self.assertEqual(almacen.call_args.kwargs["nmap"], "/ruta/nmap")
