"""El ajuste global del motor de IA del portal (docs/CONTRATOS.md 0.4): servidor, modelo y aceptación del externo."""
from contextlib import closing
import json
import os
import tempfile
import unittest
from unittest.mock import patch

from dedalo import auditoria, modelo
from dedalo.web import PortalStore
from tests.test_modelo import FakeResponse
from tests import test_web as _web  # sin traer PortalTests al módulo: el cargador de unittest lo repetiría

EXTERNO = {"url": "https://openrouter.ai/api/v1", "modelo": "openai/gpt-4o"}


class IaConfigTests(unittest.TestCase):
    """Reutiliza el portal de prueba de test_web.py (una ficha con tres hosts, dos en alcance)."""
    setUp, tearDown, request, create = _web.PortalTests.setUp, _web.PortalTests.tearDown, _web.PortalTests.request, _web.PortalTests.create
    payload, settled, until = _web.PortalTests.payload, _web.PortalTests.settled, staticmethod(_web.PortalTests.until)

    def analyse(self, job_id, ask=None):
        with patch("dedalo.web.modelo.generate", side_effect=ask or _web.model_answering()):
            self.store.analyze(job_id)
            return self.settled(job_id)

    def test_by_default_it_is_local_and_asks_for_no_acceptance(self):
        cfg = self.store.ia_config()
        self.assertEqual((cfg["url"], cfg["modelo"], cfg["externo"], cfg["aceptado"], cfg["aviso"]),
                         (modelo.IA_URL, modelo.DEFAULT_MODEL, False, False, ""))

    def test_an_external_server_is_not_used_until_that_host_is_accepted(self):
        job = self.create()
        cfg = self.store.set_ia_config(EXTERNO)
        self.assertEqual((cfg["externo"], cfg["aceptado"], cfg["host"]), (True, False, "openrouter.ai"))
        self.assertIn("openrouter.ai", cfg["aviso"])
        self.assertIn("HTML", cfg["aviso"])  # el aviso nombra lo que sale, también el trozo de HTML de las webs
        with patch("dedalo.web.modelo.generate") as generate:
            with self.assertRaisesRegex(ValueError, "acepta en el portal"):
                self.store.analyze(job["id"])
            self.assertEqual(self.request("/api/jobs/" + job["id"] + "/analizar", {})[0], 400)
        generate.assert_not_called()
        self.assertTrue(self.store.set_ia_config({"acepta": True})["aceptado"])
        self.assertEqual(self.analyse(job["id"])["analisis"]["estado"], "completa")
        # Cambiar de servidor anula la aceptación; volver al aceptado no la devuelve.
        self.assertFalse(self.store.set_ia_config({"url": "https://api.openai.com/v1"})["aceptado"])
        self.assertFalse(self.store.set_ia_config({"url": EXTERNO["url"]})["aceptado"])

    def test_an_external_url_given_at_startup_is_not_used_until_accepted(self):
        with tempfile.TemporaryDirectory() as other:
            store = PortalStore(other, ia_url=EXTERNO["url"])  # lo que llega de --ia-url
            try:
                cfg = store.ia_config()
                self.assertEqual((cfg["externo"], cfg["aceptado"]), (True, False))
                with patch("dedalo.web.modelo.generate") as generate, self.assertRaisesRegex(ValueError, "acepta en el portal"):
                    store.analyze("cualquiera")
                generate.assert_not_called()
            finally:
                store.close()

    def test_with_sin_internet_an_external_server_is_refused(self):
        with tempfile.TemporaryDirectory() as other:
            store = PortalStore(other, sin_internet=True)
            try:
                with self.assertRaisesRegex(ValueError, "sin-internet"):
                    store.set_ia_config(EXTERNO)
                self.assertFalse(store.ia_config()["externo"])
                # Y la detección con Claude tampoco conecta.
                generate = store._generator("claude", "claude-sonnet-5-5", None)
                with patch.object(modelo._OPENER, "open") as opened, self.assertRaisesRegex(ValueError, "sin-internet"):
                    generate("p")
                opened.assert_not_called()
            finally:
                store.close()

    def test_a_cloud_model_is_refused_on_this_machine_only(self):
        with self.assertRaisesRegex(ValueError, "nube"):
            self.store.set_ia_config({"modelo": "gpt-oss:120b-cloud"})
        self.assertEqual(self.store.set_ia_config(EXTERNO | {"modelo": "x:cloud"})["modelo"], "x:cloud")

    def test_the_key_appears_in_no_answer_of_the_portal(self):
        job = self.create()
        with patch.dict(os.environ, {modelo.CLAVE_IA_ENV: "secreta-xyz"}), \
                patch("dedalo.web.modelo.list_models", side_effect=ValueError("No se pudo hablar con el servidor")):
            self.assertTrue(self.store.ia_config()["clave_definida"])
            self.assertTrue(self.store.set_ia_config(EXTERNO | {"acepta": True})["clave_definida"])
            answers = [json.dumps(self.store.ia_config()), json.dumps(self.store.version_config()),
                       json.dumps(self.store.models()), json.dumps(self.analyse(job["id"])),
                       self.request("/api/ia-config")[1].decode(), self.request("/api/modelos")[1].decode(),
                       self.request("/api/version-config")[1].decode()]
        self.assertFalse(any("secreta-xyz" in answer for answer in answers))

    def test_changing_the_server_in_the_middle_of_an_analysis_stops_the_next_question(self):
        job = self.create()  # dos hosts en alcance: dos preguntas
        self.store.set_ia_config(EXTERNO | {"acepta": True})
        asked = []

        def open_(request, timeout=None):
            asked.append(request.full_url)
            # El operador cambia de servidor (sin aceptarlo) mientras se responde la primera pregunta.
            self.store.set_ia_config({"url": "https://api.openai.com/v1"})
            return FakeResponse(json.dumps({"choices": [{"message": {"content": json.dumps(
                {"rol": "R", "nivel": "alta", "motivo": "m", "siguiente": "s"})}}]}).encode())

        with patch.object(modelo._OPENER, "open", side_effect=open_):
            self.store.analyze(job["id"])
            detail = self.settled(job["id"])
        self.assertEqual(asked, ["https://openrouter.ai/api/v1/chat/completions"])  # la segunda pregunta no salió
        self.assertEqual(detail["analisis"]["estado"], "error")
        self.assertIn("acepta en el portal", detail["analisis"]["error"])

    def test_the_analysis_records_where_the_data_went(self):
        job = self.create()
        self.analyse(job["id"])
        with closing(self.store.database()) as con:
            options = json.loads(con.execute("SELECT opciones FROM ejecucion WHERE tipo = 'analisis'").fetchone()[0])
        self.assertEqual((options["modelo"], options["servidor"], options["externo"]),
                         (modelo.DEFAULT_MODEL, modelo.IA_URL, False))

    def test_an_ollama_engine_saved_before_is_read_as_openai(self):
        with closing(self.store.database()) as con:
            auditoria.set_config(con, "version_engine", "ollama")
        self.assertEqual(self.store.version_config()["engine"], "openai")
        self.assertEqual(self.store.version_config()["model"], modelo.DEFAULT_MODEL)  # el modelo del ajuste de IA
        cfg = self.store.set_version_config({"enabled": True, "engine": "ollama", "model": "otro"})
        self.assertEqual((cfg["engine"], cfg["model"]), ("openai", modelo.DEFAULT_MODEL))
        self.assertEqual((cfg["servidor"], cfg["externo"]), (modelo.IA_URL, False))  # a dónde irían los datos
        with self.assertRaises(ValueError):
            self.store.set_version_config({"enabled": True, "engine": "otro"})


if __name__ == "__main__":
    unittest.main()
