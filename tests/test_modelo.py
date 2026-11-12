from contextlib import contextmanager
import http.client
from http.server import BaseHTTPRequestHandler, HTTPServer
import io
import json
import os
from pathlib import Path
import tempfile
import threading
import unittest
import urllib.error
from unittest.mock import patch

from dedalo import modelo


class FakeResponse(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


def answering(body):
    return patch.object(modelo._OPENER, "open", return_value=FakeResponse(body))


def sin_clave():
    """El entorno sin DEDALO_IA_CLAVE, para que el de quien ejecuta los tests no se cuele."""
    return patch.dict(os.environ, {k: v for k, v in os.environ.items() if k != modelo.CLAVE_IA_ENV}, clear=True)


class FakeOpenAI(BaseHTTPRequestHandler):
    """Servidor compatible con OpenAI en 127.0.0.1: anota lo que recibe y contesta «ok» (o lo que se le diga)."""
    peticiones = []
    estado = 200
    respuesta = {"choices": [{"message": {"content": "ok"}}]}
    rechaza_response_format = False

    def _responder(self, estado, cuerpo):
        datos = json.dumps(cuerpo).encode()
        self.send_response(estado)
        self.send_header("Content-Length", str(len(datos)))
        self.end_headers()
        self.wfile.write(datos)

    def do_POST(self):
        cuerpo = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        self.peticiones.append({"ruta": self.path, "autorizacion": self.headers.get("Authorization"), "cuerpo": cuerpo})
        if self.rechaza_response_format and "response_format" in cuerpo:
            self._responder(400, {"error": "response_format no admitido"})
        else:
            self._responder(self.estado, self.respuesta)

    tags = {"models": []}      # lo que contesta a /api/tags, la API propia de Ollama
    estado_tags = 200

    def do_GET(self):
        self.peticiones.append({"ruta": self.path, "autorizacion": self.headers.get("Authorization")})
        if self.path == "/api/tags":
            self._responder(self.estado_tags, self.tags)
        else:
            self._responder(self.estado, self.respuesta)

    def log_message(self, *args):
        pass


def falso(**atributos):
    return type("FalsoOpenAI", (FakeOpenAI,), {"peticiones": [], **atributos})


class Redirecting(FakeOpenAI):
    """Lo que escucha en el puerto manda a otra dirección; esa otra anota si la visitan."""
    target = ""
    visited = []

    def do_GET(self):
        Redirecting.visited.append(self.path)
        self.send_response(200)
        self.end_headers()

    def do_POST(self):
        self.rfile.read(int(self.headers["Content-Length"]))
        self.send_response(302)
        self.send_header("Location", Redirecting.target)
        self.send_header("Content-Length", "0")
        self.end_headers()


@contextmanager
def serving(handler):
    server = HTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


class ModelTests(unittest.TestCase):
    def test_asks_for_one_whole_answer_to_chat_completions(self):
        schema = {"type": "object", "properties": {"nivel": {"type": "string"}}, "required": ["nivel"]}
        handler = falso()
        with serving(handler) as base:
            self.assertEqual(modelo.generate("¿qué es?", "llama3.2:3b", base + "/v1", schema=schema), "ok")
        sent = handler.peticiones[0]
        self.assertEqual(sent["ruta"], "/v1/chat/completions")
        # Temperatura 0: la misma pregunta da la misma respuesta, como pide una traza de auditoría. Sin razonamiento
        # en voz alta, solo en local: con qwen3:8b son 3 s en vez de 28 (y a un servidor externo no se le manda).
        self.assertEqual(sent["cuerpo"], {
            "model": "llama3.2:3b", "messages": [{"role": "user", "content": "¿qué es?"}], "temperature": 0,
            "stream": False, "reasoning_effort": "none",
            "response_format": {"type": "json_schema", "json_schema": {"name": "respuesta", "schema": schema}}})

    def test_without_a_schema_it_asks_for_json(self):
        handler = falso()
        with serving(handler) as base:
            modelo.generate("p", "m", base + "/v1")
        self.assertEqual(handler.peticiones[0]["cuerpo"]["response_format"], {"type": "json_object"})

    def test_the_key_goes_as_bearer_and_without_a_key_there_is_no_header(self):
        handler = falso()
        with serving(handler) as base:
            with patch.dict(os.environ, {modelo.CLAVE_IA_ENV: "secreta"}):
                modelo.generate("p", "m", base + "/v1")
            with sin_clave():
                modelo.generate("p", "m", base + "/v1")
        self.assertEqual([p["autorizacion"] for p in handler.peticiones], ["Bearer secreta", None])

    def test_a_400_is_retried_once_without_the_optional_fields(self):
        handler = falso(rechaza_response_format=True)
        with serving(handler) as base:
            self.assertEqual(modelo.generate("p", "m", base + "/v1", schema={"type": "object"}), "ok")
        self.assertEqual(len(handler.peticiones), 2)
        self.assertEqual(set(handler.peticiones[1]["cuerpo"]), {"model", "messages"})

    def test_a_404_asks_whether_v1_is_missing(self):
        with serving(falso(estado=404)) as base:
            with self.assertRaisesRegex(ValueError, "/v1"):
                modelo.generate("p", "m", base)

    def test_an_answer_without_text_is_an_error(self):
        for body in ({"choices": [{"message": {"content": None}}]}, {"choices": []}, {"choices": [{}]}, {}, [],
                     {"choices": [{"message": {"content": "  "}}]}):
            with self.subTest(body=body), answering(json.dumps(body).encode()):
                with self.assertRaises(ValueError):
                    modelo.generate("p", "llama3.2:3b")
        with answering(b"no es json"), self.assertRaises(ValueError):
            modelo.generate("p", "llama3.2:3b")

    def test_no_error_message_contains_the_key(self):
        reflejada = {"error": "clave incorrecta: secreta-xyz"}
        with patch.dict(os.environ, {modelo.CLAVE_IA_ENV: "secreta-xyz"}):
            for estado in (401, 500):
                with self.subTest(estado=estado), serving(falso(estado=estado, respuesta=reflejada)) as base:
                    with self.assertRaises(ValueError) as caught:
                        modelo.generate("p", "m", base + "/v1")
                    self.assertNotIn("secreta-xyz", str(caught.exception))
                    with self.assertRaises(ValueError) as caught:
                        modelo.list_models(base + "/v1")
                    self.assertNotIn("secreta-xyz", str(caught.exception))

    def test_a_key_with_control_characters_is_refused_without_echoing_it(self):
        # http.client reflejaría el valor entero de la cabecera en su error: la clave saldría en pantalla y en la terminal.
        with patch.dict(os.environ, {modelo.CLAVE_IA_ENV: "sk-secreta\r\nX-Inyectada: 1"}), \
                patch.object(modelo._OPENER, "open") as opened:
            for ask in (lambda: modelo.generate("p", "m"), lambda: modelo.list_models()):
                with self.subTest(ask=ask), self.assertRaises(ValueError) as caught:
                    ask()
                self.assertNotIn("sk-secreta", str(caught.exception))
            with self.assertRaises(ValueError) as caught:
                modelo.generate_claude("p", "m", api_key="sk-claude\r\nX-Inyectada: 1")
            self.assertNotIn("sk-claude", str(caught.exception))
        opened.assert_not_called()

    def test_the_model_is_reached_directly_even_with_a_system_proxy(self):
        closed_proxy = "http://127.0.0.1:1"  # si se usara el proxy, la conexión fallaría
        clean = {key: value for key, value in os.environ.items() if key.lower() not in ("no_proxy", "http_proxy", "all_proxy")}
        with serving(falso()) as base:
            with patch.dict(os.environ, clean | {"HTTP_PROXY": closed_proxy, "http_proxy": closed_proxy}, clear=True):
                self.assertEqual(modelo.generate("p", "m", base + "/v1"), "ok")

    def test_a_redirect_is_not_followed(self):
        # Lo que conteste en el puerto no puede llevar la petición a otra dirección (CONTRATOS 0.4).
        Redirecting.visited = []
        with serving(Redirecting) as elsewhere, serving(Redirecting) as server:
            Redirecting.target = elsewhere + "/fuera"
            with self.assertRaisesRegex(ValueError, "No se pudo usar"):
                modelo.generate("p", "m", server + "/v1")
        self.assertEqual(Redirecting.visited, [])

    def test_an_external_server_needs_https_and_the_acceptance_of_that_host(self):
        url = "https://openrouter.ai/api/v1"
        with answering(json.dumps({"choices": [{"message": {"content": "ok"}}]}).encode()) as opened:
            for aceptado in ("", "otro.example", "api.openai.com"):
                with self.subTest(aceptado=aceptado), self.assertRaisesRegex(ValueError, "acepta en el portal"):
                    modelo.generate("p", "openai/gpt-4o", url, aceptado=aceptado)
                with self.subTest(listado=aceptado), self.assertRaisesRegex(ValueError, "acepta en el portal"):
                    modelo.list_models(url, aceptado=aceptado)
            opened.assert_not_called()
            with self.assertRaisesRegex(ValueError, "https"):
                modelo.generate("p", "m", "http://10.0.0.5:8080/v1", aceptado="10.0.0.5:8080")
            with self.assertRaisesRegex(ValueError, "sin-internet"):
                modelo.generate("p", "m", url, aceptado="openrouter.ai", sin_internet=True)
            opened.assert_not_called()
            self.assertEqual(modelo.generate("p", "openai/gpt-4o", url, aceptado="openrouter.ai"), "ok")
        request = opened.call_args.args[0]
        self.assertEqual(request.full_url, "https://openrouter.ai/api/v1/chat/completions")
        self.assertNotIn("reasoning_effort", json.loads(request.data))  # solo se manda a un destino local

    def test_check_url(self):
        self.assertEqual(modelo.check_url("http://127.0.0.1:8080/v1/"), ("http://127.0.0.1:8080/v1", False))
        self.assertEqual(modelo.check_url("http://[::1]:11434/v1"), ("http://[::1]:11434/v1", False))
        self.assertEqual(modelo.check_url("https://openrouter.ai/api/v1"), ("https://openrouter.ai/api/v1", True))
        for url in ("https://usuario:clave@example.com/v1", "http://127.0.0.1:1/v1?x=1", "http://127.0.0.1/v1#a",
                    "ftp://127.0.0.1/v1", "file:///etc/passwd", "http://127.0.0.1:99999/v1", "", None,
                    "https://exa mple.com/v1", "https://example.com:0/v1",
                    # Los nombres que solo lo parecen son de fuera, y por http no valen.
                    "http://127.0.0.1.example.com/v1", "http://localhost.example.com/v1", "http://10.0.0.5:8080/v1"):
            with self.subTest(url=url), self.assertRaises(ValueError):
                modelo.check_url(url)
        with self.assertRaisesRegex(ValueError, "sin-internet"):
            modelo.check_url("https://openrouter.ai/api/v1", sin_internet=True)
        self.assertEqual(modelo.host_de("https://OpenRouter.ai/api/v1"), "openrouter.ai")
        self.assertEqual(modelo.host_de("http://127.0.0.1:8080/v1"), "127.0.0.1:8080")

    def test_a_cloud_model_is_refused_on_this_machine_but_not_on_an_external_server(self):
        # Ollama atiende los modelos «-cloud» desde el mismo servidor local, pero manda la pregunta a su nube.
        for name in ("gpt-oss:120b-cloud", "qwen3-coder:480b-CLOUD", "deepseek:cloud"):
            with self.subTest(name=name), answering(json.dumps({"response": "ok"}).encode()) as opened:
                with self.assertRaisesRegex(ValueError, "nube"):
                    modelo.generate("p", name)
                opened.assert_not_called()
        for name in ("llama3.2:3b", "cloudy-model:7b", "fsec-analyst:latest", "mistral"):
            with self.subTest(name=name):
                self.assertEqual(modelo.check_model(name), name)
        for name in ("anthropic/claude-sonnet-4.5", "meta-llama/llama-3.3-70b-instruct:free", "x:cloud"):
            with self.subTest(externo=name):
                self.assertEqual(modelo.check_model(name, externo=True), name)
        for name in ("", "con espacio", "a" * 201, None, "modelo;rm"):
            with self.subTest(malo=name), self.assertRaises(ValueError):
                modelo.check_model(name, externo=True)

    def test_lists_the_models_of_v1_models(self):
        body = {"data": [{"id": "b"}, {"id": "A"}, {"id": "gpt-oss:120b-cloud"}, {"id": 5}, {"id": "con espacio"}, 5]}
        handler = falso(respuesta=body)
        with serving(handler) as base:
            self.assertEqual(modelo.list_models(base + "/v1"), [{"nombre": "A"}, {"nombre": "b"}])
        self.assertEqual(handler.peticiones[0]["ruta"], "/v1/models")

    def test_hides_what_an_ollama_serves_from_its_cloud_or_cannot_answer(self):
        # /v1/models no dice qué alias corre en la nube de Ollama ni qué modelo solo hace embeddings: /api/tags sí.
        names = ("qwen3:8b", "alias-remoto:latest", "nomic-embed-text:latest", "antiguo:7b")
        tags = {"models": [{"name": "qwen3:8b", "capabilities": ["completion"]},
                           {"name": "alias-remoto:latest", "remote_host": "https://ollama.com:443"},
                           {"name": "nomic-embed-text:latest", "capabilities": ["embedding"]},
                           {"name": "antiguo:7b"}]}  # un Ollama viejo no dice capabilities: se ofrece
        models = {"data": [{"id": name} for name in names]}
        with serving(falso(respuesta=models, tags=tags)) as base:
            self.assertEqual(modelo.list_models(base + "/v1"), [{"nombre": "antiguo:7b"}, {"nombre": "qwen3:8b"}])
        # Si no es Ollama (no hay /api/tags), se ofrece lo que diga /v1/models.
        with serving(falso(respuesta=models, estado_tags=404)) as base:
            self.assertEqual(len(modelo.list_models(base + "/v1")), 4)

    def test_an_external_server_is_not_asked_for_ollamas_tags(self):
        with answering(json.dumps({"data": [{"id": "openai/gpt-4o"}]}).encode()) as opened:
            self.assertEqual(modelo.list_models("https://openrouter.ai/api/v1", aceptado="openrouter.ai"),
                             [{"nombre": "openai/gpt-4o"}])
        self.assertEqual(opened.call_count, 1)

    def test_an_oversized_answer_is_refused(self):
        for ask in (lambda: modelo.generate("p", "m"), lambda: modelo.list_models()):
            with self.subTest(ask=ask), patch.object(modelo, "MAX_RESPUESTA", 100), answering(b"x" * 500), \
                    self.assertRaisesRegex(ValueError, "demasiado grande"):
                ask()

    def test_listing_models_explains_failures(self):
        with patch.object(modelo._OPENER, "open", side_effect=urllib.error.URLError("refused")):
            with self.assertRaisesRegex(ValueError, "servidor"):
                modelo.list_models()
        for body in (b"no es json", b"{}", b'{"data": 3}'):  # sin una lista en «data», no hay lista que ofrecer
            with self.subTest(body=body), answering(body), self.assertRaisesRegex(ValueError, "servidor"):
                modelo.list_models()

    def test_explains_when_the_server_is_unreachable_or_stops_mid_answer(self):
        for failure in (urllib.error.URLError("refused"), http.client.IncompleteRead(b"{")):
            with self.subTest(failure=failure), patch.object(modelo._OPENER, "open", side_effect=failure):
                with self.assertRaisesRegex(ValueError, "No se pudo usar"):
                    modelo.generate("p", "llama3.2:3b")

    def test_a_slow_model_says_it_took_too_long(self):
        with patch.object(modelo._OPENER, "open", side_effect=TimeoutError("timed out")):
            with self.assertRaisesRegex(ValueError, "tardó más de 120 s"):
                modelo.generate("p", "fsec-analyst:latest")


class StartOllamaTests(unittest.TestCase):
    """El lanzador de un clic arranca Ollama si hace falta (dedalo web --arrancar-ollama)."""

    def test_answers_says_whether_the_server_responds_and_only_asks_this_machine(self):
        with answering(json.dumps({"data": []}).encode()):
            self.assertTrue(modelo.answers())
        with patch.object(modelo._OPENER, "open", side_effect=urllib.error.URLError("refused")):
            self.assertFalse(modelo.answers())
        with answering(b"{}") as opened:
            self.assertFalse(modelo.answers("https://openrouter.ai/api/v1"))  # sin aceptar, ni se intenta
        opened.assert_not_called()

    def test_finds_ollama_where_the_windows_installer_puts_it_or_on_the_path(self):
        with tempfile.TemporaryDirectory() as home:
            installed = Path(home) / "Programs" / "Ollama" / "ollama.exe"
            installed.parent.mkdir(parents=True)
            installed.touch()
            with patch.object(modelo.shutil, "which", return_value="/usr/bin/ollama"):
                with patch.dict(os.environ, {"LOCALAPPDATA": home}):
                    self.assertEqual(modelo.find_ollama(), str(installed))  # la del instalador, primero
                with patch.dict(os.environ, {"LOCALAPPDATA": str(Path(home) / "otro")}):
                    self.assertEqual(modelo.find_ollama(), "/usr/bin/ollama")
            with patch.object(modelo.shutil, "which", return_value=None), \
                    patch.dict(os.environ, {"LOCALAPPDATA": str(Path(home) / "otro")}):
                self.assertIsNone(modelo.find_ollama())

    def test_an_ollama_in_the_current_folder_is_not_run(self):
        # En Windows, shutil.which también mira la carpeta actual, y el lanzador se sitúa en la del repo.
        with tempfile.TemporaryDirectory() as here:
            planted = Path(here) / "ollama.cmd"
            planted.touch()
            with patch.object(modelo.shutil, "which", return_value=str(planted)), \
                    patch.object(modelo.Path, "cwd", return_value=Path(here)), \
                    patch.dict(os.environ, {"LOCALAPPDATA": str(Path(here) / "otro")}):
                self.assertIsNone(modelo.find_ollama())

    def test_an_ollama_that_cannot_run_only_warns(self):
        with patch.object(modelo, "answers", return_value=False), \
                patch.object(modelo, "find_ollama", return_value="C:/Ollama/ollama.exe"), \
                patch.object(modelo.subprocess, "Popen", side_effect=PermissionError("bloqueado por el antivirus")):
            started, message = modelo.ensure_running()
        self.assertFalse(started)
        self.assertIn("No se pudo arrancar Ollama", message)

    def test_ollama_listens_where_dedalo_will_look_for_it(self):
        for host, address in (("http://[::1]:11434", "[::1]:11434"), ("http://localhost", "localhost:80"),
                              ("http://127.0.0.1:9999", "127.0.0.1:9999")):
            with self.subTest(host=host), patch.object(modelo, "answers", side_effect=[False, True]), \
                    patch.object(modelo, "find_ollama", return_value="ollama"), \
                    patch.object(modelo.subprocess, "Popen") as popen:
                popen.return_value.poll.return_value = None
                modelo.ensure_running(host)
                self.assertEqual(popen.call_args.kwargs["env"]["OLLAMA_HOST"], address)

    def test_ollama_is_looked_for_through_its_v1(self):
        with patch.object(modelo, "answers", return_value=True) as answers:
            modelo.ensure_running("http://127.0.0.1:11500/")
        self.assertEqual(answers.call_args.args[0], "http://127.0.0.1:11500/v1")

    def test_nothing_is_started_when_ollama_already_answers(self):
        with patch.object(modelo, "answers", return_value=True), patch.object(modelo.subprocess, "Popen") as popen:
            self.assertEqual(modelo.ensure_running(), (False, ""))
        popen.assert_not_called()

    def test_an_installed_ollama_is_started_in_the_background_without_cloud_models(self):
        with patch.object(modelo, "answers", side_effect=[False, False, True]), \
                patch.object(modelo, "find_ollama", return_value="C:/Ollama/ollama.exe"), \
                patch.object(modelo.subprocess, "Popen") as popen, patch.object(modelo.time, "sleep"):
            popen.return_value.poll.return_value = None  # sigue en marcha
            started, message = modelo.ensure_running("http://127.0.0.1:11434")
        self.assertTrue(started)
        self.assertIn("arrancado", message)
        args, kwargs = popen.call_args
        self.assertEqual(args[0], ["C:/Ollama/ollama.exe", "serve"])  # una lista: sin shell
        self.assertNotIn("shell", kwargs)
        self.assertEqual((kwargs["env"]["OLLAMA_HOST"], kwargs["env"]["OLLAMA_NO_CLOUD"]), ("127.0.0.1:11434", "1"))
        self.assertTrue(kwargs["start_new_session"])  # en Linux, el Ctrl+C que cierra el portal no le llega

    def test_without_ollama_installed_the_portal_only_warns(self):
        with patch.object(modelo, "answers", return_value=False), patch.object(modelo, "find_ollama", return_value=None), \
                patch.object(modelo.subprocess, "Popen") as popen:
            started, message = modelo.ensure_running()
        self.assertFalse(started)
        self.assertIn("no está instalado", message)
        popen.assert_not_called()

    def test_an_ollama_that_does_not_come_up_is_reported(self):
        with patch.object(modelo, "answers", return_value=False), \
                patch.object(modelo, "find_ollama", return_value="C:/Ollama/ollama.exe"), \
                patch.object(modelo.subprocess, "Popen") as popen, patch.object(modelo.time, "sleep"):
            popen.return_value.poll.return_value = 1  # terminó enseguida
            started, message = modelo.ensure_running()
        self.assertFalse(started)
        self.assertIn("No se pudo arrancar Ollama", message)

    def test_only_an_ollama_on_this_machine_is_started(self):
        with patch.object(modelo.subprocess, "Popen") as popen, self.assertRaisesRegex(ValueError, "este equipo"):
            modelo.ensure_running("http://10.0.0.5:11434")
        popen.assert_not_called()
