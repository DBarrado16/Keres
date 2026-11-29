from contextlib import redirect_stdout, redirect_stderr
import csv
import io
import json
import os
from pathlib import Path
import socket
import sqlite3
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from keres import cli, gowitness, parser, report, socks, targets, views
from tests.fake_socks import falso as falso_socks

ROOT = Path(__file__).resolve().parent.parent


def fake_database(directory, urls, missing_file=False):
    directory = Path(directory)
    (directory / "capturas").mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(directory / gowitness.DB_NAME)
    con.execute("CREATE TABLE results (id INTEGER PRIMARY KEY, url TEXT, final_url TEXT, response_code INTEGER, title TEXT, filename TEXT, failed INTEGER)")
    for i, url in enumerate(urls):
        filename = f"shot-{i}.png"
        if not missing_file:
            (directory / "capturas" / filename).write_bytes(b"test-image")
        con.execute("INSERT INTO results VALUES (?, ?, ?, 200, ?, ?, 0)", (i, url, url, "=test", filename))
    con.commit()
    con.close()


# Registro de gowitness 3.2.0 cuando Windows no deja ejecutar leakless.exe, el ayudante de
# su motor gorod: el error sale en una caja partida en líneas y en el idioma del sistema.
LEAKLESS_BLOCKED = (
    "Usage:\n  gowitness scan file [flags]\n\n"
    "  An error occured running the file command                                   \n"
    "  The error was:                                                              \n"
    "                                                                              \n"
    "  fork/exec C:\\Users\\auditor\\AppData\\Local\\Temp\\leakless-amd64-               \n"
    "  adb80298fa6a3af7ced8b1c9b5f18007\\leakless.exe: No se pudo completar la      \n"
    "  operación porque el archivo contiene un virus o software potencialmente no  \n"
    "  deseado.                                                                    \n\n\n")
LEAKLESS_REASON = "No se pudo completar la operación porque el archivo contiene un virus o software potencialmente no deseado."


def blocked_gorod(calls, engine):
    """gowitness simulado en un Windows que no deja ejecutar leakless.exe: gorod no llega a arrancar."""
    def scan(binary, directory, urls, opts, urls_file=gowitness.URLS_FILE, log_name=gowitness.LOG_NAME):
        if opts["driver"] != "gorod":
            return engine(binary, directory, urls, opts, urls_file, log_name)
        calls.append((opts["driver"], log_name, list(urls)))
        raise gowitness.GorodBlocked(1, [binary, "scan", "file"], LEAKLESS_REASON)
    return scan


class ParserTests(unittest.TestCase):
    def test_formats_produce_same_targets(self):
        outputs = []
        for extension in ("xml", "gnmap", "nmap"):
            hosts = parser.parse_file(ROOT / "ejemplos" / f"escaneo.{extension}")
            result = targets.select_targets(hosts, targets.DEFAULT_PORTS)
            outputs.append(sorted(t.url for t in result))
        self.assertEqual(outputs, [outputs[0]] * 3)
        self.assertEqual(outputs[0], [
            "http://10.10.5.10/", "http://10.10.6.20/",
            "https://10.10.5.10/", "https://192.168.1.8/",
        ])

    def test_merge_deduplicates(self):
        hosts = parser.merge([parser.parse_file(ROOT / "ejemplos" / f"escaneo.{e}") for e in ("xml", "gnmap", "nmap")])
        self.assertEqual(len(targets.select_targets(hosts, targets.DEFAULT_PORTS)), 4)

    def test_service_detection_and_extra_ports(self):
        hosts = parser.parse_file(ROOT / "ejemplos/escaneo.xml")
        extras = {**targets.DEFAULT_PORTS, **targets.parse_port_map("8443=https")}
        self.assertEqual(len(targets.select_targets(hosts, extras)), 5)
        results = targets.select_targets(hosts, targets.DEFAULT_PORTS, by_service=True)
        self.assertIn("https://10.10.6.20:8443/", [t.url for t in results])

    def test_invalid_and_empty_input(self):
        for text in ("", "cualquier texto", '<?xml version="1.0"?><otro/>'):
            with self.subTest(text=text), self.assertRaises(ValueError):
                parser.parse_text(text)
        self.assertEqual(parser.parse_text("<nmaprun/>"), [])
        self.assertEqual(parser.parse_text("# Nmap done: 0 hosts up"), [])

    def test_bom_and_ipv6(self):
        hosts = parser.parse_text('\ufeff<nmaprun><host><status state="up"/><address addr="2001:0db8::1" addrtype="ipv6"/><ports><port protocol="tcp" portid="443"><state state="open"/></port></ports></host></nmaprun>')
        self.assertEqual(targets.select_targets(hosts, targets.DEFAULT_PORTS)[0].url, "https://[2001:db8::1]/")

    def test_invalid_ports(self):
        for value in ("0=http", "65536=https", "abc=http", "80=ftp", "8080"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                targets.parse_port_map(value)

    def test_only_exact_open_tcp(self):
        hosts = parser.parse_text("Nmap scan report for 10.0.0.1\n80/tcp open|filtered http\n443/udp open https\n")
        self.assertFalse(targets.select_targets(hosts, targets.DEFAULT_PORTS))


class NetworkTests(unittest.TestCase):
    def test_ranges(self):
        resolver = targets.SubnetResolver(["10.10.0.0/17", "10.10.4.0/22", "10.10.5.0/26"])
        self.assertEqual(tuple(map(str, resolver.resolve("10.10.9.10"))), ("10.10.0.0/17", "10.10.9.0/24"))
        self.assertEqual(tuple(map(str, resolver.resolve("10.10.6.10"))), ("10.10.4.0/22", "10.10.6.0/24"))
        self.assertEqual(tuple(map(str, resolver.resolve("10.10.5.10"))), ("10.10.5.0/26", "10.10.5.0/26"))
        self.assertEqual(tuple(map(str, resolver.resolve("192.168.1.10"))), ("fuera_de_rango", "192.168.1.0/24"))

    def test_ipv6_and_windows_folder(self):
        resolver = targets.SubnetResolver(["2001:db8::/48"])
        self.assertEqual(tuple(map(str, resolver.resolve("2001:db8:0:1::5"))), ("2001:db8::/48", "2001:db8:0:1::/64"))
        self.assertNotIn(":", cli.folder_name("2001:db8::/64"))

    def test_view_selection_and_path_escape(self):
        manifest = {"grupos": [{"rango": "10.10.0.0/17", "subred": "10.10.5.0/24"},
                              {"rango": "10.10.0.0/17", "subred": "10.10.6.0/24"}]}
        self.assertEqual(len(views.select_groups(manifest, "10.10.0.0/17")), 2)
        self.assertEqual(len(views.select_groups(manifest, "10.10.5.0/24")), 1)
        with self.assertRaises(ValueError):
            views.select_groups(manifest, "172.16.0.0/16")
        with self.assertRaises(ValueError):
            report.inside(ROOT, "../outside")
        with self.assertRaises(ValueError):
            gowitness.screenshot_path(ROOT, "../../outside.png")


class WorkflowTests(unittest.TestCase):
    def call(self, arguments):
        output = io.StringIO()
        with redirect_stdout(output), redirect_stderr(output):
            code = cli.main(arguments)
        return code, output.getvalue()

    def arguments(self, destination):
        return ["capturar", str(ROOT / "ejemplos/escaneo.xml"),
                "-r", str(ROOT / "ejemplos/rangos.txt"), "-o", str(destination)]

    def test_viewer_warns_when_it_listens_beyond_this_machine(self):
        for host, local in (("127.0.0.1", True), ("::1", True), ("localhost", True), ("LocalHost", True),
                            ("0.0.0.0", False), ("192.168.1.5", False), ("mi-equipo", False)):
            self.assertEqual(cli.only_this_machine(host), local, host)
        with patch("keres.report.load_manifest", return_value={}), \
                patch("keres.views.select_groups", return_value=[]), \
                patch("keres.views.prepare_view", return_value=Path("vista")), \
                patch("keres.gowitness.find_gowitness", return_value="fake"), \
                patch("keres.gowitness.serve") as serve:
            code, output = self.call(["ver", "salida", "--host", "0.0.0.0"])
        self.assertEqual(code, 0, output)
        serve.assert_called_once()
        self.assertIn("Aviso", output)

    def test_dry_run_has_no_files_or_gowitness(self):
        with tempfile.TemporaryDirectory() as temporary:
            destination = Path(temporary) / "salida"
            with patch("keres.gowitness.find_gowitness", side_effect=AssertionError("No ejecutar")):
                code, output = self.call(self.arguments(destination) + ["--simular"])
            self.assertEqual(code, 0)
            self.assertIn("4 URLs en 3 subredes", output)
            self.assertFalse(destination.exists())

    def _patched_capture(self, componer, visto):
        def scan(binary, directory, urls, opts, *a, **k):
            visto["formato"] = opts["format"]
        def collect(root, group, error):
            group.update(capturas=1, sin_captura=0, resultados=[])
        fake = {"u": {"url": "https://10.10.5.10/", "final_url": "https://10.10.5.10/x", "filename": "a.png"}}
        return (patch("keres.cli.gowitness.find_gowitness", return_value="gw"),
                patch("keres.cli.gowitness.find_chrome", return_value="chrome"),
                patch("keres.cli.gowitness.scan_subnet", side_effect=scan),
                patch("keres.cli.gowitness.retry_candidates", return_value=[]),
                patch("keres.cli.gowitness.read_results", return_value=fake),
                patch("keres.cli.gowitness.screenshot_path", side_effect=lambda d, f: Path(d) / f),
                patch("keres.cli.report.collect_group", side_effect=collect),
                patch("keres.cli.barra.componer", side_effect=componer))

    def test_capture_burns_the_url_bar_and_forces_png(self):
        with tempfile.TemporaryDirectory() as temporary:
            destination = Path(temporary) / "salida"
            compuestas, visto = [], {}
            parches = self._patched_capture(lambda img, url, chrome, **k: compuestas.append((img, url)), visto)
            with parches[0], parches[1], parches[2], parches[3], parches[4], parches[5], parches[6], parches[7]:
                self.call(self.arguments(destination))
            self.assertEqual(visto["formato"], "png")                      # formato forzado a PNG
            self.assertTrue(compuestas)                                     # compuso cada imagen
            self.assertTrue(all(url == "https://10.10.5.10/x" for _, url in compuestas))  # con su final_url

    def test_without_an_installed_browser_the_capture_stops_before_connecting(self):
        # H7: gowitness no descarga su propio Chromium (no tiene huella fijada); hace falta uno instalado.
        with tempfile.TemporaryDirectory() as temporary:
            destination = Path(temporary) / "salida"
            empty = {"LOCALAPPDATA": temporary, "ProgramFiles": temporary, "ProgramFiles(x86)": temporary}
            with patch.dict(os.environ, empty), patch("keres.gowitness.shutil.which", return_value=None), \
                    patch("keres.cli.gowitness.find_gowitness", return_value="gw"), \
                    patch("keres.cli.gowitness.scan_subnet", side_effect=AssertionError("no debe conectar")):
                code, output = self.call(self.arguments(destination))
            self.assertNotEqual(code, 0)
            self.assertIn("--chrome", output)                  # dice cómo indicarlo
            self.assertFalse(destination.exists())

    def test_capture_without_the_bar_does_not_compose_nor_force_png(self):
        with tempfile.TemporaryDirectory() as temporary:
            destination = Path(temporary) / "salida"
            visto = {}
            componer = unittest.mock.Mock()
            parches = self._patched_capture(componer, visto)
            with parches[0], parches[1], parches[2], parches[3], parches[4], parches[5], parches[6], parches[7]:
                self.call(self.arguments(destination) + ["--sin-barra-url", "--formato", "jpeg"])
            componer.assert_not_called()
            self.assertEqual(visto["formato"], "jpeg")                     # sin forzar

    def test_existing_output_is_preserved(self):
        with tempfile.TemporaryDirectory() as temporary:
            destination = Path(temporary)
            marker = destination / "keep.txt"
            marker.write_text("original")
            with patch("keres.gowitness.find_gowitness", return_value="fake"), patch("keres.gowitness.find_chrome", return_value="fake"):
                code, output = self.call(self.arguments(destination))
            self.assertEqual(code, 1)
            self.assertIn("no está vacía", output)
            self.assertEqual(marker.read_text(), "original")
            self.assertFalse((destination / report.MANIFEST).exists())

    def test_partial_capture_and_index(self):
        with tempfile.TemporaryDirectory() as temporary:
            destination = Path(temporary) / "salida"
            def scan(binary, directory, urls, opts):
                (Path(directory) / "urls.txt").write_text("\n".join(urls))
                fake_database(directory, urls[:1])
            with patch("keres.gowitness.find_gowitness", return_value="fake"), patch("keres.gowitness.find_chrome", return_value="fake"), patch("keres.gowitness.scan_subnet", side_effect=scan):
                code, output = self.call(self.arguments(destination))
            self.assertEqual(code, 3, output)
            data = report.load_manifest(destination)
            self.assertEqual(data["estado"], "parcial")
            self.assertEqual(sum(g["capturas"] for g in data["grupos"]), 3)
            with (destination / "indice.csv").open(encoding="utf-8-sig", newline="") as file:
                rows = list(csv.DictReader(file))
            self.assertEqual(len(rows), 4)
            self.assertEqual(sum(r["estado"] == "sin_captura" for r in rows), 1)
            self.assertTrue(all(r["titulo"] == "'=test" for r in rows if r["captura"]))
            missing = destination / "10.10.0.0_17/10.10.5.0_24/sin_captura.txt"
            self.assertEqual(missing.read_text().strip(), "https://10.10.5.10/")
            code, output = self.call(["ver", str(destination), "--listar"])
            self.assertEqual(code, 0)
            self.assertIn("10.10.5.0/24", output)

    def fake_engine(self, calls, retry_works=True):
        """gowitness simulado: en la primera pasada las HTTPS cargan pero se quedan sin imagen."""
        def scan(binary, directory, urls, opts, urls_file=gowitness.URLS_FILE, log_name=gowitness.LOG_NAME):
            directory = Path(directory)
            calls.append((opts["driver"], log_name, list(urls)))
            (directory / "capturas").mkdir(parents=True, exist_ok=True)
            con = sqlite3.connect(directory / gowitness.DB_NAME)
            con.execute("CREATE TABLE IF NOT EXISTS results (id INTEGER PRIMARY KEY, url TEXT, final_url TEXT, "
                        "response_code INTEGER, title TEXT, filename TEXT, failed INTEGER)")
            errors = []
            for url in urls:
                exact = gowitness.explicit_port(url)
                if url.startswith("https://") and (log_name == gowitness.LOG_NAME or not retry_works):
                    con.execute("INSERT INTO results (url, final_url, response_code, title, filename, failed) "
                                "VALUES (?, ?, 200, 'Sin imagen', '', 0)", (exact, url))
                    errors.append(f'ERRO could not grab screenshot target={exact} err="context deadline exceeded"')
                else:
                    name = f"{len(calls)}-{url.split('//')[1].strip('/').replace(':', '_')}.png"
                    (directory / "capturas" / name).write_bytes(b"test-image")
                    con.execute("INSERT INTO results (url, final_url, response_code, title, filename, failed) "
                                "VALUES (?, ?, 200, 'Con imagen', ?, 0)", (exact, url, name))
            con.commit()
            con.close()
            (directory / log_name).write_text("".join(line + "\n" for line in errors), encoding="utf-8")
        return scan

    def run_with(self, destination, scan, extra=(), binary="fake"):
        with patch("keres.gowitness.find_gowitness", return_value=binary), \
                patch("keres.gowitness.find_chrome", return_value="fake"), \
                patch("keres.gowitness.scan_subnet", side_effect=scan):
            return self.call(self.arguments(destination) + list(extra))

    def test_an_exclusion_made_during_the_capture_is_honoured_before_the_next_connection(self):
        # Regla 0.3.4: cambiar el alcance cambia lo que se contacta a partir de ese momento,
        # también con la captura ya en marcha (subredes siguientes, pasada de esquema y reintento).
        with tempfile.TemporaryDirectory() as temporary:
            destination, calls = Path(temporary) / "salida", []
            live = Path(temporary) / "alcance-vivo.json"
            live.write_text(json.dumps({"incluir": ["0.0.0.0/0"], "excluir": []}), encoding="utf-8")
            engine = self.fake_engine(calls)
            def scan(*args, **kwargs):
                live.write_text(json.dumps({"incluir": ["0.0.0.0/0"], "excluir": ["10.0.0.0/8", "192.168.1.8"]}),
                                encoding="utf-8")  # el operador excluye mientras captura
                return engine(*args, **kwargs)
            self.run_with(destination, scan, ["--alcance-vivo", str(live)])
            self.assertEqual(len(calls), 1, calls)  # solo la primera pasada de la primera subred
            rows = [r for g in report.load_manifest(destination)["grupos"] for r in g.get("resultados", [])]
            later = [r for r in rows if r["ip"] != "10.10.5.10"]
            self.assertTrue(later and all("alcance" in r["error"] for r in later), later)

    def test_an_unreadable_live_scope_contacts_nobody(self):
        with tempfile.TemporaryDirectory() as temporary:
            calls = []
            self.run_with(Path(temporary) / "salida", self.fake_engine(calls),
                          ["--alcance-vivo", str(Path(temporary) / "no-existe.json")])
            self.assertEqual(calls, [])

    def test_pages_without_image_are_retried_with_the_other_engine(self):
        # Por defecto se captura con chromedp y lo que queda sin imagen se reintenta con gorod.
        with tempfile.TemporaryDirectory() as temporary:
            destination, calls = Path(temporary) / "salida", []
            code, output = self.run_with(destination, self.fake_engine(calls))
            self.assertEqual(code, 0, output)
            self.assertEqual([c for c in calls if c[1] == gowitness.RETRY_LOG], [
                ("gorod", gowitness.RETRY_LOG, ["https://10.10.5.10/"]),
                ("gorod", gowitness.RETRY_LOG, ["https://192.168.1.8/"]),
            ])
            self.assertTrue(all(c[0] == "chromedp" for c in calls if c[1] == gowitness.LOG_NAME))
            data = report.load_manifest(destination)
            self.assertEqual((data["estado"], data["opciones"]["driver"], data["opciones"]["retry"]), ("completa", "chromedp", True))
            titles = {r["url"]: r["titulo"] for g in data["grupos"] for r in g["resultados"]}
            self.assertEqual(titles["https://10.10.5.10/"], "Con imagen")
            self.assertIn("se reintentan con el motor gorod", output)

    def test_retry_can_be_disabled_and_reports_when_it_also_fails(self):
        with tempfile.TemporaryDirectory() as temporary:
            calls = []
            code, _ = self.run_with(Path(temporary) / "sin", self.fake_engine(calls), ["--sin-reintento", "--driver", "chromedp"])
            self.assertEqual(code, 3)
            self.assertEqual({c[:2] for c in calls}, {("chromedp", gowitness.LOG_NAME)})
            calls = []
            destination = Path(temporary) / "falla"
            code, _ = self.run_with(destination, self.fake_engine(calls, retry_works=False))
            self.assertEqual(code, 3)
            rows = {r["url"]: r for g in report.load_manifest(destination)["grupos"] for r in g["resultados"]}
            self.assertEqual(rows["https://10.10.5.10/"]["estado"], "sin_captura")
            self.assertEqual(rows["https://10.10.5.10/"]["error"],
                             "También sin imagen al reintentar con el otro motor: context deadline exceeded")

    def test_capture_prueba_el_otro_esquema(self):
        with tempfile.TemporaryDirectory() as temporary:
            calls = []
            def scan(binary, directory, urls, opts, urls_file=gowitness.URLS_FILE, log_name=gowitness.LOG_NAME):
                calls.append((list(urls), urls_file, log_name))
                if log_name == gowitness.LOG_NAME and "http://10.10.6.20:8443/" in urls:
                    # El log nombra también una IP que no es objetivo: no debe generar candidata.
                    (Path(directory) / log_name).write_text(
                        'ERRO failed to witness target target=http://10.10.6.20:8443/ err="page load error net::ERR_EMPTY_RESPONSE"\n'
                        'ERRO failed to witness target target=http://10.9.9.9:8443/ err="page load error net::ERR_EMPTY_RESPONSE"\n',
                        encoding="utf-8")
            _, output = self.run_with(Path(temporary) / "salida", scan, ["--puertos", "8443=http"])
            self.assertEqual(len(calls), 4, calls)       # 3 subredes y la pasada de esquema
            self.assertEqual([c for c in calls if c[2] == gowitness.SCHEME_LOG],
                             [(["https://10.10.6.20:8443/"], gowitness.SCHEME_URLS, gowitness.SCHEME_LOG)])
            self.assertIn("1 sin respuesta; se prueban con el otro esquema (http/https)", output)

    def test_capture_sin_reintento_no_prueba_esquema(self):
        with tempfile.TemporaryDirectory() as temporary:
            calls = []
            def scan(binary, directory, urls, opts, urls_file=gowitness.URLS_FILE, log_name=gowitness.LOG_NAME):
                calls.append(log_name)
                (Path(directory) / log_name).write_text(
                    'ERRO failed to witness target target=http://10.10.6.20:8443/ err="page load error net::ERR_EMPTY_RESPONSE"\n',
                    encoding="utf-8")
            self.run_with(Path(temporary) / "salida", scan, ["--puertos", "8443=http", "--sin-reintento"])
            self.assertEqual(calls, [gowitness.LOG_NAME] * 3)   # una sola pasada por subred

    def test_connection_errors_are_not_retried(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            (directory / gowitness.LOG_NAME).write_text(
                'ERRO failed to witness target target=http://10.0.0.1:80/ err="page load error net::ERR_CONNECTION_REFUSED"\n'
                'ERRO could not grab screenshot target=http://10.0.0.2:80/ err="context deadline exceeded"\n', encoding="utf-8")
            self.assertEqual(gowitness.retry_candidates(directory, ["http://10.0.0.1/", "http://10.0.0.2/", "http://10.0.0.3/"]),
                             ["http://10.0.0.2/"])

    def test_other_scheme(self):
        # El puerto estándar del esquema original pasa a explícito: 80 no es el 443.
        for url, otra in (("http://10.0.0.1/", "https://10.0.0.1:80/"),
                          ("https://10.0.0.1/", "http://10.0.0.1:443/"),
                          ("http://10.0.0.1:8443/", "https://10.0.0.1:8443/"),
                          ("http://[fe80::1]:8080/", "https://[fe80::1]:8080/")):
            self.assertEqual(gowitness.other_scheme(url), otra, url)

    def test_scheme_candidates(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            (directory / gowitness.LOG_NAME).write_text(
                'ERRO failed to witness target target=http://10.0.0.1:8443/ err="page load error net::ERR_EMPTY_RESPONSE"\n'
                'ERRO failed to witness target target=https://10.0.0.2:8080/ err="page load error net::ERR_SSL_PROTOCOL_ERROR"\n'
                'ERRO failed to witness target target=http://10.0.0.3:80/ err="page load error net::ERR_CONNECTION_REFUSED"\n'
                'ERRO failed to witness target target=http://10.9.9.9:8443/ err="page load error net::ERR_EMPTY_RESPONSE"\n',
                encoding="utf-8")
            # 10.9.9.9 está en el log pero no es objetivo: nunca genera candidata (alcance).
            urls = ["http://10.0.0.1:8443/", "https://10.0.0.2:8080/", "http://10.0.0.3/"]
            self.assertEqual(gowitness.scheme_candidates(directory, urls),
                             ["https://10.0.0.1:8443/", "http://10.0.0.2:8080/"])

    def test_scheme_candidates_ignore_connection_errors_and_captured_urls(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            errores = ("ERR_CONNECTION_REFUSED", "ERR_CONNECTION_TIMED_OUT", "ERR_ADDRESS_UNREACHABLE",
                       "ERR_NETWORK_ACCESS_DENIED", "ERR_EMPTY_RESPONSE")
            lines = "".join(f'ERRO failed to witness target target=http://10.0.0.{i}:8080/ err="page load error net::{e}"\n'
                            for i, e in enumerate(errores, 1))
            (directory / gowitness.LOG_NAME).write_text(
                lines + 'ERRO could not grab screenshot target=http://10.0.0.6:8080/ err="ERR_EMPTY_RESPONSE"\n',
                encoding="utf-8")
            urls = [f"http://10.0.0.{i}:8080/" for i in range(1, 7)]
            self.assertEqual(gowitness.scheme_candidates(directory, urls), ["https://10.0.0.5:8080/"])
            fake_database(directory, ["http://10.0.0.5:8080/"])   # con captura ya no hay candidata
            self.assertEqual(gowitness.scheme_candidates(directory, urls), [])

    def test_collect_group_usa_el_otro_esquema(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            directory = root / "subnet"
            fake_database(directory, ["https://10.0.0.1:8443/"])
            group = {"rango": "fuera_de_rango", "subred": "10.0.0.0/24", "carpeta": "subnet",
                     "objetivos": [{"ip": "10.0.0.1", "port": 8443, "url": "http://10.0.0.1:8443/"}]}
            report.collect_group(root, group)
            fila = group["resultados"][0]
            # La fila sigue siendo la del objetivo; la URL que respondió se ve en url_final.
            self.assertEqual((fila["url"], fila["estado"], fila["url_final"]),
                             ("http://10.0.0.1:8443/", "capturada", "https://10.0.0.1:8443/"))
            self.assertEqual((group["capturas"], group["sin_captura"], group["estado"]), (1, 0, "completo"))
            self.assertEqual((directory / "sin_captura.txt").read_text(), "")

    def colectar_respuesta_http(self, proxy_line=None):
        # Una web con imagen y otra que contestó con un error HTTP y sin página (ERR_HTTP_RESPONSE_CODE_FAILURE).
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            directory = root / "subnet"
            fake_database(directory, ["http://10.0.0.2:80/"])
            (directory / gowitness.LOG_NAME).write_text(
                'ERRO failed to witness target target=http://10.0.0.1:8080/ err="page load error net::ERR_HTTP_RESPONSE_CODE_FAILURE"\n',
                encoding="utf-8")
            if proxy_line:
                (directory / gowitness.PROXY_LOG).write_text(json.dumps(proxy_line) + "\n", encoding="utf-8")
            group = {"rango": "fuera_de_rango", "subred": "10.0.0.0/24", "carpeta": "subnet",
                     "objetivos": [{"ip": "10.0.0.1", "port": 8080, "url": "http://10.0.0.1:8080/"},
                                   {"ip": "10.0.0.2", "port": 80, "url": "http://10.0.0.2:80/"}]}
            report.collect_group(root, group)
            return group

    def test_collect_group_respuesta_http_sin_pagina_no_es_incidencia(self):
        # El servidor contestó (con un error y sin página): no hay nada que capturar, la subred queda completa.
        group = self.colectar_respuesta_http()
        fila = group["resultados"][0]
        self.assertEqual((fila["estado"], fila["sin_pagina"]), ("sin_captura", True))
        self.assertIn("ERR_HTTP_RESPONSE_CODE_FAILURE", fila["error"])
        self.assertEqual((group["capturas"], group["sin_captura"], group["sin_pagina"], group["estado"]), (1, 1, 1, "completo"))

    def test_collect_group_respuesta_http_con_fallo_del_proxy_sigue_siendo_incidencia(self):
        # Con el proxy de alcance, Chrome da el mismo error si el túnel falla: eso sí es una incidencia.
        group = self.colectar_respuesta_http({"destino": "10.0.0.1:8080", "fallo": "error"})
        self.assertIs(group["resultados"][0]["sin_pagina"], False)
        self.assertEqual((group["sin_pagina"], group["estado"]), (0, "parcial"))

    def test_collect_group_ni_http_ni_https(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            directory = root / "subnet"
            directory.mkdir()
            (directory / gowitness.LOG_NAME).write_text(
                'ERRO failed to witness target target=http://10.0.0.1:8443/ err="page load error net::ERR_EMPTY_RESPONSE"\n',
                encoding="utf-8")
            (directory / gowitness.SCHEME_LOG).write_text(
                'ERRO failed to witness target target=https://10.0.0.1:8443/ err="page load error net::ERR_SSL_PROTOCOL_ERROR"\n',
                encoding="utf-8")
            group = {"rango": "fuera_de_rango", "subred": "10.0.0.0/24", "carpeta": "subnet",
                     "objetivos": [{"ip": "10.0.0.1", "port": 8443, "url": "http://10.0.0.1:8443/"}]}
            report.collect_group(root, group)
            fila = group["resultados"][0]
            self.assertEqual((fila["url"], fila["estado"]), ("http://10.0.0.1:8443/", "sin_captura"))
            self.assertTrue(fila["error"].startswith("Ni http ni https respondieron: "), fila["error"])
            self.assertIn("ERR_SSL_PROTOCOL_ERROR", fila["error"])
            self.assertEqual((directory / "sin_captura.txt").read_text().strip(), "http://10.0.0.1:8443/")

    def test_retry_incluye_pasada_de_esquema(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            (directory / gowitness.SCHEME_LOG).write_text(
                'ERRO could not grab screenshot target=https://10.0.0.1:8443/ err="context deadline exceeded"\n',
                encoding="utf-8")
            urls, alternativas = ["http://10.0.0.1:8443/"], ["https://10.0.0.1:8443/"]
            self.assertEqual(gowitness.retry_candidates(directory, urls + alternativas), ["https://10.0.0.1:8443/"])
            self.assertEqual(gowitness.retry_candidates(directory, urls), [])

    def test_blocked_leakless_is_recognised_however_the_error_is_wrapped(self):
        cases = {
            "caja de gowitness en español": (LEAKLESS_BLOCKED, LEAKLESS_REASON),
            "una línea en inglés": (
                "fork/exec C:\\Temp\\leakless-amd64-0\\leakless.exe: Operation did not complete successfully "
                "because the file contains a virus or potentially unwanted software.\n",
                "Operation did not complete successfully because the file contains a virus or potentially unwanted software."),
            "Linux": ("fork/exec /tmp/leakless-amd64-0/leakless: permission denied\n", "permission denied"),
            "otro ejecutable": ("fork/exec C:\\Chrome\\chrome.exe: El sistema no puede encontrar el archivo especificado.\n", None),
            "errores de páginas": ('ERRO failed to witness target target=http://10.0.0.1:80/ err="net::ERR_CONNECTION_REFUSED"\n', None),
        }
        with tempfile.TemporaryDirectory() as temporary:
            log = Path(temporary) / gowitness.LOG_NAME
            self.assertIsNone(gowitness.leakless_blocked(log))
            for name, (text, reason) in cases.items():
                with self.subTest(name):
                    log.write_text(text, encoding="utf-8")
                    self.assertEqual(gowitness.leakless_blocked(log), reason)
            # Un corte dentro del nombre no impide reconocerlo, aunque se pierda el motivo.
            log.write_text("  fork/exec C:\\Temp\\leakl\n  ess-amd64-0\\leakl\n  ess.exe: No se pudo\n", encoding="utf-8")
            self.assertIsNotNone(gowitness.leakless_blocked(log))

    def test_scan_subnet_tells_a_blocked_gorod_apart(self):
        def run(command, stdout, **kwargs):
            stdout.write(LEAKLESS_BLOCKED)
            raise subprocess.CalledProcessError(1, command)
        opts = {"threads": 1, "timeout": 5, "delay": 0, "format": "png"}
        with tempfile.TemporaryDirectory() as temporary, patch("keres.gowitness.subprocess.run", side_effect=run):
            with self.assertRaises(gowitness.GorodBlocked) as caught:
                gowitness.scan_subnet("gowitness", temporary, ["http://10.0.0.1/"], {**opts, "driver": "gorod"})
            self.assertEqual(caught.exception.reason, LEAKLESS_REASON)
            # chromedp no usa leakless: su fallo se propaga tal cual.
            with self.assertRaises(subprocess.CalledProcessError) as caught:
                gowitness.scan_subnet("gowitness", temporary, ["http://10.0.0.1/"], {**opts, "driver": "chromedp"})
            self.assertNotIsInstance(caught.exception, gowitness.GorodBlocked)

    def test_scan_subnet_pasa_el_proxy(self):
        ordenes = []
        def run(command, **kwargs):
            ordenes.append(command)
        opts = {"threads": 1, "timeout": 5, "delay": 0, "format": "png", "driver": "chromedp"}
        with tempfile.TemporaryDirectory() as temporary, patch("keres.gowitness.subprocess.run", side_effect=run):
            gowitness.scan_subnet("gowitness", temporary, ["http://10.0.0.1/"], {**opts, "proxy": "http://127.0.0.1:9"})
            gowitness.scan_subnet("gowitness", temporary, ["http://10.0.0.1/"], opts)
        con_proxy, sin_proxy = ordenes
        posicion = con_proxy.index("--chrome-proxy")
        self.assertEqual(con_proxy[posicion + 1], "http://127.0.0.1:9")
        self.assertNotIn("--chrome-proxy", sin_proxy)

    def _proxy_espiado(self, instancias):
        """Proxy real (solo escucha en 127.0.0.1) que anota sus instancias, su registro y si se paró."""
        from keres import proxy as modulo
        class Espiado(modulo.Proxy):
            def __init__(self, *a, **k):
                super().__init__(*a, **k)
                self.parado = False
                instancias.append(self)
            def parar(self):
                self.parado = True
                super().parar()
        return patch("keres.cli.proxy.Proxy", Espiado)

    def test_capture_usa_el_proxy_en_cada_pasada(self):
        for falla in (False, True):
            with self.subTest(falla=falla), tempfile.TemporaryDirectory() as temporary:
                destination, instancias, pasadas = Path(temporary) / "salida", [], []
                def scan(binary, directory, urls, opts, urls_file=gowitness.URLS_FILE, log_name=gowitness.LOG_NAME):
                    pasadas.append((opts.get("proxy"), instancias[0]._registro, Path(directory)))
                    if falla:
                        raise OSError("fallo simulado")
                def collect(root, group, error):
                    group.update(capturas=0, sin_captura=0, resultados=[])
                with self._proxy_espiado(instancias), \
                        patch("keres.cli.gowitness.find_gowitness", return_value="gw"), \
                        patch("keres.cli.gowitness.find_chrome", return_value="chrome"), \
                        patch("keres.cli.gowitness.scan_subnet", side_effect=scan), \
                        patch("keres.cli.gowitness.scheme_candidates", return_value=["https://10.10.5.10/"]), \
                        patch("keres.cli.gowitness.retry_candidates", return_value=["https://10.10.5.10/"]), \
                        patch("keres.cli.gowitness.read_results", return_value={}), \
                        patch("keres.cli.report.collect_group", side_effect=collect):
                    self.call(self.arguments(destination) + ["--sin-barra-url"])
                self.assertEqual(len(instancias), 1)
                self.assertTrue(instancias[0].parado)                  # también si scan_subnet lanza
                self.assertTrue(pasadas)
                self.assertTrue(all((proxy or "").startswith("http://127.0.0.1:") for proxy, _, _ in pasadas))
                nombres = [registro.name for _, registro, _ in pasadas]
                if falla:
                    self.assertEqual(set(nombres), {gowitness.PROXY_LOG})   # la primera pasada aborta la subred
                else:
                    self.assertEqual(set(nombres), set(gowitness.PROXY_LOGS))
                    self.assertEqual(nombres[:3], list(gowitness.PROXY_LOGS))
                for _, registro, directorio in pasadas:
                    self.assertEqual(registro.parent, directorio)        # el registro es de la carpeta de la subred

    def test_capture_en_consola_corta_lo_no_planificado(self):
        from keres import proxy as modulo
        with tempfile.TemporaryDirectory() as temporary:
            destination, instancias = Path(temporary) / "salida", []
            excluir = Path(temporary) / "excluir.txt"
            excluir.write_text("10.99.99.99\n", encoding="utf-8")
            with self._proxy_espiado(instancias), \
                    patch("keres.cli.gowitness.find_gowitness", return_value="gw"), \
                    patch("keres.cli.gowitness.find_chrome", return_value="chrome"), \
                    patch("keres.cli.gowitness.scan_subnet"), \
                    patch("keres.cli.gowitness.read_results", return_value={}):
                self.call(self.arguments(destination) + ["--sin-barra-url", "--excluir", str(excluir)])
            alcance = instancias[0]._alcance.actual()
            self.assertEqual(modulo.decidir("192.168.77.7", alcance), modulo.FUERA)   # privada no planificada
            self.assertEqual(modulo.decidir("10.99.99.99", alcance), modulo.EXCLUIDA)
            self.assertIsNone(modulo.decidir("10.10.5.10", alcance))                   # la planificada pasa

    # --- Salida por túnel SOCKS ---

    def test_socks_fuera_de_este_equipo_no_arranca(self):
        with tempfile.TemporaryDirectory() as temporary:
            destination = Path(temporary) / "salida"
            for puerta in ("10.0.0.1:1080", "127.0.0.1", "127.0.0.1:0"):
                with self.subTest(puerta=puerta), patch("keres.cli.gowitness.scan_subnet",
                                                        side_effect=AssertionError("no debe conectar")):
                    with self.assertRaises(SystemExit):
                        self.call(self.arguments(destination) + ["--socks", puerta])
            self.assertFalse(destination.exists())

    def test_capture_con_socks_sale_por_la_puerta(self):
        falso = falso_socks(self, reenviar=False)
        for con_socks in (True, False):
            with self.subTest(con_socks=con_socks), tempfile.TemporaryDirectory() as temporary:
                destination, instancias, calls = Path(temporary) / "salida", [], []
                extra = ["--sin-barra-url"] + (["--socks", falso.texto] if con_socks else [])
                with self._proxy_espiado(instancias):
                    code, output = self.run_with(destination, self.fake_engine(calls), extra)
                self.assertIn(code, (0, 3), output)
                opciones = report.load_manifest(destination)["opciones"]
                if not con_socks:
                    self.assertIs(instancias[0]._conectar, socket.create_connection)
                    self.assertNotIn("socks", opciones)
                    continue
                self.assertEqual(opciones["socks"], falso.texto)
                self.assertIsNot(instancias[0]._conectar, socket.create_connection)
                # Se saludó a la puerta antes de las pasadas, y solo con el saludo.
                self.assertTrue(falso.recibido)
                self.assertTrue(all(item == {"saludo": b"\x05\x01\x00"} for item in falso.recibido))
                # El conectar del proxy es el del túnel: pide la IP a la puerta.
                instancias[0]._conectar(("10.10.5.10", 80), timeout=2).close()
                self.assertEqual(falso.conexiones(), [{"atyp": 1, "host": "10.10.5.10", "puerto": 80}])

    def test_tunel_caido_desde_el_principio_no_contacta_con_nadie(self):
        with tempfile.TemporaryDirectory() as temporary:
            destination = Path(temporary) / "salida"
            code, output = self.run_with(destination, AssertionError("no debe conectar"),
                                         ["--sin-barra-url", "--socks", falso_socks(self, saludo="cerrar").texto])
            self.assertEqual(code, 1, output)
            data = report.load_manifest(destination)
            self.assertEqual(data["estado"], "error")
            self.assertEqual(data["grupos"][0]["error"], cli.TUNNEL_DOWN)
            # Ninguna subred se lanzó, y todas llevan el motivo: nada queda «pendiente» en una ejecución terminada.
            for grupo in data["grupos"]:
                self.assertEqual(grupo["error"], cli.TUNNEL_DOWN)
                self.assertTrue(all(fila["error"] == cli.TUNNEL_DOWN for fila in grupo["resultados"]))

    def test_tunel_que_se_cae_a_mitad_para_y_deja_parcial(self):
        with tempfile.TemporaryDirectory() as temporary:
            destination, calls = Path(temporary) / "salida", []
            engine = self.fake_engine(calls)
            estado = {"caido": False}

            def scan(*args, **kwargs):
                engine(*args, **kwargs)
                estado["caido"] = True          # el túnel se cae justo después de la primera pasada

            def saludar(puerta, timeout=None):
                if estado["caido"]:
                    raise socks.TunelCaido("caído")

            with patch("keres.cli.socks.saludar", side_effect=saludar):
                code, output = self.run_with(destination, scan, ["--sin-barra-url", "--socks", "127.0.0.1:1080"])
            self.assertEqual(len(calls), 1, calls)        # ni esquema, ni reintento, ni más subredes
            self.assertEqual(code, 3, output)
            data = report.load_manifest(destination)
            self.assertEqual(data["estado"], "parcial")
            self.assertIn(cli.TUNNEL_DOWN, output)
            # Las subredes que ya no se lanzaron llevan el motivo en vez de quedar «pendiente».
            for grupo in data["grupos"][1:]:
                self.assertEqual(grupo["error"], cli.TUNNEL_DOWN)
                self.assertTrue(grupo["resultados"])

    def test_blocked_gorod_repeats_the_subnet_with_chromedp(self):
        with tempfile.TemporaryDirectory() as temporary:
            destination, calls, shown = Path(temporary) / "salida", [], []
            inner = self.fake_engine(calls)
            def engine(*args):
                shown.append(report.load_manifest(destination).get("aviso", ""))  # lo que ve el portal
                return inner(*args)
            code, output = self.run_with(destination, blocked_gorod(calls, engine), ["--driver", "gorod"])
            self.assertIn(LEAKLESS_REASON, shown[0])  # ya mientras se repite la subred
            # Un solo intento con gorod; esa subred y las demás van con chromedp, sin reintentos con gorod.
            self.assertEqual([c[:2] for c in calls], [("gorod", gowitness.LOG_NAME)] + [("chromedp", gowitness.LOG_NAME)] * 3)
            self.assertEqual(calls[1][2], calls[0][2])
            self.assertEqual(code, 3, output)  # el simulador deja sin imagen las HTTPS
            data = report.load_manifest(destination)
            self.assertEqual([g["estado"] for g in data["grupos"]], ["parcial", "completo", "parcial"])
            self.assertIn(LEAKLESS_REASON, data["aviso"])
            self.assertIn(data["aviso"], output)

    def test_blocked_gorod_still_tries_the_other_scheme_with_chromedp(self):
        # La pasada de esquema no es un reintento de gorod: sigue, pero con el motor efectivo.
        with tempfile.TemporaryDirectory() as temporary:
            calls = []
            def engine(binary, directory, urls, opts, urls_file=gowitness.URLS_FILE, log_name=gowitness.LOG_NAME):
                calls.append((opts["driver"], log_name, list(urls)))
                if log_name == gowitness.LOG_NAME and "http://10.10.6.20:8443/" in urls:
                    (Path(directory) / log_name).write_text(
                        'ERRO failed to witness target target=http://10.10.6.20:8443/ err="page load error net::ERR_EMPTY_RESPONSE"\n',
                        encoding="utf-8")
            self.run_with(Path(temporary) / "salida", blocked_gorod(calls, engine), ["--puertos", "8443=http", "--driver", "gorod"])
            self.assertEqual([c for c in calls if c[1] == gowitness.SCHEME_LOG],
                             [("chromedp", gowitness.SCHEME_LOG, ["https://10.10.6.20:8443/"])])

    def test_blocked_gorod_is_not_repeated_after_a_stop(self):
        with tempfile.TemporaryDirectory() as temporary:
            calls, stop = [], Path(temporary) / "parar"
            blocked = blocked_gorod(calls, self.fake_engine(calls))
            def scan(*args, **kwargs):
                stop.touch()  # el operador pide parar mientras gorod intenta arrancar
                return blocked(*args, **kwargs)
            self.run_with(Path(temporary) / "salida", scan, ["--stop-file", str(stop), "--driver", "gorod"])
            self.assertEqual([c[0] for c in calls], ["gorod"])  # sin repetir con chromedp

    def test_blocked_gorod_retry_is_tried_only_once(self):
        with tempfile.TemporaryDirectory() as temporary:
            destination, calls = Path(temporary) / "salida", []
            code, output = self.run_with(destination, blocked_gorod(calls, self.fake_engine(calls)), ["--driver", "chromedp"])
            self.assertEqual(code, 3, output)
            self.assertEqual([c[:2] for c in calls], [
                ("chromedp", gowitness.LOG_NAME), ("gorod", gowitness.RETRY_LOG),
                ("chromedp", gowitness.LOG_NAME), ("chromedp", gowitness.LOG_NAME)])
            self.assertIn(LEAKLESS_REASON, report.load_manifest(destination)["aviso"])

    def test_failed_chromedp_repeat_keeps_the_notice_and_the_error(self):
        def broken(*args):
            raise subprocess.CalledProcessError(1, ["gowitness"])
        with tempfile.TemporaryDirectory() as temporary:
            destination = Path(temporary) / "salida"
            code, output = self.run_with(destination, blocked_gorod([], broken), ["--driver", "gorod"])
            self.assertEqual(code, 1, output)
            data = report.load_manifest(destination)
            self.assertTrue(all(g["estado"] == "error" for g in data["grupos"]))
            self.assertIn(LEAKLESS_REASON, data["aviso"])

    def test_a_damaged_block_memory_never_breaks_the_capture(self):
        with tempfile.TemporaryDirectory() as temporary:
            folder = Path(temporary)
            binary, memory = folder / "gowitness.exe", folder / "gorod-bloqueado.json"
            binary.write_bytes(b"gowitness 3.2.0")
            self.assertIsNone(cli.remembered_block(str(memory), str(binary)))  # todavía no existe
            for content in ("[]", '"texto"', "{", "{}"):
                with self.subTest(content):
                    memory.write_text(content, encoding="utf-8")
                    self.assertIsNone(cli.remembered_block(str(memory), str(binary)))
            memory.write_text(json.dumps({"gowitness": gowitness.sha256_of(binary), "fecha": None, "motivo": None}), encoding="utf-8")
            notice = cli.remembered_block(str(memory), str(binary))
            self.assertIn("gorod", notice)
            self.assertNotIn("None", notice)

    def test_blocked_gorod_is_remembered_for_the_same_gowitness(self):
        with tempfile.TemporaryDirectory() as temporary:
            folder = Path(temporary)
            binary, memory = folder / "gowitness.exe", folder / "gorod-bloqueado.json"
            binary.write_bytes(b"gowitness 3.2.0")
            def run(name):
                calls = []
                code, output = self.run_with(folder / name, blocked_gorod(calls, self.fake_engine(calls)),
                                             ["--memoria-motor", str(memory), "--driver", "gorod"], binary=str(binary))
                self.assertEqual(code, 3, output)
                return [c[0] for c in calls], report.load_manifest(folder / name)
            drivers, _ = run("primera")
            self.assertEqual(drivers[0], "gorod")
            drivers, data = run("segunda")
            self.assertNotIn("gorod", drivers)
            self.assertIn(LEAKLESS_REASON, data["aviso"])
            binary.write_bytes(b"gowitness 3.2.1")  # con otro gowitness se vuelve a probar gorod
            drivers, _ = run("tercera")
            self.assertEqual(drivers[0], "gorod")

    def test_failed_binary_continues_other_groups(self):
        with tempfile.TemporaryDirectory() as temporary:
            destination = Path(temporary) / "salida"
            with patch("keres.gowitness.find_gowitness", return_value="fake"), patch("keres.gowitness.find_chrome", return_value="fake"), patch("keres.gowitness.scan_subnet", side_effect=subprocess.CalledProcessError(1, ["fake"])) as scanner:
                code, _ = self.call(self.arguments(destination))
            self.assertEqual(code, 1)
            self.assertEqual(scanner.call_count, 3)
            data = report.load_manifest(destination)
            self.assertTrue(all(g["estado"] == "error" for g in data["grupos"]))

    def test_interruption_keeps_pending_rows(self):
        with tempfile.TemporaryDirectory() as temporary:
            destination = Path(temporary) / "salida"
            with patch("keres.gowitness.find_gowitness", return_value="fake"), patch("keres.gowitness.find_chrome", return_value="fake"), patch("keres.gowitness.scan_subnet", side_effect=KeyboardInterrupt):
                code, _ = self.call(self.arguments(destination))
            self.assertEqual(code, 130)
            data = report.load_manifest(destination)
            self.assertEqual(data["estado"], "interrumpida")
            self.assertEqual(data["grupos"][1]["estado"], "pendiente")

    def test_missing_screenshot_and_corrupt_database(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            fake_database(directory, ["http://127.0.0.1:80"], missing_file=True)
            self.assertEqual(gowitness.read_results(directory / gowitness.DB_NAME), {})
            (directory / "capturas/shot-0.png").write_bytes(b"test")
            self.assertIn("http://127.0.0.1/", gowitness.read_results(directory / gowitness.DB_NAME))
            with self.assertRaises(ValueError):
                gowitness.normalize_url("http://127.0.0.1:bad/")
            (directory / gowitness.DB_NAME).write_bytes(b"not a database")
            with self.assertRaises(sqlite3.DatabaseError):
                gowitness.read_results(directory / gowitness.DB_NAME)

    def test_explicit_executable_is_absolute(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "fake-gowitness"
            path.touch()
            executable = gowitness.find_gowitness(str(path))
            self.assertTrue(Path(executable).is_absolute())

    def test_capture_errors_are_associated_with_exact_url(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            self.assertEqual(gowitness.read_errors(directory), {})
            (directory / "gowitness.log").write_text(
                'ERRO failed to witness target target=http://10.0.0.1:80/ err="page load error net::ERR_NETWORK_ACCESS_DENIED"\n'
                'ERRO failed to witness target target=https://10.0.0.1:443/ err="page load error net::ERR_CONNECTION_REFUSED"\n'
                'ERRO could not grab screenshot target=http://10.0.0.2:80/ err="context deadline exceeded"\n'
                'ERRO failed to witness target target=http://10.0.0.3:80/ err="page load error net::ERR_INVALID_AUTH_CREDENTIALS"\n'
                'unrelated startup message\n', encoding="utf-8")
            group = {"rango": "fuera_de_rango", "subred": "10.0.0.0/24", "carpeta": "subnet",
                     "objetivos": [{"ip": "10.0.0.1", "port": 80, "url": "http://10.0.0.1/"},
                                   {"ip": "10.0.0.1", "port": 443, "url": "https://10.0.0.1/"}]}
            errors = gowitness.read_errors(directory)
            self.assertIn("ERR_NETWORK_ACCESS_DENIED", errors["http://10.0.0.1/"])
            self.assertIn("ERR_CONNECTION_REFUSED", errors["https://10.0.0.1/"])
            self.assertEqual("context deadline exceeded", errors["http://10.0.0.2/"])
            self.assertIn("autenticación HTTP", errors["http://10.0.0.3/"])
            subnet = directory / "subnet"
            subnet.mkdir()
            (directory / "gowitness.log").rename(subnet / "gowitness.log")
            report.collect_group(directory, group)
            self.assertIn("ERR_NETWORK_ACCESS_DENIED", group["resultados"][0]["error"])
            self.assertIn("ERR_CONNECTION_REFUSED", group["resultados"][1]["error"])

    def test_explicit_ports_prevent_gowitness_expansion(self):
        self.assertEqual(gowitness.explicit_port("http://10.0.0.1/"), "http://10.0.0.1:80/")
        self.assertEqual(gowitness.explicit_port("https://[2001:db8::1]/"), "https://[2001:db8::1]:443/")
        self.assertEqual(gowitness.explicit_port("http://10.0.0.1:8080/"), "http://10.0.0.1:8080/")

    @unittest.skipUnless(os.name == "nt", "Compatibilidad específica de Edge en Windows")
    def test_existing_headless_chromium_is_preferred_to_edge(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            edge = root / "Microsoft/Edge/Application/msedge.exe"
            edge.parent.mkdir(parents=True)
            edge.touch()
            shells = []
            for version in (999, 1234):
                shell = root / f"ms-playwright/chromium_headless_shell-{version}/chrome-headless-shell-win64/chrome-headless-shell.exe"
                shell.parent.mkdir(parents=True)
                shell.touch()
                shells.append(shell)
            with patch.dict(os.environ, {"LOCALAPPDATA": temporary, "ProgramFiles": temporary, "ProgramFiles(x86)": temporary}):
                self.assertEqual(gowitness.find_chrome(None), str(shells[-1].resolve()))
                self.assertEqual(gowitness.find_chrome(str(edge)), str(edge.resolve()))
                for shell in shells:
                    shell.unlink()
                self.assertEqual(gowitness.find_chrome(None), str(edge.resolve()))

    @unittest.skipUnless(os.name == "nt", "Compatibilidad específica de Edge en Windows")
    def test_edge_does_not_inherit_compatibility_layer(self):
        with tempfile.TemporaryDirectory() as temporary:
            with patch.dict(os.environ, {"__COMPAT_LAYER": "DetectorsAppHealth"}):
                with patch("keres.gowitness.subprocess.run") as run:
                    gowitness.scan_subnet("fake", temporary, ["http://127.0.0.1/"], {
                        "threads": 1, "timeout": 5, "delay": 0, "format": "png", "chrome": "msedge.exe",
                    })
                self.assertNotIn("__COMPAT_LAYER", run.call_args.kwargs["env"])
                command = run.call_args.args[0]
                self.assertEqual(command[command.index("--driver") + 1], "chromedp")
                self.assertEqual(os.environ["__COMPAT_LAYER"], "DetectorsAppHealth")
                self.assertEqual((Path(temporary) / "urls.txt").read_text().strip(), "http://127.0.0.1:80/")


if __name__ == "__main__":
    unittest.main()


class ManifestWriteTests(unittest.TestCase):
    def test_manifest_is_replaced_while_the_portal_is_reading_it(self):
        # En Windows, sustituir un archivo abierto por otro falla; el motor no debe caer por ello.
        import threading
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            report.save_manifest(root, {"version": 1, "grupos": [], "estado": "en_curso"})
            reader = (root / report.MANIFEST).open(encoding="utf-8")
            timer = threading.Timer(0.3, reader.close)
            timer.start()
            try:
                report.save_manifest(root, {"version": 1, "grupos": [], "estado": "completa"})
            finally:
                timer.join()
                reader.close()
            self.assertEqual(report.load_manifest(root)["estado"], "completa")

    def test_folder_resolved_with_long_path_prefix_is_still_inside(self):
        # Windows puede resolver con \\?\ una carpeta que se está creando en ese momento.
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            real = Path.resolve
            prefixed = lambda self, strict=False: Path("\\\\?\\" + str(real(self))) if self.name == "b_24" else real(self)
            with patch.object(Path, "resolve", prefixed):
                self.assertEqual(report.inside(root, "a_17/b_24"), real(root) / "a_17" / "b_24")
                # La ruta con prefijo solo es una fuga en Windows: en POSIX `\` es un carácter más del nombre.
                for evil in ["../b_24"] + (["\\\\?\\C:\\b_24"] if os.name == "nt" else []):
                    with self.subTest(evil=evil), self.assertRaises(ValueError):
                        report.inside(root, evil)

    def test_replace_gives_up_if_the_file_stays_locked(self):
        with tempfile.TemporaryDirectory() as temporary, \
                patch("keres.report.os.replace", side_effect=PermissionError("ocupado")) as replace, \
                patch("keres.report.time.sleep"):
            with self.assertRaises(PermissionError):
                report.replace(Path(temporary) / "a", Path(temporary) / "b", attempts=3)
        self.assertEqual(replace.call_count, 3 if os.name == "nt" else 1)


class NmapOpcionTests(unittest.TestCase):
    def test_web_acepta_nmap(self):
        parser_ = cli.build_parser()
        self.assertEqual(parser_.parse_args(["web", "--nmap", "/usr/bin/nmap"]).nmap, "/usr/bin/nmap")
        self.assertIsNone(parser_.parse_args(["web"]).nmap)
