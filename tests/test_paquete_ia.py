"""Paquete para la priorización con IA: la respuesta HTTP de cada captura se guarda en la base y
el export junta, por servicio en alcance, el Nmap entero, el CPE, la captura y la respuesta."""
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from dedalo import auditoria, db, gowitness, parser
from tests.test_gowitness_fingerprint import build_gowitness_db

XML = """<?xml version="1.0"?>
<nmaprun>
  <host><status state="up"/><address addr="192.0.2.10" addrtype="ipv4"/>
    <hostnames><hostname name="web.ejemplo.test"/></hostnames>
    <ports><port protocol="tcp" portid="80"><state state="open"/>
      <service name="http" product="nginx" version="1.18.0"><cpe>cpe:/a:nginx:nginx:1.18.0</cpe></service>
      <script id="http-title" output="Panel"/></port></ports>
    <os><osmatch name="Linux 5.4" accuracy="98"/></os>
  </host>
  <host><status state="up"/><address addr="198.51.100.7" addrtype="ipv4"/>
    <ports><port protocol="tcp" portid="80"><state state="open"/>
      <service name="http" product="apache"/></port></ports>
  </host>
</nmaprun>
"""
URL = "http://192.0.2.10:80"


class PaqueteIATests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.con = db.connect(self.root)
        self.audit = auditoria.create_audit(self.con, "Cliente", "192.0.2.0/24")
        path = self.root / "lunes" / "nmap.xml"
        path.parent.mkdir()
        path.write_text(XML, encoding="utf-8")
        hosts = parser.merge([parser.parse_file(path)])
        auditoria.import_nmap(self.con, self.audit, "lunes", "Nmap lunes", hosts, [path], self.root)
        groups = [{"objetivos": [{"ip": "192.0.2.10", "port": 80, "url": URL}]}]
        self.capture = auditoria.start_capture(self.con, "lunes", {}, groups)
        self.result = self.root / "capturas" / "resultado"
        (self.result / "g1").mkdir(parents=True)
        (self.result / "g1" / "web.png").write_bytes(b"\x89PNG-ejemplo")
        self.gowitness_db = self.result / "g1" / gowitness.DB_NAME

    def tearDown(self):
        self.con.close()
        self.temp.cleanup()

    def manifest(self):
        return {"grupos": [{"carpeta": "g1", "resultados": [{
            "ip": "192.0.2.10", "puerto": 80, "url": URL, "estado": "capturada", "captura": "g1/web.png",
            "codigo_http": 200, "titulo": "Panel", "url_final": URL}]}]}

    def dump(self):
        auditoria.record_captures(self.con, self.capture, self.manifest(), self.result, self.root)

    def test_la_migracion_crea_la_tabla_de_respuestas(self):
        columnas = {r["name"] for r in self.con.execute("PRAGMA table_info(respuesta_http)")}
        self.assertTrue({"captura_id", "cabeceras", "tecnologias", "tls", "html", "html_truncado"} <= columnas)

    def test_record_captures_guarda_la_respuesta_http(self):
        build_gowitness_db(self.gowitness_db, URL)
        self.dump()
        fila = self.con.execute("SELECT * FROM respuesta_http").fetchone()
        self.assertEqual(json.loads(fila["cabeceras"])["Server"], "nginx/1.18.0")
        self.assertIn("WordPress:6.4.2", json.loads(fila["tecnologias"]))
        self.assertIn("WordPress 6.4.2", fila["html"])
        self.assertEqual(fila["html_truncado"], 0)

    def test_repetir_el_volcado_no_duplica(self):
        build_gowitness_db(self.gowitness_db, URL)
        self.dump()
        self.dump()
        self.assertEqual(self.con.execute("SELECT COUNT(*) FROM respuesta_http").fetchone()[0], 1)

    def test_sin_base_de_gowitness_no_falla_ni_guarda(self):
        self.dump()
        self.assertEqual(self.con.execute("SELECT COUNT(*) FROM respuesta_http").fetchone()[0], 0)

    def test_html_enorme_se_recorta_y_se_marca(self):
        build_gowitness_db(self.gowitness_db, URL)
        con = sqlite3.connect(self.gowitness_db)
        con.execute("UPDATE results SET html = ?", ("x" * (auditoria.MAX_HTML_GUARDADO + 500),))
        con.commit()
        con.close()
        self.dump()
        fila = self.con.execute("SELECT html, html_truncado FROM respuesta_http").fetchone()
        self.assertEqual(len(fila["html"]), auditoria.MAX_HTML_GUARDADO)
        self.assertEqual(fila["html_truncado"], 1)

    def test_web_por_servicio_da_lo_que_vio_la_captura_de_una_importacion(self):
        build_gowitness_db(self.gowitness_db, URL)
        self.dump()
        web = auditoria.web_por_servicio(self.con, "lunes")[("192.0.2.10", "tcp", 80)]
        self.assertEqual(web["codigo_http"], 200)
        self.assertEqual(web["cabeceras"]["Server"], "nginx/1.18.0")
        self.assertIn("WordPress 6.4.2", web["html"])
        self.assertEqual(auditoria.web_por_servicio(self.con, "no-existe"), {})

    def test_borrar_la_captura_borra_su_respuesta(self):
        build_gowitness_db(self.gowitness_db, URL)
        self.dump()
        with self.con:
            self.con.execute("DELETE FROM ejecucion WHERE id = ?", (self.capture,))
        self.assertEqual(self.con.execute("SELECT COUNT(*) FROM respuesta_http").fetchone()[0], 0)

    def test_paquete_junta_todo_por_servicio_en_alcance(self):
        build_gowitness_db(self.gowitness_db, URL)
        self.dump()
        paquete = auditoria.paquete_ia(self.con, self.audit, self.root)
        self.assertEqual([a["ip"] for a in paquete["activos"]], ["192.0.2.10"])
        activo = paquete["activos"][0]
        self.assertIn("Linux 5.4", activo["nmap_xml"])  # el host entero, no solo lo que Dédalo entiende
        servicio = activo["servicios"][0]
        self.assertEqual(servicio["cpe"], ["cpe:/a:nginx:nginx:1.18.0"])
        self.assertEqual(servicio["producto"], "nginx")
        self.assertEqual(servicio["captura"]["codigo_http"], 200)
        self.assertEqual(servicio["captura"]["imagen"]["ruta"], "capturas/resultado/g1/web.png")
        self.assertEqual(servicio["respuesta_http"]["cabeceras"]["Server"], "nginx/1.18.0")
        self.assertIn("WordPress 6.4.2", servicio["respuesta_http"]["html"])

    def test_paquete_no_incluye_lo_fuera_de_alcance_ni_en_el_xml(self):
        paquete = auditoria.paquete_ia(self.con, self.audit, self.root)
        texto = json.dumps(paquete)
        self.assertNotIn("198.51.100.7", texto)
        self.assertNotIn("apache", texto)

    def test_la_exclusion_gana(self):
        auditoria.update_audit(self.con, self.audit, "Cliente", "192.0.2.0/24", "192.0.2.10")
        paquete = auditoria.paquete_ia(self.con, self.audit, self.root)
        self.assertEqual(paquete["activos"], [])


if __name__ == "__main__":
    unittest.main()
