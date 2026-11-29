import socket
import struct
import threading
import time
import unittest
from unittest.mock import patch

from keres import descubrimiento, targets


def puerto_sin_nadie():
    with socket.socket() as libre:
        libre.bind(("127.0.0.1", 0))
        return libre.getsockname()[1]


class FakeDNS:
    """Servidor DNS mínimo en 127.0.0.1 para probar el modo «servidores»."""

    def __init__(self, rcode=0, answers=1, reply_id=None, other_source=False):
        self.rcode, self.answers, self.reply_id = rcode, answers, reply_id
        self.queries = []
        self.socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.socket.bind(("127.0.0.1", 0))
        # Con other_source la respuesta sale de otro puerto, como si la diera otra máquina.
        self.sender = socket.socket(socket.AF_INET, socket.SOCK_DGRAM) if other_source else self.socket
        if other_source:
            self.sender.bind(("127.0.0.1", 0))
        self.socket.settimeout(0.2)
        self.port = self.socket.getsockname()[1]
        self.running = True
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self):
        while self.running:
            try:
                data, address = self.socket.recvfrom(4096)
            except (socket.timeout, OSError):
                continue
            self.queries.append(data)
            self.sender.sendto(self.reply(data), address)

    def reply(self, data):
        query_id = self.reply_id if self.reply_id is not None else struct.unpack(">H", data[:2])[0]
        header = struct.pack(">HHHHHH", query_id, 0x8180 | self.rcode, 1, self.answers, 0, 0)
        return header + data[12:]

    def close(self):
        self.running = False
        self.thread.join(2)
        self.socket.close()
        self.sender.close()


class FakePTR(FakeDNS):
    """Servidor DNS mínimo que contesta a una consulta PTR con un nombre (o con el rcode dado)."""

    def __init__(self, name="dc.ejemplo.test", rcode=0):
        self.name = name
        super().__init__(rcode=rcode)

    def reply(self, data):
        answers = 0 if self.rcode or not self.name else 1
        header = data[:2] + struct.pack(">HHHHH", 0x8180 | self.rcode, 1, answers, 0, 0)
        reply = header + data[12:]
        if answers:
            rdata = b"".join(bytes([len(p)]) + p for p in self.name.encode().split(b".")) + b"\0"
            # Nombre comprimido (puntero a la pregunta, en el byte 12), tipo PTR, clase IN, TTL, datos.
            reply += b"\xc0\x0c" + struct.pack(">HHIH", 12, 1, 60, len(rdata)) + rdata
        return reply


class ReverseServerTests(unittest.TestCase):
    def test_asks_the_chosen_server_for_the_ptr_record(self):
        server = FakePTR()
        try:
            self.assertEqual(descubrimiento.reverse_name("192.0.2.10", "127.0.0.1", port=server.port),
                             ("dc.ejemplo.test", ""))
        finally:
            server.close()
        question = server.queries[0][12:]
        self.assertIn(b"\x0210\x012\x010\x03192\x07in-addr\x04arpa\x00", question)
        self.assertEqual(struct.unpack(">H", question[-4:-2])[0], 12)  # tipo PTR

    def test_no_such_name_is_not_an_error(self):
        server = FakePTR(rcode=3)
        try:
            self.assertEqual(descubrimiento.reverse_name("192.0.2.10", "127.0.0.1", port=server.port), ("", ""))
        finally:
            server.close()

    def test_a_refusal_or_silence_is_reported(self):
        server = FakePTR(rcode=5)
        try:
            name, error = descubrimiento.reverse_name("192.0.2.10", "127.0.0.1", port=server.port)
        finally:
            server.close()
        self.assertEqual(name, "")
        self.assertIn("consulta rechazada", error)
        free = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        free.bind(("127.0.0.1", 0))
        try:
            name, error = descubrimiento.reverse_name("192.0.2.10", "127.0.0.1", timeout=0.2,
                                                      port=free.getsockname()[1])
        finally:
            free.close()
        self.assertEqual(name, "")
        self.assertTrue(error)

    def test_a_malformed_answer_is_an_error_not_a_crash(self):
        self.assertEqual(descubrimiento._ptr_answer(struct.pack(">HHHHHH", 1, 0x8180, 0, 0, 0, 0)), "")  # sin respuestas
        with self.assertRaises(ValueError):
            descubrimiento._ptr_answer(struct.pack(">HHHHHH", 1, 0x8180, 0, 1, 0, 0) + b"\xc0\x0c")  # puntero en bucle


class ExpandTests(unittest.TestCase):
    def test_lists_usable_hosts_without_duplicates(self):
        self.assertEqual(descubrimiento.expand(["192.0.2.0/30"]), ["192.0.2.1", "192.0.2.2"])
        self.assertEqual(descubrimiento.expand(["192.0.2.5/32"]), ["192.0.2.5"])
        self.assertEqual(len(descubrimiento.expand(["192.0.2.0/24"])), 254)
        # Rangos solapados: cada dirección una sola vez y en orden.
        self.assertEqual(descubrimiento.expand(["192.0.2.0/30", "192.0.2.0/29"]),
                         ["192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4", "192.0.2.5", "192.0.2.6"])

    def test_refuses_ranges_too_large_to_sweep(self):
        for networks in (["10.0.0.0/8"], ["2001:db8::/64"], ["192.0.2.0/24", "10.0.0.0/8"]):
            with self.subTest(networks=networks), self.assertRaisesRegex(ValueError, "hasta 65.536"):
                descubrimiento.expand(networks)


class QueryTests(unittest.TestCase):
    def test_packet_is_a_single_a_record_question(self):
        packet = descubrimiento.query_packet("ejemplo.test", 0x1234)
        self.assertEqual(struct.unpack(">HHHHHH", packet[:12]), (0x1234, 0x0100, 1, 0, 0, 0))
        self.assertEqual(packet[12:], b"\x07ejemplo\x04test\x00" + struct.pack(">HH", 1, 1))
        for domain in ("", ".", "x" * 64 + ".test"):
            with self.subTest(domain=domain), self.assertRaisesRegex(ValueError, "Dominio inválido"):
                descubrimiento.query_packet(domain, 1)

    def test_detects_a_dns_server_and_reports_its_answer(self):
        server = FakeDNS()
        try:
            answered, detail, error = descubrimiento.dns_server("127.0.0.1", "ejemplo.test", 2, server.port)
        finally:
            server.close()
        self.assertEqual((answered, error), (True, ""))
        self.assertEqual(detail, "correcta; 1 respuesta(s)")

    def test_reports_refusals_as_a_server_that_answers(self):
        server = FakeDNS(rcode=5, answers=0)
        try:
            answered, detail, _ = descubrimiento.dns_server("127.0.0.1", "ejemplo.test", 2, server.port)
        finally:
            server.close()
        self.assertTrue(answered)
        self.assertEqual(detail, "consulta rechazada; 0 respuesta(s)")

    def test_ignores_replies_that_do_not_match_the_query(self):
        server = FakeDNS(reply_id=0xBEEF)
        try:
            answered, _, error = descubrimiento.dns_server("127.0.0.1", "ejemplo.test", 0.4, server.port)
        finally:
            server.close()
        self.assertEqual((answered, error), (False, ""))
        self.assertTrue(server.queries)

    def test_ignores_a_matching_reply_from_another_address(self):
        server = FakeDNS(other_source=True)
        try:
            answered, _, error = descubrimiento.dns_server("127.0.0.1", "ejemplo.test", 0.4, server.port)
        finally:
            server.close()
        self.assertEqual((answered, error), (False, ""))
        self.assertTrue(server.queries)

    def test_silence_or_closed_port_is_not_a_server(self):
        free = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        free.bind(("127.0.0.1", 0))
        port = free.getsockname()[1]
        free.close()
        self.assertEqual(descubrimiento.dns_server("127.0.0.1", "ejemplo.test", 0.4, port), (False, "", ""))


class SweepTests(unittest.TestCase):
    def test_reverse_mode_keeps_order_and_reports_progress(self):
        names = {"192.0.2.1": ("uno.test", ""), "192.0.2.2": ("", ""), "192.0.2.3": ("tres.test", "")}
        seen = []
        with patch("keres.descubrimiento.reverse_name", side_effect=lambda ip: names[ip]):
            rows = descubrimiento.sweep(list(names), "nombres", progress=lambda done, total: seen.append((done, total)))
        self.assertEqual([(row["ip"], row["nombre"], row["encontrado"]) for row in rows],
                         [("192.0.2.1", "uno.test", True), ("192.0.2.2", "", False), ("192.0.2.3", "tres.test", True)])
        self.assertEqual(sorted(seen), [(1, 3), (2, 3), (3, 3)])

    def test_delay_spaces_out_queries_even_with_several_workers(self):
        starts = []
        with patch("keres.descubrimiento.reverse_name", side_effect=lambda ip: (starts.append(time.monotonic()), ("", ""))[1]):
            descubrimiento.sweep([f"192.0.2.{n}" for n in range(1, 5)], "nombres", delay=0.05, workers=4)
        self.assertEqual(len(starts), 4)
        self.assertGreaterEqual(max(starts) - min(starts), 0.12)

    def test_cancelling_stops_the_sweep_and_keeps_what_was_done(self):
        calls = []
        with patch("keres.descubrimiento.reverse_name", side_effect=lambda ip: (calls.append(ip), ("", ""))[1]):
            rows = descubrimiento.sweep([f"192.0.2.{n}" for n in range(1, 40)], "nombres",
                                        workers=1, stop=lambda: len(calls) >= 3)
        self.assertEqual(len(rows), 3)
        self.assertLessEqual(len(calls), 4)

    def test_rejects_unknown_mode_and_invalid_domain_before_connecting(self):
        with patch("keres.descubrimiento.dns_server", side_effect=AssertionError("no consultar")):
            with self.assertRaisesRegex(ValueError, "Modo"):
                descubrimiento.sweep(["192.0.2.1"], "otro")
            with self.assertRaisesRegex(ValueError, "Dominio inválido"):
                descubrimiento.sweep(["192.0.2.1"], "servidores", "", scope=targets.Scope(["192.0.2.0/24"]))

    def test_server_mode_requires_scope_and_never_queries_outside_it(self):
        with patch("keres.descubrimiento.dns_server", side_effect=AssertionError("no consultar")),                 self.assertRaisesRegex(ValueError, "necesita el alcance"):
            descubrimiento.sweep(["192.0.2.1"], "servidores", "ejemplo.test")
        scope = targets.Scope(["192.0.2.0/30"], ["192.0.2.2"])
        queried = []
        with patch("keres.descubrimiento.dns_server",
                   side_effect=lambda ip, *args, **_: (queried.append(ip), (True, "correcta; 1 respuesta(s)", ""))[1]):
            rows = descubrimiento.sweep(["192.0.2.1", "192.0.2.2", "198.51.100.7"], "servidores", "ejemplo.test", scope=scope)
        self.assertEqual(queried, ["192.0.2.1"])
        self.assertEqual([(row["ip"], row["encontrado"], row["error"]) for row in rows], [
            ("192.0.2.1", True, ""),
            ("192.0.2.2", False, "Excluida del alcance: no se consulta"),
            ("198.51.100.7", False, "Fuera de alcance: no se consulta"),
        ])

    def test_names_against_a_server_need_the_server_in_scope(self):
        with self.assertRaisesRegex(ValueError, "necesita el alcance"):
            descubrimiento.sweep(["192.0.2.1"], "nombres", server="192.0.2.53")
        with self.assertRaisesRegex(ValueError, "no es una IP"):
            descubrimiento.sweep(["192.0.2.1"], "nombres", server="dns.ejemplo", scope=targets.Scope(["192.0.2.0/24"]))
        asked = []
        with patch("keres.descubrimiento.reverse_name",
                   side_effect=lambda ip, server=None, timeout=2.0, **_: (asked.append((ip, server)), ("x.test", ""))[1]):
            rows = descubrimiento.sweep(["192.0.2.1"], "nombres", server="192.0.2.53",
                                        scope=targets.Scope(["192.0.2.0/24"]))
            self.assertEqual(asked, [("192.0.2.1", "192.0.2.53")])
            self.assertEqual(rows[0]["nombre"], "x.test")
            asked.clear()
            rows = descubrimiento.sweep(["192.0.2.1"], "nombres", server="192.0.2.53",
                                        scope=targets.Scope(["192.0.2.0/24"], ["192.0.2.53"]))
        self.assertEqual(asked, [])  # servidor excluido: no se le pregunta nada
        self.assertFalse(rows[0]["encontrado"])
        self.assertIn("192.0.2.53", rows[0]["error"])

    def test_scope_is_checked_at_query_time_not_when_planning(self):
        # Una exclusión añadida durante el barrido se respeta en las IP que faltan.
        class LiveScope:
            rules = targets.Scope(["192.0.2.0/24"])

            def status(self, ip):
                return self.rules.status(ip)

        live, queried = LiveScope(), []

        def query(ip, *args, **_):
            queried.append(ip)
            live.rules = targets.Scope(["192.0.2.0/24"], ["192.0.2.0/24"])
            return False, "", ""

        with patch("keres.descubrimiento.dns_server", side_effect=query):
            rows = descubrimiento.sweep([f"192.0.2.{n}" for n in range(1, 5)], "servidores", "ejemplo.test",
                                        scope=live, workers=1)
        self.assertEqual(queried, ["192.0.2.1"])
        self.assertEqual([row["error"] for row in rows[1:]], ["Excluida del alcance: no se consulta"] * 3)


class TcpFront:
    """El mismo servidor falso, pero por TCP (RFC 1035 4.2.2: cada mensaje lleva delante su largo en 2 bytes)."""

    def __init__(self, fake):
        self.fake, self.queries, self.running = fake, [], True
        self.socket = socket.create_server(("127.0.0.1", 0))
        self.socket.settimeout(0.2)
        self.port = self.socket.getsockname()[1]
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    @staticmethod
    def _recv(conn, n):
        data = b""
        while len(data) < n:
            chunk = conn.recv(n - len(data))
            if not chunk:
                raise ConnectionError("cerrada")
            data += chunk
        return data

    def _serve(self):
        while self.running:
            try:
                conn, _ = self.socket.accept()
            except (socket.timeout, OSError):
                continue
            with conn:
                conn.settimeout(2)
                try:
                    data = self._recv(conn, struct.unpack(">H", self._recv(conn, 2))[0])
                    self.queries.append(data)
                    reply = self.fake.reply(data)
                    conn.sendall(struct.pack(">H", len(reply)) + reply)
                except OSError:
                    continue

    def close(self):
        self.running = False
        self.thread.join(2)
        self.socket.close()


class TcpTests(unittest.TestCase):
    """DNS por TCP, directo o con la conexión que abra `conectar`."""

    def serve(self, fake):
        front = TcpFront(fake)
        self.addCleanup(fake.close)
        self.addCleanup(front.close)
        return front

    def test_names_over_tcp(self):
        front = self.serve(FakePTR())
        self.assertEqual(descubrimiento.reverse_name("192.0.2.10", "127.0.0.1", port=front.port, tcp=True),
                         ("dc.ejemplo.test", ""))
        self.assertEqual(len(front.queries), 1)
        self.assertEqual(front.fake.queries, [])  # nada por UDP

    def test_detects_a_server_over_tcp_and_a_closed_port_is_not_one(self):
        front = self.serve(FakeDNS())
        self.assertEqual(descubrimiento.dns_server("127.0.0.1", "ejemplo.test", 2, front.port, tcp=True),
                         (True, "correcta; 1 respuesta(s)", ""))
        self.assertEqual(descubrimiento.dns_server("127.0.0.1", "ejemplo.test", 0.5, puerto_sin_nadie(), tcp=True),
                         (False, "", ""))

    def test_ignores_a_tcp_reply_that_does_not_match_the_query(self):
        front = self.serve(FakeDNS(reply_id=0xBEEF))
        self.assertEqual(descubrimiento.dns_server("127.0.0.1", "ejemplo.test", 1, front.port, tcp=True), (False, "", ""))
        self.assertTrue(front.queries)

    def test_conectar_only_carries_tcp(self):
        with self.assertRaisesRegex(ValueError, "TCP"):
            descubrimiento.reverse_name("192.0.2.10", "192.0.2.53", conectar=lambda destino, espera: None)
        with self.assertRaisesRegex(ValueError, "TCP"):
            descubrimiento.sweep(["192.0.2.1"], "servidores", "ejemplo.test", scope=targets.Scope(["192.0.2.0/24"]),
                                 conectar=lambda destino, espera: None)


class SweepTransportTests(unittest.TestCase):
    def test_names_over_tcp_need_a_server(self):
        # El resolvedor del sistema no se puede llevar por TCP ni por el túnel.
        with patch("keres.descubrimiento.reverse_name", side_effect=AssertionError("no consultar")),                 self.assertRaisesRegex(ValueError, "servidor DNS"):
            descubrimiento.sweep(["192.0.2.1"], "nombres", scope=targets.Scope(["192.0.2.0/24"]), tcp=True)

    def test_every_query_gets_the_transport(self):
        conectar, seen = (lambda destino, espera: None), []
        scope = targets.Scope(["192.0.2.0/24"])
        with patch("keres.descubrimiento.dns_server",
                   side_effect=lambda *args, **kw: (seen.append(kw), (False, "", ""))[1]):
            descubrimiento.sweep(["192.0.2.1"], "servidores", "ejemplo.test", scope=scope, tcp=True, conectar=conectar)
        with patch("keres.descubrimiento.reverse_name", side_effect=lambda *args, **kw: (seen.append(kw), ("", ""))[1]):
            descubrimiento.sweep(["192.0.2.1"], "nombres", server="192.0.2.53", scope=scope, tcp=True, conectar=conectar)
        self.assertEqual(seen, [{"tcp": True, "conectar": conectar}] * 2)

    def test_nothing_out_of_scope_is_connected_over_tcp(self):
        def prohibido(*args, **kwargs):
            raise AssertionError("no conectar")
        scope = targets.Scope(["192.0.2.0/24"], ["192.0.2.1", "192.0.2.53"])
        with patch("keres.descubrimiento.socket.create_connection", side_effect=prohibido):
            rows = descubrimiento.sweep(["192.0.2.1", "198.51.100.7"], "servidores", "ejemplo.test", scope=scope,
                                        tcp=True)
            rows += descubrimiento.sweep(["192.0.2.2"], "nombres", server="192.0.2.53", scope=scope, tcp=True)
        self.assertEqual([row["encontrado"] for row in rows], [False] * 3)
        self.assertTrue(all(row["error"] for row in rows))


if __name__ == "__main__":
    unittest.main()
