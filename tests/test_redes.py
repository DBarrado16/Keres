import json
import unittest
from unittest.mock import patch

from keres import redes

# `tailscale status --json` inventado: IP 100.x, nombres y usuarios ficticios.
TAILSCALE = json.dumps({
    "BackendState": "Running",
    "Self": {"HostName": "auditor", "OS": "windows", "UserID": 1001, "Online": True,
             "TailscaleIPs": ["100.70.0.1", "fd7a:115c:a1e0::1"], "PrimaryRoutes": ["192.168.1.0/24"]},
    "Peer": {
        "nodekey:a": {"HostName": "portatil", "OS": "windows", "UserID": 1001, "Online": True,
                      "TailscaleIPs": ["100.70.0.2", "fd7a:115c:a1e0::2"]},
        "nodekey:b": {"HostName": "nas", "OS": "linux", "UserID": 1001, "Online": False,
                      "TailscaleIPs": ["100.70.0.3"]},
        "nodekey:c": {"HostName": "router-casa", "OS": "linux", "UserID": 1001, "Online": True,
                      "TailscaleIPs": ["100.70.0.4"], "PrimaryRoutes": ["10.20.0.0/24", "0.0.0.0/0", "::/0"]},
        "nodekey:d": {"HostName": "equipo-ana", "OS": "macOS", "UserID": 2002, "Online": True,
                      "TailscaleIPs": ["100.80.0.5"], "PrimaryRoutes": ["10.99.0.0/24"]},
        "nodekey:e": {"HostName": "servidor-ci", "OS": "linux", "UserID": 3003, "Online": True,
                      "Tags": ["tag:ci"], "TailscaleIPs": ["100.70.0.6"]},
        "nodekey:f": {"HostName": "invitado", "OS": "linux", "UserID": 4004, "Online": True,
                      "ShareeNode": True, "TailscaleIPs": ["100.90.0.7"]},
        "nodekey:g": {"HostName": "magicdns", "UserID": 1001, "Online": True, "TailscaleIPs": ["100.100.100.100"]},
    },
    "User": {"1001": {"LoginName": "auditor@ejemplo.test"}, "2002": {"LoginName": "ana@ejemplo.test"},
             "3003": {"LoginName": "tagged-devices"}},
})

IP_ROUTE = ("default via 192.168.1.1 dev eth0 proto dhcp metric 100\n"
            "0.0.0.0/1 via 10.8.0.1 dev tun0\n"
            "128.0.0.0/1 via 10.8.0.1 dev tun0\n"
            "10.8.0.0/24 dev tun0 proto kernel scope link src 10.8.0.6\n"
            "172.16.40.0/22 via 10.8.0.1 dev tun0\n"
            "10.1.2.3 via 10.8.0.1 dev tun0\n"
            "192.168.1.0/24 dev eth0 proto kernel scope link src 192.168.1.50\n"
            "10.66.0.0/16 dev wg0 scope link\n"
            "100.64.0.0/10 dev tailscale0 scope link\n"
            "blackhole 10.200.0.0/16\n"
            "224.0.0.0/4 dev tun0 scope link\n")

# ipconfig /all y route print -4 en español, con los acentos rotos como los devuelve la consola.
IPCONFIG_ALL = (
    "Configuraci�n IP de Windows\n\n"
    "   Nombre de host. . . . . . . . . : AUDITOR\n\n"
    "Adaptador de Ethernet Ethernet:\n\n"
    "   Descripci�n . . . . . . . . . . . . . . . : Intel(R) Ethernet Connection\n"
    "   Direcci�n IPv4. . . . . . . . . . . . . . : 192.168.1.50(Preferido)\n"
    "   M�scara de subred . . . . . . . . . . . . : 255.255.255.0\n"
    "   Puerta de enlace predeterminada . . . . . : 192.168.1.1\n\n"
    "Adaptador desconocido OpenVPN TAP-Windows6:\n\n"
    "   Descripci�n . . . . . . . . . . . . . . . : TAP-Windows Adapter V9\n"
    "   Direcci�n IPv4. . . . . . . . . . . . . . : 10.8.0.6(Preferido)\n"
    "   M�scara de subred . . . . . . . . . . . . : 255.255.255.0\n\n"
    "Adaptador desconocido Tailscale:\n\n"
    "   Descripci�n . . . . . . . . . . . . . . . : Tailscale Tunnel\n"
    "   Direcci�n IPv4. . . . . . . . . . . . . . : 100.70.0.1(Preferido)\n"
    "   M�scara de subred . . . . . . . . . . . . : 255.192.0.0\n")

ROUTE_PRINT = (
    "===========================================================================\n"
    "Lista de interfaces\n"
    "  7...00 ff 3a 2b 1c 0d ......TAP-Windows Adapter V9\n"
    " 12...a4 bb 6d 11 22 33 ......Intel(R) Ethernet Connection\n"
    "===========================================================================\n\n"
    "IPv4 Tabla de enrutamiento\n"
    "===========================================================================\n"
    "Rutas activas:\n"
    "Destino de red        M�scara de red   Puerta de enlace   Interfaz  M�trica\n"
    "          0.0.0.0          0.0.0.0      192.168.1.1     192.168.1.50     25\n"
    "          0.0.0.0        128.0.0.0         10.8.0.1         10.8.0.6    257\n"
    "         10.8.0.0    255.255.255.0      En v�nculo          10.8.0.6    257\n"
    "         10.8.0.6  255.255.255.255      En v�nculo          10.8.0.6    257\n"
    "       10.8.0.255  255.255.255.255      En v�nculo          10.8.0.6    257\n"
    "       100.64.0.0      255.192.0.0      En v�nculo        100.70.0.1      5\n"
    "  100.100.100.100  255.255.255.255      En v�nculo        100.70.0.1      5\n"
    "        128.0.0.0        128.0.0.0         10.8.0.1         10.8.0.6    257\n"
    "        127.0.0.0        255.0.0.0      En v�nculo         127.0.0.1    331\n"
    "      172.16.40.0    255.255.252.0         10.8.0.1         10.8.0.6    257\n"
    "         10.1.2.3  255.255.255.255         10.8.0.1         10.8.0.6    257\n"
    "      192.168.1.0    255.255.255.0      En v�nculo      192.168.1.50    281\n"
    "        224.0.0.0        240.0.0.0      En v�nculo         10.8.0.6    257\n"
    "  255.255.255.255  255.255.255.255      En v�nculo         10.8.0.6    257\n"
    "===========================================================================\n"
    "Rutas persistentes:\n"
    "  Direcci�n de red  M�scara de red  Direcci�n de puerta de enlace  M�trica\n"
    "         10.50.0.0    255.255.0.0         10.8.0.1       1\n")


def resumen(entradas):
    return [(e["red"], e["tipo"], e["nombre"], e["en_linea"], e["ajena"], e["propuesta"]) for e in entradas]

IPCONFIG = """
Adaptador de Ethernet Ethernet:
   Dirección IPv4. . . . . . . . . . . . . . : 192.168.1.50
   Máscara de subred . . . . . . . . . . . . : 255.255.255.0
Adaptador de túnel Loopback:
   Dirección IPv4. . . . . . . . . . . . . . : 127.0.0.1
   Máscara de subred . . . . . . . . . . . . : 255.0.0.0
"""

IP_ADDR = ("1: lo    inet 127.0.0.1/8 scope host lo\n"
           "2: eth0  inet 10.30.4.7/24 brd 10.30.4.255 scope global eth0\n"
           "3: eth0  inet6 fe80::1/64 scope link\n")

# ipconfig real en Windows en español: la consola suele devolver los acentos rotos
# («Dirección»→«Direcci?n», «Máscara»→«M?scara»). Las etiquetas no son fiables; el valor sí.
IPCONFIG_ACENTOS_ROTOS = (
    "Adaptador de Ethernet Ethernet:\n"
    "   Direcci�n IPv4. . . . . . . . . . . . . . : 192.168.1.41\n"
    "   M�scara de subred . . . . . . . . . . . . : 255.255.255.0\n"
    "Adaptador de t�nel Loopback:\n"
    "   Direcci�n IPv4. . . . . . . . . . . . . . : 127.0.0.1\n"
    "   M�scara de subred . . . . . . . . . . . . : 255.0.0.0\n")


class RedesTests(unittest.TestCase):
    def test_parses_ipconfig_and_drops_loopback(self):
        self.assertEqual(redes.cidrs(IPCONFIG), ["192.168.1.0/24"])

    def test_parses_ip_addr_and_drops_loopback_and_link_local(self):
        self.assertEqual(redes.cidrs(IP_ADDR), ["10.30.4.0/24"])

    def test_parses_ipconfig_even_with_garbled_accents(self):
        # La máscara se reconoce por su valor, no por la etiqueta: funciona con los acentos rotos.
        self.assertEqual(redes.cidrs(IPCONFIG_ACENTOS_ROTOS), ["192.168.1.0/24"])

    def test_detectar_returns_empty_when_the_command_fails(self):
        with patch("keres.redes._ejecutar", side_effect=OSError("no ipconfig")):
            self.assertEqual(redes.detectar(), [])


class TailscaleTests(unittest.TestCase):
    def test_lists_own_machines_and_routes_and_marks_the_rest(self):
        propias, entradas = redes.leer_tailscale(TAILSCALE)
        self.assertEqual(propias, ["100.70.0.1", "fd7a:115c:a1e0::1"])
        # Sin la IP propia, sin 100.100.100.100, sin nodos «sharee» y sin rutas por defecto (exit node).
        self.assertEqual(resumen(entradas), [
            ("100.70.0.2", "maquina", "portatil", True, False, True),
            ("100.70.0.3", "maquina", "nas", False, False, False),
            ("100.70.0.4", "maquina", "router-casa", True, False, True),
            ("100.70.0.6", "maquina", "servidor-ci", True, True, False),
            ("100.80.0.5", "maquina", "equipo-ana", True, True, False),
            ("10.20.0.0/24", "subred", "router-casa", True, False, True),
            ("10.99.0.0/24", "subred", "equipo-ana", True, True, False),
        ])
        duenos = {e["nombre"]: e["dueno"] for e in entradas if e["tipo"] == "maquina"}
        self.assertEqual(duenos["equipo-ana"], "ana@ejemplo.test")
        self.assertEqual(duenos["servidor-ci"], "tag:ci")      # un nodo etiquetado no es de nadie: va su etiqueta
        self.assertEqual(entradas[0]["so"], "windows")

    def test_a_tagged_machine_is_never_own_even_from_a_tagged_self(self):
        # Todos los nodos etiquetados comparten el mismo UserID: desde un equipo etiquetado no serían «propios».
        datos = json.loads(TAILSCALE)
        datos["Self"] |= {"UserID": 3003, "Tags": ["tag:pentest"]}
        _, entradas = redes.leer_tailscale(json.dumps(datos))
        ci = next(e for e in entradas if e["nombre"] == "servidor-ci")
        self.assertEqual((ci["ajena"], ci["propuesta"]), (True, False))

    def test_a_stopped_tailscale_detects_nothing(self):
        parado = json.loads(TAILSCALE) | {"BackendState": "Stopped"}
        self.assertEqual(redes.leer_tailscale(json.dumps(parado)), ([], []))

    def test_hostnames_are_trimmed(self):
        datos = json.loads(TAILSCALE)
        datos["Peer"]["nodekey:a"]["HostName"] = "x" * 500
        _, entradas = redes.leer_tailscale(json.dumps(datos))
        self.assertEqual(len(entradas[0]["nombre"]), 63)


class RutasVpnTests(unittest.TestCase):
    def test_linux_routes_through_vpn_interfaces(self):
        # Solo tun/wg…, sin la ruta por defecto ni su truco 0/1 + 128/1, sin multidifusión ni Tailscale.
        self.assertEqual(resumen(redes.rutas_linux(IP_ROUTE)), [
            ("10.1.2.3/32", "ruta", "tun0", True, False, True),
            ("10.8.0.0/24", "ruta", "tun0", True, False, True),
            ("10.66.0.0/16", "ruta", "wg0", True, False, True),
            ("172.16.40.0/22", "ruta", "tun0", True, False, True),
        ])

    def test_a_vpn_route_that_contains_the_tailscale_dns_is_kept(self):
        # Solo se descarta 100.100.100.100 en sí: una VPN de cliente puede empujar el 100.64.0.0/10.
        self.assertEqual([e["red"] for e in redes.rutas_linux("100.64.0.0/10 via 10.9.0.1 dev tun1\n"
                                                               "100.100.100.100 dev tun1\n")], ["100.64.0.0/10"])

    def test_windows_routes_through_vpn_adapters(self):
        # El adaptador se reconoce por su descripción; fuera la IP propia, su difusión y lo de Tailscale.
        self.assertEqual(resumen(redes.rutas_windows(IPCONFIG_ALL, ROUTE_PRINT)), [
            ("10.1.2.3/32", "ruta", "OpenVPN TAP-Windows6", True, False, True),
            ("10.8.0.0/24", "ruta", "OpenVPN TAP-Windows6", True, False, True),
            ("172.16.40.0/22", "ruta", "OpenVPN TAP-Windows6", True, False, True),
        ])


class DetectarTodoTests(unittest.TestCase):
    IPCONFIG_TAILSCALE = IPCONFIG + (
        "Adaptador desconocido Tailscale:\n"
        "   Dirección IPv4. . . . . . . . . . . . . . : 100.70.0.1\n"
        "   Máscara de subred . . . . . . . . . . . . : 255.192.0.0\n")

    def detectar(self, local, tailscale, rutas):
        with patch("keres.redes._ejecutar", return_value=local), \
                patch("keres.redes._ejecutar_tailscale", return_value=tailscale), \
                patch("keres.redes._rutas_vpn", return_value=rutas):
            return redes.detectar_todo()

    def test_drops_the_tailscale_interface_from_the_local_networks(self):
        # La interfaz de Tailscale da el /10 entero (o la IP propia): eso no se propone, lo cubre la sección VPN.
        todo = self.detectar(self.IPCONFIG_TAILSCALE, TAILSCALE, [])
        self.assertEqual(todo["redes"], ["192.168.1.0/24"])
        self.assertEqual(len(todo["vpn"]), 7)

    def test_without_tailscale_or_vpn_there_is_no_vpn_section(self):
        self.assertEqual(self.detectar(IPCONFIG, None, []), {"redes": ["192.168.1.0/24"], "vpn": []})

    def test_a_broken_tailscale_answer_is_not_an_error(self):
        self.assertEqual(self.detectar(IPCONFIG, "no es json", [])["vpn"], [])

    def test_the_network_of_a_vpn_interface_shows_only_under_vpn(self):
        # La red de tun0 sale una vez, en la sección VPN y con su origen, no también como red del equipo.
        local = IP_ADDR + "4: tun0  inet 10.8.0.6/24 scope global tun0\n"
        todo = self.detectar(local, None, redes.rutas_linux(IP_ROUTE))
        self.assertEqual(todo["redes"], ["10.30.4.0/24"])
        self.assertEqual([e["red"] for e in todo["vpn"]], ["10.1.2.3/32", "10.8.0.0/24", "10.66.0.0/16", "172.16.40.0/22"])

    def test_a_tailscale_subnet_equal_to_the_local_lan_keeps_the_lan(self):
        # El nodo de otra persona anuncia la misma red que la tuya: tu red se sigue proponiendo.
        datos = json.loads(TAILSCALE)
        datos["Peer"]["nodekey:d"]["PrimaryRoutes"] = ["192.168.1.0/24"]
        todo = self.detectar(IPCONFIG, json.dumps(datos), [])
        self.assertEqual(todo["redes"], ["192.168.1.0/24"])
        self.assertNotIn("192.168.1.0/24", [e["red"] for e in todo["vpn"]])

    def test_a_failing_route_command_still_returns_tailscale(self):
        with patch("keres.redes._ejecutar", return_value=IPCONFIG), \
                patch("keres.redes._ejecutar_tailscale", return_value=TAILSCALE), \
                patch("keres.redes._salida", side_effect=OSError("sin route")):
            self.assertEqual(len(redes.detectar_todo()["vpn"]), 7)


class TailscaleEjecutableTests(unittest.TestCase):
    def test_windows_uses_the_fixed_install_path(self):
        # Con Python de 32 bits, ProgramFiles apunta a «(x86)»; Tailscale es de 64 bits y está en ProgramW6432.
        carpetas = {"ProgramW6432": r"C:\Program Files", "ProgramFiles": r"C:\Program Files (x86)"}
        with patch("keres.redes.sys.platform", "win32"), patch.dict("os.environ", carpetas):
            self.assertEqual(redes._ruta_tailscale(), [r"C:\Program Files\Tailscale\tailscale.exe"])

    def test_linux_tries_its_own_cli_and_then_the_windows_one_from_wsl(self):
        with patch("keres.redes.sys.platform", "linux"):
            self.assertEqual(redes._ruta_tailscale(),
                             ["/usr/bin/tailscale", "/mnt/c/Program Files/Tailscale/tailscale.exe"])

    def test_no_tailscale_installed_means_no_command_run(self):
        with patch("keres.redes._ruta_tailscale", return_value=["/no/existe/tailscale"]), \
                patch("keres.redes.subprocess.run") as run:
            self.assertIsNone(redes._ejecutar_tailscale())
        run.assert_not_called()

    def test_runs_the_first_installed_cli_without_shell(self):
        with patch("keres.redes._ruta_tailscale", return_value=["/no/existe", __file__]), \
                patch("keres.redes.subprocess.run") as run:
            run.return_value.stdout = TAILSCALE
            self.assertEqual(redes._ejecutar_tailscale(), TAILSCALE)
        self.assertEqual(run.call_args.args[0], [__file__, "status", "--json"])
        self.assertNotIn("shell", run.call_args.kwargs)


if __name__ == "__main__":
    unittest.main()
