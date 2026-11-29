"""Interfaz de comandos de keres."""

from __future__ import annotations

import argparse
from dataclasses import asdict
from datetime import datetime, timezone
import ipaddress
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
from urllib.parse import urlsplit
from xml.etree.ElementTree import ParseError

from . import __version__, barra, gowitness, modelo, parser, proxy, report, socks, targets, views


def positive(value: str) -> int:
    number = int(value)
    if number < 1:
        raise argparse.ArgumentTypeError("Debe ser mayor que cero")
    return number


def nonnegative(value: str) -> int:
    number = int(value)
    if number < 0:
        raise argparse.ArgumentTypeError("No puede ser negativo")
    return number


def port_number(value: str) -> int:
    number = positive(value)
    if number > 65535:
        raise argparse.ArgumentTypeError("El puerto debe estar entre 1 y 65535")
    return number


def model_option(check):
    """Tipo de argparse a partir de una comprobación de modelo.py, que avisa con ValueError."""
    def parse(value: str) -> str:
        try:
            return check(value)
        except ValueError as exc:
            raise argparse.ArgumentTypeError(str(exc)) from exc
    return parse


def socks_door(value: str) -> tuple[str, int]:
    try:
        return socks.direccion(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from None


def build_parser() -> argparse.ArgumentParser:
    command = argparse.ArgumentParser(prog="keres", description="Capturas web desde resultados nmap, agrupadas por rango y subred.")
    command.add_argument("--version", action="version", version=__version__)
    subcommands = command.add_subparsers(dest="command", required=True)
    capture = subcommands.add_parser("capturar", help="Leer nmap y capturar sus servicios web")
    capture.add_argument("ficheros", nargs="+", help="Salidas nmap XML, grepable o normal")
    capture.add_argument("-r", "--rangos", help="Fichero con un CIDR por línea")
    capture.add_argument("--solo-rangos", action="store_true", help="Capturar solo las IP dentro de --rangos; sin rangos, ninguna")
    capture.add_argument("--excluir", help="Fichero con IP o CIDR que nunca se capturan")
    capture.add_argument("-o", "--salida", help="Carpeta nueva o vacía; por defecto salida/FECHA-HORA")
    capture.add_argument("--simular", "--dry-run", action="store_true", help="Mostrar URLs y subredes sin conectar ni crear archivos")
    capture.add_argument("--puertos", default="", help="Puertos adicionales: 8080=http,8443=https")
    capture.add_argument("--por-servicio", "--by-service", action="store_true", help="Incluir otros puertos identificados como HTTP por nmap")
    capture.add_argument("-t", "--hilos", type=positive, default=6, help="Capturas simultáneas por subred (6)")
    capture.add_argument("--timeout", type=positive, default=60, help="Tiempo máximo por URL en segundos (60)")
    capture.add_argument("--delay", type=nonnegative, default=10, help="Espera antes de capturar, segundos (10)")
    capture.add_argument("--formato", choices=["jpeg", "png"], default="jpeg")
    capture.add_argument("--pagina-completa", action="store_true", help="Capturar la página completa")
    capture.add_argument("--driver", choices=gowitness.DRIVERS, default=gowitness.DRIVERS[0],
                         help=f"Motor con el que gowitness maneja el navegador ({gowitness.DRIVERS[0]})")
    capture.add_argument("--sin-reintento", action="store_true",
                         help="No probar el otro esquema (http/https) ni reintentar con el otro motor las páginas que cargan pero no dan imagen")
    capture.add_argument("--sin-barra-url", action="store_true",
                         help="No quemar la barra con la URL en las capturas (por defecto sí se quema)")
    capture.add_argument("--socks", type=socks_door, metavar="127.0.0.1:PUERTO",
                         help="Salir por un túnel SOCKS5 de este equipo (ssh -D, ssh -R…); si no responde, no se conecta con nadie")
    capture.add_argument("--chrome", help="Ruta o nombre del ejecutable Chrome/Chromium/Edge")
    capture.add_argument("--gowitness", help="Ruta o nombre del ejecutable gowitness v3")
    capture.add_argument("--stop-file", help=argparse.SUPPRESS)
    # Alcance vigente que el portal reescribe si cambia la ficha: se relee antes de cada pasada.
    capture.add_argument("--alcance-vivo", help=argparse.SUPPRESS)
    capture.add_argument("--memoria-motor", help=argparse.SUPPRESS)

    portal = subcommands.add_parser("web", help="Operar desde el portal web local")
    portal.add_argument("--puerto", type=port_number, default=8787)
    portal.add_argument("--datos", default="portal_datos", help="Carpeta del historial y archivos subidos")
    portal.add_argument("--chrome", help="Navegador del servidor")
    portal.add_argument("--gowitness", help="Ejecutable de gowitness v3")
    portal.add_argument("--nmap", help="Ejecutable de Nmap para escanear desde el portal (por defecto, el del sistema)")
    portal.add_argument("--abrir", action="store_true", help="Abrir el portal en el navegador")
    # argparse pasa por `type` también un valor por defecto de texto: KERES_MODELO se comprueba igual.
    # Sin espacios alrededor: en cmd, «set KERES_MODELO=modelo » guarda el espacio final.
    portal.add_argument("--modelo", type=model_option(modelo.check_model),
                        default=os.environ.get("KERES_MODELO", "").strip() or modelo.DEFAULT_MODEL,
                        help="Modelo con el que se propone priorizar con IA; en el portal se puede "
                             f"elegir otro (KERES_MODELO o {modelo.DEFAULT_MODEL})")
    portal.add_argument("--ia-url", type=model_option(lambda url: modelo.check_url(url)[0]), default=modelo.IA_URL,
                        help="Servidor de IA compatible con OpenAI (Ollama, llama.cpp, LM Studio, OpenRouter…), con su /v1 "
                             f"({modelo.IA_URL}). Uno que no esté en este equipo exige https y que lo aceptes en el portal; "
                             f"la clave, si hace falta, va en la variable de entorno {modelo.CLAVE_IA_ENV}")
    portal.add_argument("--ollama", type=model_option(modelo.check_local), default=None,
                        help=f"Atajo de --ia-url para un Ollama de este equipo ({modelo.OLLAMA}): equivale a HOST/v1")
    portal.add_argument("--arrancar-ollama", action="store_true",
                        help="Si el servidor de IA es un Ollama de este equipo, está instalado y no responde, arrancarlo "
                             "en segundo plano (lo usa iniciar_portal.cmd)")
    portal.add_argument("--dns-dominio", default="example.com",
                        help="Dominio que el descubrimiento usa para sondear servidores DNS (modo servidores)")
    portal.add_argument("--catalogo", type=Path,
                        help="Fichero del catálogo de credenciales compartido; por defecto el del repo")
    portal.add_argument("--sin-internet", action="store_true",
                        help="Apagar las salidas a internet del cruce de vulnerabilidades (NVD, CISA KEV, Exploit-DB, "
                             "GitHub) y los servidores de IA que no estén en este equipo (también Claude): solo datos "
                             "locales; también con KERES_SIN_INTERNET=1")

    show = subcommands.add_parser("ver", help="Abrir el visor de una subred, un rango o todo")
    show.add_argument("salida", help="Carpeta de una ejecución")
    show.add_argument("selector", nargs="?", help="CIDR de rango/subred o fuera_de_rango; omitido = todo")
    show.add_argument("--listar", action="store_true", help="Mostrar subredes y recuentos sin arrancar el visor")
    show.add_argument("--preparar", action="store_true", help="Preparar la vista e imprimir su carpeta sin arrancar el servidor")
    show.add_argument("--host", default="127.0.0.1", help="Dirección de escucha (127.0.0.1)")
    show.add_argument("--puerto", type=port_number, default=7171)
    show.add_argument("--gowitness", help="Ruta o nombre del ejecutable gowitness v3")

    setup = subcommands.add_parser("instalar", help=f"Descargar y verificar gowitness {gowitness.VERSION} en bin/")
    setup.add_argument("--forzar", action="store_true", help="Descargar aunque ya exista en bin/")

    ldap_cmd = subcommands.add_parser("ldap", help="Consultar un controlador de dominio por LDAPS para bofhound")
    ldap_cmd.add_argument("--dc", help="IP del controlador de dominio (en alcance); no un nombre")
    ldap_cmd.add_argument("-u", "--usuario", help="Usuario del bind (usuario@dominio, DOMINIO\\usuario o un DN)")
    ldap_cmd.add_argument("-r", "--rangos", help="Fichero con el alcance (un CIDR por línea); el DC tiene que estar dentro")
    ldap_cmd.add_argument("--excluir", help="Fichero con IP o CIDR que nunca se contactan")
    ldap_cmd.add_argument("--base", help="Base de búsqueda del dominio (por defecto, la del rootDSE del DC)")
    ldap_cmd.add_argument("--filtro", help="Filtro a medida: una sola búsqueda (p. ej. '(servicePrincipalName=*)'). "
                          "Por defecto, el volcado de tres búsquedas para bofhound.")
    ldap_cmd.add_argument("--atributos", help="Atributos separados por comas (con --filtro); vacío = todos")
    ldap_cmd.add_argument("--scope", choices=("base", "un-nivel", "subarbol"), default="subarbol",
                          help="Ámbito de la búsqueda a medida (con --filtro); por defecto, subárbol")
    ldap_cmd.add_argument("--sin-objectclass", action="store_true",
                          help="No añade objectClass a --atributos. Por defecto se añade: bofhound lo necesita para "
                               "clasificar los objetos (sin él, salen como «Unknown Objects»)")
    ldap_cmd.add_argument("--biblioteca", action="store_true",
                          help="Lista las consultas de la biblioteca CRTO y sale (no conecta con nadie)")
    ldap_cmd.add_argument("--puerto", type=port_number, default=636, help="Puerto del DC (636)")
    ldap_cmd.add_argument("--sin-tls", action="store_true",
                          help="LDAP sin cifrar (p. ej. --puerto 389): usuario y contraseña viajan en claro")
    ldap_cmd.add_argument("--timeout", type=positive, default=30, help="Tiempo máximo por operación, segundos (30)")
    ldap_cmd.add_argument("-o", "--salida", help="Fichero del log (por defecto salida/ldap-FECHA-HORA.log)")
    return command


def folder_name(cidr: str) -> str:
    return cidr.replace("/", "_").replace(":", "_")


OUT_OF_LIVE_SCOPE = "Salió del alcance antes de capturarse: no se contactó."


TUNNEL_DOWN = "El túnel SOCKS dejó de responder: no se contactó con nadie más."


def in_live_scope(path: str | None, urls: list[str]) -> list[str]:
    """Las URL que el alcance vigente aún permite (docs/CONTRATOS.md 0.3, reglas 2 y 4).

    Sin fichero de alcance vivo (consola) no cambia nada. Si no se puede leer, no se contacta
    con nadie: el alcance falla en cerrado.
    """
    if not path:
        return urls
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        scope = targets.Scope(data["incluir"], data["excluir"])
        kept = [url for url in urls if scope.status(urlsplit(url).hostname) == scope.IN]
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print(f"  No se pudo leer el alcance vigente ({exc}): no se contacta con nadie.", file=sys.stderr, flush=True)
        return []
    if len(kept) < len(urls):
        print(f"  {len(urls) - len(kept)} URL ya no están en alcance: no se contactan.", flush=True)
    return kept


def plan(args) -> list[dict]:
    hosts = parser.merge([parser.parse_file(path) for path in args.ficheros])
    ranges = targets.read_networks_file(args.rangos) if args.rangos else []
    excluded = targets.read_networks_file(args.excluir) if getattr(args, "excluir", None) else []
    if getattr(args, "solo_rangos", False) or excluded:
        # El alcance se aplica aquí, justo antes de conectar (docs/CONTRATOS.md 0.3).
        scope = targets.Scope(ranges if args.solo_rangos else ["0.0.0.0/0", "::/0"], excluded)
        kept = [host for host in hosts if scope.status(host.ip) == scope.IN]
        if len(kept) < len(hosts):
            print(f"{len(hosts) - len(kept)} IP fuera de alcance o excluidas: no se capturan.", flush=True)
        hosts = kept
    return group_hosts(hosts, ranges, args.puertos, args.por_servicio)


def group_hosts(hosts, ranges, extra_ports="", by_service=False) -> list[dict]:
    mapping = {**targets.DEFAULT_PORTS, **targets.parse_port_map(extra_ports)}
    resolver = targets.SubnetResolver(ranges)
    selected = targets.select_targets(hosts, mapping, by_service)
    selected.sort(key=lambda t: (ipaddress.ip_address(t.ip).version, int(ipaddress.ip_address(t.ip)), t.port))
    grouped = {}
    for target in selected:
        range_name, subnet = resolver.resolve(target.ip)
        key = (range_name, str(subnet))
        group = grouped.setdefault(key, {
            "rango": range_name, "subred": str(subnet),
            "carpeta": f"{folder_name(range_name)}/{folder_name(str(subnet))}",
            "estado": "pendiente", "objetivos": [],
        })
        group["objetivos"].append({**asdict(target), "url": target.url})
    return list(grouped.values())


def gorod_notice(reason: str, since: str = "") -> str:
    cause = f" («{reason}»)" if reason else ""
    when = f" desde el {since[:10]}" if since else ""
    return (f"El motor gorod no puede arrancar en este equipo{when}: el sistema no deja ejecutar su "
            f"ayudante leakless{cause}. Se captura con chromedp, sin reintentos con gorod.")


def remembered_block(path: str | None, binary: str) -> str | None:
    """Aviso del bloqueo de leakless que guardó una captura anterior con este mismo gowitness."""
    if not path:
        return None
    try:
        saved = json.loads(Path(path).read_text(encoding="utf-8"))
        if saved["gowitness"] == gowitness.sha256_of(Path(binary)):
            return gorod_notice(str(saved.get("motivo") or ""), str(saved.get("fecha") or ""))
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        pass
    return None


def remember_block(path: str, binary: str, reason: str) -> None:
    # Ligado a la huella de gowitness: con otro binario se vuelve a probar gorod.
    target = Path(path)
    temporary = target.with_name(target.name + ".tmp")
    try:
        temporary.write_text(json.dumps({
            "gowitness": gowitness.sha256_of(Path(binary)),
            "fecha": datetime.now(timezone.utc).isoformat(), "motivo": reason,
        }, ensure_ascii=False, indent=2), encoding="utf-8")
        report.replace(temporary, target)
    except OSError as exc:
        print(f"  No se pudo guardar que gorod está bloqueado en {path}: {exc}", file=sys.stderr)


def capture(args) -> int:
    groups = plan(args)
    count = sum(len(g["objetivos"]) for g in groups)
    print(f"{count} URLs en {len(groups)} subredes.", flush=True)
    if args.simular:
        for group in groups:
            print(f"\n{group['rango']} -> {group['subred']}")
            for target in group["objetivos"]:
                print(f"  {target['url']}")
        return 0
    if not groups:
        print("No hay puertos web abiertos seleccionados. No se ha creado una salida.")
        return 0

    binary = gowitness.find_gowitness(args.gowitness)
    chrome = gowitness.find_chrome(args.chrome)
    opts = {"threads": args.hilos, "timeout": args.timeout, "delay": args.delay,
            "format": args.formato, "chrome": chrome, "fullpage": args.pagina_completa,
            "driver": args.driver, "retry": not args.sin_reintento}
    door = getattr(args, "socks", None)
    if door:
        opts["socks"] = socks.texto(door)   # queda en el manifiesto: esta captura salió por el túnel
    url_bar = not args.sin_barra_url
    if url_bar:
        opts["format"] = "png"  # la barra se compone como PNG; se fuerza para que sustituya a la captura
    root = Path(args.salida or ("salida/" + datetime.now().strftime("%Y%m%d-%H%M%S-%f"))).resolve()
    report.comprobar_longitud(root, report.holgura_de(groups))
    if root.exists() and (not root.is_dir() or any(root.iterdir())):
        raise ValueError(f"La salida no está vacía: {root}. Usa una carpeta nueva para no mezclar ejecuciones.")
    root.mkdir(parents=True, exist_ok=True)
    # Creación exclusiva: dos procesos no pueden reclamar la misma salida vacía.
    with (root / report.MANIFEST).open("x", encoding="utf-8") as file:
        file.write("{}")
    manifest = {"version": 1, "keres": __version__,
                "inicio": datetime.now(timezone.utc).isoformat(), "estado": "en_curso",
                "entradas": [str(Path(p).resolve()) for p in args.ficheros],
                "rangos": args.rangos, "opciones": opts, "grupos": groups}
    # Motor efectivo; el manifiesto guarda el pedido. Hay equipos cuyo antivirus no deja
    # ejecutar leakless, el ayudante de gorod: desde que se sabe, todo va con chromedp.
    engine = dict(opts)

    def use_chromedp(notice):
        engine.update(driver="chromedp", retry=False)
        manifest["aviso"] = notice
        print(notice, flush=True)

    def gorod_blocked(blocked):
        use_chromedp(gorod_notice(blocked.reason))
        report.save_manifest(root, manifest)  # el portal lo enseña sin esperar a que acabe la subred
        if args.memoria_motor:
            remember_block(args.memoria_motor, binary, blocked.reason)

    if engine["driver"] == "gorod" or engine["retry"]:
        if notice := remembered_block(args.memoria_motor, binary):
            use_chromedp(notice)
    report.write_index(root, manifest)
    print(f"Salida: {root}", flush=True)
    print(f"Navegador: {chrome}", flush=True)
    interrupted = False
    # El navegador de gowitness sale por un proxy local que corta lo excluido y lo interno fuera
    # de alcance (docs/CONTRATOS.md 0.3). El tiempo es el de gowitness menos 1 s, para que el
    # proxy dé su 502 antes de que el navegador se rinda.
    if args.alcance_vivo:
        scope_source = proxy.AlcanceVivo(args.alcance_vivo)
    else:
        ranges = targets.read_networks_file(args.rangos) if args.rangos else []
        excluded = targets.read_networks_file(args.excluir) if getattr(args, "excluir", None) else []
        scope_source = proxy.AlcanceFijo(proxy.alcance_de_consola(
            [t["ip"] for g in groups for t in g["objetivos"]], ranges, getattr(args, "solo_rangos", False), excluded))
    # Con --socks, el proxy no conecta por su cuenta: se lo pide a la puerta, con la IP ya comprobada.
    # Si la puerta no responde, la conexión falla (fallo `tunel`); nunca se va directo.
    connect = {"conectar": socks.conector(door)} if door else {}
    scope_proxy = proxy.Proxy(scope_source, max(1, opts["timeout"] - 1), **connect)
    tunnel_down = False

    def tunnel_up() -> bool:
        """Sin túnel, siempre. Con él, si la puerta responde ahora; una vez caído, ya no se lanza nada más."""
        nonlocal tunnel_down
        if door and not tunnel_down:
            try:
                socks.saludar(door)
            except socks.TunelCaido as exc:
                tunnel_down = True
                print(f"  {TUNNEL_DOWN} ({exc})", file=sys.stderr, flush=True)
        return not tunnel_down

    scope_proxy.iniciar()
    engine["proxy"] = scope_proxy.url
    try:
        for position, group in enumerate(groups, 1):
            if getattr(args, "stop_file", None) and Path(args.stop_file).exists():
                interrupted = True
                break
            # Con el túnel caído no se lanza nada más, pero cada subred se recoge con el motivo (no queda «pendiente»).
            directory = report.inside(root, group["carpeta"])
            directory.mkdir(parents=True)
            group["estado"] = "en_curso"
            report.write_index(root, manifest)
            planned = [t["url"] for t in group["objetivos"]]
            print(f"[{position}/{len(groups)}] {group['rango']} -> {group['subred']}: {len(planned)} URLs...", flush=True)
            # El alcance se recomprueba justo antes de cada pasada: puede haber cambiado desde el plan.
            urls = in_live_scope(args.alcance_vivo, planned)
            error = ""
            if urls and not tunnel_up():
                error = TUNNEL_DOWN
            try:
                if urls and not error:
                    try:
                        scope_proxy.registro(directory / gowitness.PROXY_LOG)
                        gowitness.scan_subnet(binary, directory, urls, engine)
                    except gowitness.GorodBlocked as blocked:
                        # gorod no llegó a conectar con nadie: se repite la subred, salvo que se haya pedido parar.
                        gorod_blocked(blocked)
                        if getattr(args, "stop_file", None) and Path(args.stop_file).exists():
                            raise KeyboardInterrupt from None
                        urls = in_live_scope(args.alcance_vivo, urls)  # el alcance pudo cambiar entretanto
                        if urls and tunnel_up():
                            scope_proxy.registro(directory / gowitness.PROXY_LOG)
                            gowitness.scan_subnet(binary, directory, urls, engine)
                stopping = getattr(args, "stop_file", None) and Path(args.stop_file).exists()
                # Error típico de esquema equivocado: se prueba una vez el otro esquema en el mismo
                # IP:puerto. Las candidatas salen de los objetivos (ya en alcance), no del log.
                # Va con el interruptor pedido (opts) pero con el motor efectivo (engine): no es
                # un reintento de gorod, y sigue haciendo falta aunque gorod esté bloqueado.
                alternatives = gowitness.scheme_candidates(directory, urls) if opts["retry"] and not stopping and urls else []
                alternatives = in_live_scope(args.alcance_vivo, alternatives) if alternatives else []
                if alternatives and tunnel_up():
                    print(f"  {len(alternatives)} sin respuesta; se prueban con el otro esquema (http/https)...", flush=True)
                    try:
                        scope_proxy.registro(directory / gowitness.SCHEME_PROXY_LOG)
                        gowitness.scan_subnet(binary, directory, alternatives, engine,
                                              gowitness.SCHEME_URLS, gowitness.SCHEME_LOG)
                    except gowitness.GorodBlocked as blocked:
                        gorod_blocked(blocked)
                    except (OSError, subprocess.CalledProcessError) as exc:
                        print(f"  La prueba del otro esquema no pudo completarse: {exc}. Consulta {gowitness.SCHEME_LOG}", file=sys.stderr)
                    stopping = getattr(args, "stop_file", None) and Path(args.stop_file).exists()
                retry = gowitness.retry_candidates(directory, urls + alternatives) if engine["retry"] and not stopping else []
                retry = in_live_scope(args.alcance_vivo, retry) if retry else []
                if retry and tunnel_up():
                    # La página respondió pero no hubo imagen: el otro motor a veces sí la obtiene.
                    other = gowitness.other_driver(engine["driver"])
                    print(f"  {len(retry)} sin imagen; se reintentan con el motor {other}...", flush=True)
                    try:
                        scope_proxy.registro(directory / gowitness.RETRY_PROXY_LOG)
                        gowitness.scan_subnet(binary, directory, retry, {**engine, "driver": other},
                                              gowitness.RETRY_URLS, gowitness.RETRY_LOG)
                    except gowitness.GorodBlocked as blocked:
                        gorod_blocked(blocked)
                    except (OSError, subprocess.CalledProcessError) as exc:
                        # Lo capturado en la primera pasada sigue siendo válido.
                        print(f"  El reintento no pudo completarse: {exc}. Consulta {gowitness.RETRY_LOG}", file=sys.stderr)
            except KeyboardInterrupt:
                interrupted = True
                error = "Captura interrumpida por el usuario"
            except (OSError, subprocess.CalledProcessError) as exc:
                error = f"gowitness no pudo completar esta subred: {exc}. Consulta gowitness.log"
            if url_bar and not interrupted:
                # Quemar la barra con la URL en cada imagen (una pasada de Chrome por captura).
                for fila in gowitness.read_results(directory / gowitness.DB_NAME).values():
                    try:
                        barra.componer(gowitness.screenshot_path(directory, fila["filename"]),
                                       fila["final_url"] or fila["url"], chrome)
                    except ValueError as exc:
                        print(f"  {exc}", file=sys.stderr)
            try:
                report.collect_group(root, group, error)
            except (OSError, sqlite3.Error, ValueError) as exc:
                # No presentar como correctos resultados que no podemos verificar.
                group.update(estado="error", error=f"No se pudo leer la base: {exc}", capturas=0, sin_captura=len(urls))
                group["resultados"] = [
                    {"rango": group["rango"], "subred": group["subred"], "ip": t["ip"],
                     "puerto": t["port"], "url": t["url"], "estado": "sin_captura", "error": group["error"]}
                    for t in group["objetivos"]
                ]
                (directory / "sin_captura.txt").write_text("\n".join(urls) + "\n", encoding="utf-8")
            for row in group.get("resultados", []):
                if row["url"] not in urls and row["estado"] != "capturada":
                    row["error"] = OUT_OF_LIVE_SCOPE  # no se intentó: el motivo es el alcance, no el log
            if interrupted:
                group["estado"] = "interrumpido"
            report.write_index(root, manifest)
            print(f"  {group['capturas']} capturas; {group['sin_captura']} sin captura.", flush=True)
            if group.get("error"):
                print(f"  {group['error']}", file=sys.stderr)
            if interrupted:
                break
    finally:
        scope_proxy.parar()

    shots = sum(g.get("capturas", 0) for g in groups)
    # Las que respondieron con un error HTTP y sin página no tienen nada que capturar: no hacen parcial la ejecución.
    done = shots + sum(g.get("sin_pagina", 0) for g in groups)
    has_error = any(g["estado"] == "error" for g in groups)
    if interrupted:
        manifest["estado"], code = "interrumpida", 130
    elif tunnel_down:
        # Lo capturado antes de que se cayera el túnel vale; sin nada capturado, es un error.
        manifest["estado"], code = ("parcial", 3) if shots else ("error", 1)
    else:
        manifest["estado"] = "completa" if done == count and not has_error else "parcial"
        code = 1 if has_error else (3 if done < count else 0)
    manifest["fin"] = datetime.now(timezone.utc).isoformat()
    report.write_index(root, manifest)
    print(f"Resultado: {shots}/{count} capturas. Índice: {root / 'indice.csv'}")
    print(f'Visor: python -m keres ver "{root}"')
    return code


only_this_machine = targets.is_local_host  # dirección de escucha del visor


def ldap_query(args) -> int:
    """Consulta un DC por LDAPS con bind simple y escribe el log para bofhound. El alcance se comprueba justo antes de conectar y se recomprueba en cada búsqueda."""
    import getpass
    from . import ldap, ldap_biblioteca

    if args.biblioteca:
        for e in ldap_biblioteca.biblioteca():
            attrs = ", ".join(e["atributos"]) or "*"
            print(f"[{e['seccion']}] {e['titulo']}")
            print(f"    filtro: {e['filtro']}")
            print(f"    atributos: {attrs}" + (f"  base: {e['base']}" if e["base"] else ""))
            if e["nota"]:
                print(f"    nota: {e['nota']}")
        return 0

    if not args.dc or not args.usuario or not args.rangos:
        print("Error: hacen falta --dc, --usuario y --rangos (o usa --biblioteca para ver las plantillas).",
              file=sys.stderr)
        return 2
    try:
        ipaddress.ip_address(args.dc)
    except ValueError:
        print("Error: --dc tiene que ser una IP (no un nombre): se conecta a la IP que está en alcance.", file=sys.stderr)
        return 2
    ranges = targets.read_networks_file(args.rangos)
    excluded = targets.read_networks_file(args.excluir) if args.excluir else []
    scope = targets.Scope(ranges, excluded)
    if scope.status(args.dc) != scope.IN:
        print(f"Error: {args.dc} no está en el alcance de {args.rangos}: no se conecta.", file=sys.stderr)
        return 1

    if sys.stdin.isatty():
        contrasena = getpass.getpass(f"Contraseña de {args.usuario}: ")
    else:
        contrasena = sys.stdin.readline().rstrip("\n")   # ejecuciones con la contraseña por la entrada estándar
    if not contrasena:
        print("Error: la contraseña no puede estar vacía (un bind simple sin contraseña sería anónimo).", file=sys.stderr)
        return 1

    destino = Path(args.salida) if args.salida else Path("salida") / f"ldap-{datetime.now():%Y%m%d-%H%M%S}.log"
    destino.parent.mkdir(parents=True, exist_ok=True)

    def comprobar(ip):
        if scope.status(ip) != scope.IN:
            raise ldap.FueraDeAlcance(f"{ip} dejó de estar en alcance: no se conectó.")

    tls = not args.sin_tls
    print(f"Consultando {'ldaps' if tls else 'ldap'}://{args.dc}:{args.puerto} como {args.usuario}…", file=sys.stderr)
    if tls:
        print("Aviso: no se verifica el certificado del DC; con un LDAPS sin verificar, quien esté en medio podría "
              "leer la contraseña del bind.", file=sys.stderr)
    else:
        print("Aviso: sin TLS, el usuario y la contraseña viajan sin cifrar; una VPN solo los protege dentro del "
              "túnel.", file=sys.stderr)

    if args.filtro:   # consulta a medida: una sola búsqueda, con las filas por la salida estándar
        atributos = [a.strip() for a in (args.atributos or "").replace(",", " ").split() if a.strip()]
        try:
            with open(destino, "w", encoding="utf-8", newline="\n") as salida:
                res = ldap.buscar(args.dc, args.usuario, contrasena, filtro=args.filtro, atributos=atributos,
                                  scope=ldap.ALCANCES[args.scope.replace("-", "_")], puerto=args.puerto, base=args.base,
                                  comprobar=comprobar, tls=tls, timeout=args.timeout,
                                  incluir_objectclass=not args.sin_objectclass,
                                  aviso=lambda t: print("Aviso: " + t, file=sys.stderr))
        except ldap.LdapError as exc:
            print(f"Error: {exc}  Log parcial en {destino}", file=sys.stderr)
            return 1
        for fila in res["filas"]:
            print(fila["dn"])
            for nombre, valor in fila["atributos"]:
                print(f"  {nombre}: {valor}")
        if res["truncado"]:
            print(f"(se muestran {len(res['filas'])} de {res['objetos']} objetos)", file=sys.stderr)
        print(f"{res['objetos']} objetos. Log: {destino}", file=sys.stderr)
        return 0

    try:
        with open(destino, "w", encoding="utf-8", newline="\n") as salida:
            res = ldap.consultar(args.dc, args.usuario, contrasena, salida, puerto=args.puerto, base=args.base,
                                 comprobar=comprobar, tls=tls, timeout=args.timeout,
                                 aviso=lambda t: print("Aviso: " + t, file=sys.stderr))
    except ldap.LdapError as exc:
        print(f"Error: {exc}  Log parcial en {destino}", file=sys.stderr)
        return 1
    for b in res["busquedas"]:
        estado = b["error"] or (f"{b['objetos']} objetos" + (", sin criticidad" if b["sin_criticidad"] else ""))
        print(f"  {b['nombre']}: {estado}", file=sys.stderr)
    print(f"{res['total']} objetos en total. Log: {destino}", file=sys.stderr)
    return 0


def show(args) -> int:
    root = Path(args.salida).resolve()
    manifest = report.load_manifest(root)
    groups = views.select_groups(manifest, args.selector)
    if args.listar:
        for group in groups:
            print(f"{group['rango']} -> {group['subred']}: "
                  f"{group.get('capturas', 0)}/{len(group['objetivos'])} capturas ({group['estado']})")
        return 0
    binary = gowitness.find_gowitness(args.gowitness)
    directory = views.prepare_view(binary, root, groups)
    print(f"Vista: {directory}", flush=True)
    if not args.preparar:
        host = f"[{args.host}]" if ":" in args.host else args.host
        if not only_this_machine(args.host):
            print(f"Aviso: el visor escucha en {args.host}, fuera de este equipo, y no pide contraseña: "
                  "quien llegue a esa dirección ve las capturas.", file=sys.stderr, flush=True)
        print(f"Abre http://{host}:{args.puerto} (Ctrl+C para cerrar).", flush=True)
        try:
            gowitness.serve(binary, directory, args.host, args.puerto)
        except KeyboardInterrupt:
            return 0
    return 0


def install(args) -> int:
    local = gowitness.local_binary()
    if local.is_file() and not args.forzar:
        _, expected = gowitness.release_for_this_system()
        state = "coincide con" if gowitness.sha256_of(local) == expected else "NO coincide con"
        print(f"Ya existe {local}; su SHA-256 {state} el gowitness {gowitness.VERSION} oficial. "
              "Usa --forzar para reemplazarlo.")
        return 0
    gowitness.install_gowitness()
    return 0


def avisar_variables_anteriores(entorno, salida=None) -> None:
    """Keres nace de Dédalo 1.0: sus variables DEDALO_* ya no se leen; avisa con el nombre nuevo (nunca el valor)."""
    salida = salida or sys.stderr
    for nombre in sorted(entorno):
        if nombre.startswith("DEDALO_") and "KERES_" + nombre[len("DEDALO_"):] not in entorno:
            print(f"Aviso: {nombre} ya no se usa; la variable de Keres es KERES_{nombre[len('DEDALO_'):]}.", file=salida, flush=True)


def main(argv: list[str] | None = None) -> int:
    avisar_variables_anteriores(os.environ)
    command = build_parser()
    if argv is None:
        argv = sys.argv[1:]
    # Sin argumentos, lo mismo que el doble clic en iniciar_portal.cmd: el portal, abierto y con Ollama.
    args = command.parse_args(argv or ["web", "--abrir", "--arrancar-ollama"])
    try:
        if args.command == "web":
            from .web import serve_portal
            return serve_portal(args)
        if args.command == "ldap":
            return ldap_query(args)
        if args.command == "instalar":
            return install(args)
        return capture(args) if args.command == "capturar" else show(args)
    except KeyboardInterrupt:
        print("\nInterrumpido.", file=sys.stderr)
        return 130
    except (OSError, ValueError, ParseError, sqlite3.Error, subprocess.CalledProcessError, KeyError, TypeError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
