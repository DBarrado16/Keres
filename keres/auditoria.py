"""Datos de auditoría en la base: importaciones de Nmap y lo que observaron."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import ipaddress
import json
from pathlib import Path
import sqlite3
import uuid
import xml.etree.ElementTree as ET

from . import gowitness, report, targets
from . import socks as socks_modulo     # `socks` es aquí la salida de una ficha
from .parser import Host, Port

IMPORTED = "Importadas"
MAX_HTML_GUARDADO = 512 * 1024   # código fuente que se conserva por captura; el resto se corta y se marca
MAX_XML_HOST = 256 * 1024        # Nmap entero de un host en el paquete de IA


def now() -> str:
    return datetime.now(timezone.utc).isoformat()


def default_audit(con: sqlite3.Connection) -> str:
    """Auditoría de las ejecuciones del portal que no eligen otra."""
    row = con.execute("SELECT id FROM auditoria WHERE nombre = ? ORDER BY creada LIMIT 1", (IMPORTED,)).fetchone()
    if row:
        return row["id"]
    audit_id = uuid.uuid4().hex
    with con:
        con.execute("INSERT INTO auditoria (id, nombre, creada, notas) VALUES (?, ?, ?, ?)",
                    (audit_id, IMPORTED, now(), "Ejecuciones del portal sin una auditoría elegida."))
    return audit_id


def has_execution(con: sqlite3.Connection, execution_id: str) -> bool:
    return con.execute("SELECT 1 FROM ejecucion WHERE id = ?", (execution_id,)).fetchone() is not None


def _audit_name(name) -> str:
    if not isinstance(name, str) or not name.strip() or len(name.strip()) > 120:
        raise ValueError("El nombre de la ficha debe tener entre 1 y 120 caracteres")
    return name.strip()


def _scope_rules(include, exclude) -> list[tuple[str, str, str]]:
    if not isinstance(include, str) or not isinstance(exclude, str) or len(include) + len(exclude) > 512_000:
        raise ValueError("Alcance inválido o demasiado largo")
    return ([("incluir", cidr, reason) for cidr, reason in targets.parse_scope_lines(include)] +
            [("excluir", cidr, reason) for cidr, reason in targets.parse_scope_lines(exclude)])


def create_audit(con: sqlite3.Connection, name, include, exclude="") -> str:
    """Nueva ficha de cliente con su alcance; todo o nada."""
    name, rules = _audit_name(name), _scope_rules(include, exclude)
    audit_id = uuid.uuid4().hex
    with con:
        con.execute("INSERT INTO auditoria (id, nombre, creada) VALUES (?, ?, ?)", (audit_id, name, now()))
        con.executemany("INSERT INTO alcance (auditoria_id, tipo, cidr, motivo) VALUES (?, ?, ?, ?)",
                        [(audit_id, *rule) for rule in rules])
    return audit_id


def update_audit(con: sqlite3.Connection, audit_id: str, name, include, exclude="") -> None:
    """Renombra y sustituye el alcance. No borra datos: solo cambia lo que se puede contactar."""
    name, rules = _audit_name(name), _scope_rules(include, exclude)
    with con:
        if not con.execute("UPDATE auditoria SET nombre = ? WHERE id = ?", (name, audit_id)).rowcount:
            raise FileNotFoundError("Ficha no encontrada")
        con.execute("DELETE FROM alcance WHERE auditoria_id = ?", (audit_id,))
        con.executemany("INSERT INTO alcance (auditoria_id, tipo, cidr, motivo) VALUES (?, ?, ?, ?)",
                        [(audit_id, *rule) for rule in rules])


def audits(con: sqlite3.Connection) -> list[dict]:
    """Fichas con su alcance y cuántas importaciones tienen, la más reciente primero."""
    result = []
    for row in con.execute("SELECT a.id, a.nombre, a.creada, a.socks, a.socks_activo, "
                           "(SELECT COUNT(*) FROM ejecucion e WHERE e.auditoria_id = a.id "
                           "AND e.tipo = 'importacion') AS ejecuciones FROM auditoria a ORDER BY a.creada DESC"):
        rules = con.execute("SELECT tipo, cidr, motivo FROM alcance WHERE auditoria_id = ? ORDER BY id", (row["id"],)).fetchall()
        result.append({"id": row["id"], "nombre": row["nombre"], "creada": row["creada"], "ejecuciones": row["ejecuciones"],
                       "socks": row["socks"], "socks_activo": bool(row["socks_activo"]),
                       "incluir": [{"cidr": r["cidr"], "motivo": r["motivo"]} for r in rules if r["tipo"] == "incluir"],
                       "excluir": [{"cidr": r["cidr"], "motivo": r["motivo"]} for r in rules if r["tipo"] == "excluir"]})
    return result


def socks(con: sqlite3.Connection, audit_id: str) -> tuple[str, bool]:
    """(dirección, activada) de la salida por túnel SOCKS de la ficha; ('', False) si no tiene."""
    row = con.execute("SELECT socks, socks_activo FROM auditoria WHERE id = ?", (audit_id,)).fetchone()
    if row is None:
        raise FileNotFoundError("Ficha no encontrada")
    return row[0], bool(row[1])


def set_socks(con: sqlite3.Connection, audit_id: str, direccion, activo) -> None:
    """Guarda la salida SOCKS de la ficha. Solo una puerta de este equipo; activar exige dirección."""
    if not isinstance(activo, bool) or not isinstance(direccion, str):
        raise ValueError("Salida SOCKS inválida")
    texto = direccion.strip()
    if texto:
        texto = socks_modulo.texto(socks_modulo.direccion(texto))
    elif activo:
        raise ValueError("Escribe la dirección del túnel SOCKS (por ejemplo, 127.0.0.1:1080) antes de activarlo")
    with con:
        if not con.execute("UPDATE auditoria SET socks = ?, socks_activo = ? WHERE id = ?",
                           (texto, int(activo), audit_id)).rowcount:
            raise FileNotFoundError("Ficha no encontrada")


def audit_exists(con: sqlite3.Connection, audit_id: str) -> bool:
    return con.execute("SELECT 1 FROM auditoria WHERE id = ?", (audit_id,)).fetchone() is not None


def audit_of(con: sqlite3.Connection, execution_id: str) -> str | None:
    row = con.execute("SELECT auditoria_id FROM ejecucion WHERE id = ?", (execution_id,)).fetchone()
    return row["auditoria_id"] if row else None


def audits_by_execution(con: sqlite3.Connection) -> dict[str, str]:
    return {row["id"]: row["auditoria_id"] for row in con.execute("SELECT id, auditoria_id FROM ejecucion")}


def scope(con: sqlite3.Connection, audit_id: str) -> targets.Scope:
    rules = con.execute("SELECT tipo, cidr FROM alcance WHERE auditoria_id = ?", (audit_id,)).fetchall()
    return targets.Scope([r["cidr"] for r in rules if r["tipo"] == "incluir"],
                         [r["cidr"] for r in rules if r["tipo"] == "excluir"])


def _id(con, select, insert, values):
    con.execute(insert, values)
    return con.execute(select, values).fetchone()[0]


def import_nmap(con: sqlite3.Connection, audit_id: str, execution_id: str, name: str,
                hosts: list[Host], files: list[Path], root: Path, created: str | None = None,
                options: dict | None = None) -> None:
    """Registra una importación completa en una transacción: todo o nada.

    `hosts` ya viene unido con parser.merge; `files` son los Nmap originales
    guardados dentro de `root`, que quedan como evidencia con su huella.
    `options` guarda lo que el portal necesita de la ejecución (ver portal_options).
    """
    stamp = now()
    with con:
        con.execute("INSERT INTO ejecucion (id, auditoria_id, tipo, nombre, estado, opciones, creada, iniciada, terminada) "
                    "VALUES (?, ?, 'importacion', ?, 'completa', ?, ?, ?, ?)",
                    (execution_id, audit_id, name, json.dumps(options or {}, ensure_ascii=False),
                     created or stamp, stamp, stamp))
        for path in files:
            data = Path(path).read_bytes()
            con.execute("INSERT INTO evidencia (ejecucion_id, tipo, ruta, sha256, bytes, creada) VALUES (?, 'nmap', ?, ?, ?, ?)",
                        (execution_id, Path(path).resolve().relative_to(Path(root).resolve()).as_posix(),
                         hashlib.sha256(data).hexdigest(), len(data), stamp))
        for host in hosts:
            asset = _id(con, "SELECT id FROM activo WHERE auditoria_id = ? AND ip = ?",
                        "INSERT INTO activo (auditoria_id, ip) VALUES (?, ?) ON CONFLICT DO NOTHING", (audit_id, host.ip))
            con.execute("INSERT INTO observacion_activo (ejecucion_id, activo_id, nombres, scripts) VALUES (?, ?, ?, ?)",
                        (execution_id, asset, json.dumps(host.hostnames, ensure_ascii=False), json.dumps(host.scripts, ensure_ascii=False)))
            for protocol, ports in (("tcp", host.ports), ("udp", host.udp_ports)):
                for number, port in ports.items():
                    service = _id(con, "SELECT id FROM servicio WHERE activo_id = ? AND protocolo = ? AND puerto = ?",
                                  "INSERT INTO servicio (activo_id, protocolo, puerto) VALUES (?, ?, ?) ON CONFLICT DO NOTHING",
                                  (asset, protocol, number))
                    con.execute("INSERT INTO observacion (ejecucion_id, servicio_id, nombre, tunel, producto, version, detalle, cpe, scripts) "
                                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                                (execution_id, service, port.service, port.tunnel, port.product, port.version, port.extrainfo,
                                 json.dumps(port.cpe, ensure_ascii=False), json.dumps(port.scripts, ensure_ascii=False)))


def observed_hosts(con: sqlite3.Connection, execution_id: str) -> list[Host]:
    """Los hosts tal como los vio una ejecución, en el formato del parser."""
    hosts = {}
    for row in con.execute("SELECT a.id, a.ip, o.nombres, o.scripts FROM observacion_activo o "
                           "JOIN activo a ON a.id = o.activo_id WHERE o.ejecucion_id = ?", (execution_id,)):
        hosts[row["id"]] = Host(row["ip"], hostnames=json.loads(row["nombres"]), scripts=json.loads(row["scripts"]))
    for row in con.execute("SELECT s.activo_id, s.protocolo, s.puerto, o.* FROM observacion o "
                           "JOIN servicio s ON s.id = o.servicio_id WHERE o.ejecucion_id = ?", (execution_id,)):
        port = Port(row["puerto"], service=row["nombre"], tunnel=row["tunel"], product=row["producto"],
                    version=row["version"], extrainfo=row["detalle"], cpe=json.loads(row["cpe"]), scripts=json.loads(row["scripts"]))
        host = hosts[row["activo_id"]]
        (host.ports if row["protocolo"] == "tcp" else host.udp_ports)[row["puerto"]] = port
    return list(hosts.values())


def delete_execution(con: sqlite3.Connection, execution_id: str) -> None:
    """Borra una ejecución y los activos y servicios que solo ella había visto."""
    with con:
        con.execute("DELETE FROM ejecucion WHERE id = ?", (execution_id,))
        con.execute("DELETE FROM servicio WHERE NOT EXISTS (SELECT 1 FROM observacion WHERE servicio_id = servicio.id) "
                    "AND NOT EXISTS (SELECT 1 FROM captura WHERE servicio_id = servicio.id)")
        con.execute("DELETE FROM activo WHERE NOT EXISTS (SELECT 1 FROM observacion_activo WHERE activo_id = activo.id) "
                    "AND NOT EXISTS (SELECT 1 FROM servicio WHERE activo_id = activo.id)")


FINAL = {"completa", "parcial", "error", "cancelada", "interrumpida"}


def _service_id(con: sqlite3.Connection, audit_id: str, ip: str, port: int) -> int:
    row = con.execute("SELECT s.id FROM servicio s JOIN activo a ON a.id = s.activo_id "
                      "WHERE a.auditoria_id = ? AND a.ip = ? AND s.protocolo = 'tcp' AND s.puerto = ?",
                      (audit_id, ip, port)).fetchone()
    if row is None:
        raise ValueError(f"{ip}:{port}/tcp no está en el inventario de la ficha")
    return row[0]


def _derived(con: sqlite3.Connection, import_id: str, kind: str) -> sqlite3.Row | None:
    """La última ejecución de un tipo (captura, análisis) que salió de una importación, si la hay.

    «Última» por orden de inserción (rowid), no por `creada`: si el reloj del equipo retrocede,
    un análisis recién pedido no puede quedar por detrás del anterior.
    """
    return con.execute("SELECT id, estado, error FROM ejecucion WHERE origen_id = ? AND tipo = ? "
                       "ORDER BY rowid DESC LIMIT 1", (import_id, kind)).fetchone()


def capture_of(con: sqlite3.Connection, import_id: str) -> str | None:
    """La ejecución de captura que salió de una importación, si ya se lanzó."""
    row = _derived(con, import_id, "captura")
    return row["id"] if row else None


def web_por_servicio(con: sqlite3.Connection, import_id: str) -> dict[tuple[str, str, int], dict]:
    """Lo que vio la captura de una importación en cada servicio capturado: {(ip, protocolo, puerto): {codigo_http,
    titulo, cabeceras, tecnologias, tls, html}}. Solo lee la base; es lo que la priorización con IA recibe de la web."""
    capture_id = capture_of(con, import_id)
    if not capture_id:
        return {}
    found = {}
    for row in con.execute(
            "SELECT a.ip, s.protocolo, s.puerto, c.codigo_http, c.titulo, r.cabeceras, r.tecnologias, r.tls, r.html "
            "FROM captura c JOIN servicio s ON s.id = c.servicio_id JOIN activo a ON a.id = s.activo_id "
            "LEFT JOIN respuesta_http r ON r.captura_id = c.id "
            "WHERE c.ejecucion_id = ? AND c.estado = 'capturada' ORDER BY c.id", (capture_id,)):
        datos = {"codigo_http": row["codigo_http"], "titulo": row["titulo"]}
        if row["html"] is not None:
            datos.update(cabeceras=json.loads(row["cabeceras"]), tecnologias=json.loads(row["tecnologias"]),
                         tls=json.loads(row["tls"]), html=row["html"])
        found[(row["ip"], row["protocolo"], row["puerto"])] = datos
    return found


def start_capture(con: sqlite3.Connection, import_id: str, options: dict, groups: list[dict],
                  created: str | None = None) -> str:
    """Crea la ejecución de captura en cola, con cada URL planificada como pendiente.

    Cada URL queda ligada al servicio que la originó, así que desde cualquier
    imagen se llega al Nmap original (docs/MODELO_DATOS.md, Trazabilidad).
    """
    source = con.execute("SELECT auditoria_id, nombre FROM ejecucion WHERE id = ? AND tipo = 'importacion'",
                         (import_id,)).fetchone()
    if source is None:
        raise FileNotFoundError("Importación no encontrada")
    capture_id, stamp = uuid.uuid4().hex, created or now()
    with con:
        # manifiesto_registrado = 0: sus resultados aún no se han registrado (ver reconcile en web.py).
        con.execute("INSERT INTO ejecucion (id, auditoria_id, tipo, origen_id, nombre, estado, opciones, creada, "
                    "manifiesto_registrado) VALUES (?, ?, 'captura', ?, ?, 'en_cola', ?, ?, 0)",
                    (capture_id, source["auditoria_id"], import_id, source["nombre"],
                     json.dumps(options, ensure_ascii=False), stamp))
        con.executemany("INSERT INTO captura (ejecucion_id, servicio_id, url, estado) VALUES (?, ?, ?, 'pendiente')",
                        [(capture_id, _service_id(con, source["auditoria_id"], target["ip"], target["port"]), target["url"])
                         for group in groups for target in group["objetivos"]])
    return capture_id


def start_analysis(con: sqlite3.Connection, import_id: str, options: dict, created: str | None = None) -> str:
    """Crea en cola un análisis con IA de una importación.

    El último análisis completo se sigue mostrando hasta que este termine bien (finish_analysis);
    los intentos que fallaron o se interrumpieron ya no hacen falta.
    """
    source = con.execute("SELECT auditoria_id, nombre FROM ejecucion WHERE id = ? AND tipo = 'importacion'",
                         (import_id,)).fetchone()
    if source is None:
        raise FileNotFoundError("Importación no encontrada")
    analysis_id = uuid.uuid4().hex
    with con:
        con.execute("DELETE FROM ejecucion WHERE origen_id = ? AND tipo = 'analisis' AND estado <> 'completa'",
                    (import_id,))
        con.execute("INSERT INTO ejecucion (id, auditoria_id, tipo, origen_id, nombre, estado, opciones, creada) "
                    "VALUES (?, ?, 'analisis', ?, ?, 'en_cola', ?, ?)",
                    (analysis_id, source["auditoria_id"], import_id, source["nombre"],
                     json.dumps(options, ensure_ascii=False), created or now()))
    return analysis_id


def begin_analysis(con: sqlite3.Connection, analysis_id: str) -> bool:
    """Pasa a en curso un análisis que sigue en cola; False si entretanto se canceló o se sustituyó."""
    with con:
        return _set_state(con, analysis_id, "en_curso", only_from="en_cola")


def stop_analysis(con: sqlite3.Connection, import_id: str) -> str | None:
    """Cancela el análisis en cola de una importación o pide que pare el que está en curso.

    Devuelve el estado nuevo (`cancelada` o `deteniendo`), o None si no había ninguno en marcha.
    Uno en curso termina la pregunta del host actual; el hilo de la cola lo cierra después.
    """
    row = _derived(con, import_id, "analisis")
    if row is None:
        return None
    with con:
        if _set_state(con, row["id"], "cancelada", "Se canceló antes de empezar.", only_from="en_cola"):
            return "cancelada"
        if _set_state(con, row["id"], "deteniendo", only_from="en_curso"):
            return "deteniendo"
    return None


def analysis_status(con: sqlite3.Connection, import_id: str) -> dict | None:
    """Estado y error del último análisis pedido de una importación, o None si no se pidió ninguno."""
    row = _derived(con, import_id, "analisis")
    return {"estado": row["estado"], "error": row["error"]} if row else None


def close_interrupted_analyses(con: sqlite3.Connection) -> None:
    """Al arrancar, un análisis que seguía en cola, en curso o parando se quedó a medias al cerrarse el portal."""
    with con:
        con.execute("UPDATE ejecucion SET estado = 'interrumpida', terminada = ?, "
                    "error = 'El portal se cerró antes de terminar el análisis.' "
                    "WHERE tipo IN ('analisis', 'credenciales', 'descubrimiento', 'version', 'vuln') AND estado IN ('en_cola', 'en_curso', 'deteniendo')", (now(),))


def finish_analysis(con: sqlite3.Connection, analysis_id: str, rows: list[dict]) -> None:
    """Guarda lo que el análisis dijo de cada activo, lo da por completo y solo entonces sustituye al anterior.

    Todo en una transacción: si algo falla, sigue valiendo el último análisis completo.
    Una IP que no es de su ficha se ignora.
    """
    with con:
        for row in rows:
            con.execute("INSERT INTO prioridad (ejecucion_id, activo_id, orden, rol, nivel, motivo, siguiente) "
                        "SELECT e.id, a.id, ?, ?, ?, ?, ? FROM ejecucion e "
                        "JOIN activo a ON a.auditoria_id = e.auditoria_id AND a.ip = ? WHERE e.id = ?",
                        (row["orden"], row["rol"], row["nivel"], row["motivo"], row["siguiente"], row["ip"], analysis_id))
        _set_state(con, analysis_id, "completa")
        con.execute("DELETE FROM ejecucion WHERE tipo = 'analisis' AND id <> ? "
                    "AND origen_id = (SELECT origen_id FROM ejecucion WHERE id = ?)", (analysis_id, analysis_id))


def priorities(con: sqlite3.Connection, import_id: str) -> list[dict]:
    """Lo que dijo el análisis de una importación, en el orden en que se muestra.

    Solo los activos en el alcance vigente: si se excluye uno después, la exclusión gana.
    """
    rows = [dict(row) for row in con.execute(
        "SELECT a.ip, p.rol, p.nivel, p.motivo, p.siguiente FROM prioridad p "
        "JOIN ejecucion e ON e.id = p.ejecucion_id JOIN activo a ON a.id = p.activo_id "
        "WHERE e.origen_id = ? AND e.tipo = 'analisis' ORDER BY p.orden", (import_id,))]
    if not rows:
        return rows
    current = scope(con, audit_of(con, import_id))
    return [row for row in rows if current.status(row["ip"]) == current.IN]


def start_version(con: sqlite3.Connection, import_id: str, options: dict, created: str | None = None) -> str:
    """Crea en cola una detección de versión de una importación; la última completa se conserva hasta que esta termine bien."""
    source = con.execute("SELECT auditoria_id, nombre FROM ejecucion WHERE id = ? AND tipo = 'importacion'",
                         (import_id,)).fetchone()
    if source is None:
        raise FileNotFoundError("Importación no encontrada")
    version_id = uuid.uuid4().hex
    with con:
        con.execute("DELETE FROM ejecucion WHERE origen_id = ? AND tipo = 'version' AND estado <> 'completa'",
                    (import_id,))
        con.execute("INSERT INTO ejecucion (id, auditoria_id, tipo, origen_id, nombre, estado, opciones, creada) "
                    "VALUES (?, ?, 'version', ?, ?, 'en_cola', ?, ?)",
                    (version_id, source["auditoria_id"], import_id, source["nombre"],
                     json.dumps(options, ensure_ascii=False), created or now()))
    return version_id


def begin_version(con: sqlite3.Connection, version_id: str) -> bool:
    """Pasa a en curso una detección que sigue en cola; False si entretanto se canceló o se sustituyó."""
    with con:
        return _set_state(con, version_id, "en_curso", only_from="en_cola")


def stop_version(con: sqlite3.Connection, import_id: str) -> str | None:
    """Cancela la detección en cola de una importación o pide que pare la que está en curso."""
    row = _derived(con, import_id, "version")
    if row is None:
        return None
    with con:
        if _set_state(con, row["id"], "cancelada", "Se canceló antes de empezar.", only_from="en_cola"):
            return "cancelada"
        if _set_state(con, row["id"], "deteniendo", only_from="en_curso"):
            return "deteniendo"
    return None


def version_status(con: sqlite3.Connection, import_id: str) -> dict | None:
    """Estado y error de la última detección pedida de una importación, o None si no se pidió ninguna."""
    row = _derived(con, import_id, "version")
    return {"estado": row["estado"], "error": row["error"]} if row else None


def captured_services(con: sqlite3.Connection, capture_id: str) -> list[dict]:
    """Servicios capturados con éxito de una ejecución de captura: {servicio_id, url}."""
    return [{"servicio_id": row["servicio_id"], "url": row["url"]} for row in con.execute(
        "SELECT servicio_id, url FROM captura WHERE ejecucion_id = ? AND estado = 'capturada' ORDER BY id",
        (capture_id,))]


def finish_version(con: sqlite3.Connection, version_id: str, filas: list[dict]) -> None:
    """Guarda las lecturas de cada servicio, la da por completa y solo entonces sustituye a la anterior.

    Todo en una transacción: si algo falla, sigue valiendo la última detección completa. Un servicio
    que no es de su auditoría se ignora (el JOIN no casa).
    """
    with con:
        for fila in filas:
            con.execute("INSERT INTO deteccion (ejecucion_id, servicio_id, origen, producto, version, confianza, detalle) "
                        "SELECT e.id, s.id, ?, ?, ?, ?, ? FROM ejecucion e "
                        "JOIN servicio s ON s.id = ? JOIN activo a ON a.id = s.activo_id AND a.auditoria_id = e.auditoria_id "
                        "WHERE e.id = ?",
                        (fila["origen"], fila["producto"], fila.get("version", ""), fila.get("confianza"),
                         fila.get("detalle", ""), fila["servicio_id"], version_id))
        _set_state(con, version_id, "completa")
        con.execute("DELETE FROM ejecucion WHERE tipo = 'version' AND id <> ? "
                    "AND origen_id = (SELECT origen_id FROM ejecucion WHERE id = ?)", (version_id, version_id))


def version_readings(con: sqlite3.Connection, import_id: str) -> dict[str, list[dict]]:
    """Las lecturas de producto/versión de una importación, agrupadas por «ip:puerto»; solo en alcance vigente."""
    filas = [dict(row) for row in con.execute(
        "SELECT a.ip, s.puerto, d.origen, d.producto, d.version, d.confianza FROM deteccion d "
        "JOIN ejecucion e ON e.id = d.ejecucion_id JOIN servicio s ON s.id = d.servicio_id "
        "JOIN activo a ON a.id = s.activo_id WHERE e.origen_id = ? AND e.tipo = 'version' ORDER BY d.id", (import_id,))]
    if not filas:
        return {}
    current = scope(con, audit_of(con, import_id))
    salida: dict[str, list[dict]] = {}
    for fila in filas:
        if current.status(fila["ip"]) != current.IN:
            continue
        salida.setdefault(f"{fila['ip']}:{fila['puerto']}", []).append(
            {"origen": fila["origen"], "producto": fila["producto"], "version": fila["version"],
             "confianza": fila["confianza"]})
    return salida


def start_vuln(con, import_id: str, options: dict, created: str | None = None) -> str:
    """Crea en cola un cruce de vulnerabilidades; el último completo se conserva hasta que este termine bien."""
    source = con.execute("SELECT auditoria_id, nombre FROM ejecucion WHERE id = ? AND tipo = 'importacion'",
                         (import_id,)).fetchone()
    if source is None:
        raise FileNotFoundError("Importación no encontrada")
    vuln_id = uuid.uuid4().hex
    with con:
        con.execute("DELETE FROM ejecucion WHERE origen_id = ? AND tipo = 'vuln' AND estado <> 'completa'", (import_id,))
        con.execute("INSERT INTO ejecucion (id, auditoria_id, tipo, origen_id, nombre, estado, opciones, creada) "
                    "VALUES (?, ?, 'vuln', ?, ?, 'en_cola', ?, ?)",
                    (vuln_id, source["auditoria_id"], import_id, source["nombre"],
                     json.dumps(options, ensure_ascii=False), created or now()))
    return vuln_id


def begin_vuln(con, vuln_id: str) -> bool:
    """Pasa a en curso un cruce que sigue en cola; False si entretanto se canceló o se sustituyó."""
    with con:
        return _set_state(con, vuln_id, "en_curso", only_from="en_cola")


def stop_vuln(con, import_id: str) -> str | None:
    """Cancela el cruce en cola de una importación o pide que pare el que está en curso."""
    row = _derived(con, import_id, "vuln")
    if row is None:
        return None
    with con:
        if _set_state(con, row["id"], "cancelada", "Se canceló antes de empezar.", only_from="en_cola"):
            return "cancelada"
        if _set_state(con, row["id"], "deteniendo", only_from="en_curso"):
            return "deteniendo"
    return None


def vuln_status(con, import_id: str) -> dict | None:
    """Estado y error del último cruce pedido de una importación, o None si no se pidió ninguno."""
    row = _derived(con, import_id, "vuln")
    return {"estado": row["estado"], "error": row["error"]} if row else None


def vuln_services(con, import_id: str) -> list[dict]:
    """Los servicios que vio una importación, con lo que hace falta para sacar sus CPE.

    {servicio_id, ip, protocolo, puerto, cpe (los de Nmap), lecturas}. `lecturas` son las de la última detección
    de versión completa ({producto, version, confianza}); qué confianza basta lo decide quien llama. No mira el
    alcance: eso lo recomprueba en vivo quien vaya a conectar.
    """
    lecturas: dict[int, list[dict]] = {}
    for row in con.execute(
            "SELECT d.servicio_id, d.producto, d.version, d.confianza FROM deteccion d JOIN ejecucion e ON e.id = d.ejecucion_id "
            "WHERE e.origen_id = ? AND e.tipo = 'version' AND e.estado = 'completa' ORDER BY d.id", (import_id,)):
        lecturas.setdefault(row["servicio_id"], []).append(
            {"producto": row["producto"], "version": row["version"], "confianza": row["confianza"]})
    servicios = []
    for row in con.execute(
            "SELECT s.id, a.ip, s.protocolo, s.puerto, o.cpe FROM observacion o JOIN servicio s ON s.id = o.servicio_id "
            "JOIN activo a ON a.id = s.activo_id WHERE o.ejecucion_id = ? ORDER BY a.ip, s.protocolo, s.puerto", (import_id,)):
        servicios.append({"servicio_id": row["id"], "ip": row["ip"], "protocolo": row["protocolo"], "puerto": row["puerto"],
                          "cpe": json.loads(row["cpe"]), "lecturas": lecturas.get(row["id"], [])})
    return servicios


def finish_vuln(con, vuln_id: str, filas: list[dict]) -> None:
    """Guarda lo hallado en cada servicio, da el cruce por completo y solo entonces sustituye al anterior.

    `filas` = [{servicio_id, estado ("ok" | "sin_datos"), vulns: [{cve, severidad, exploit_nivel, enlaces_exploit,
    origen_cpe, fuente_cpe}]}]. Un servicio sin CVE (o sin datos) guarda una fila con `cve_id` vacío que lleva su `estado`:
    así «se miró y está limpio» (ok) no se confunde con «no se pudo mirar» (sin_datos) ni con «no se cruzó» (sin filas).
    Todo en una transacción; un servicio que no es de su auditoría se ignora (el JOIN no casa).
    """
    insert = ("INSERT INTO vulnerabilidad (ejecucion_id, servicio_id, cve_id, severidad, exploit_nivel, enlaces, origen_cpe, "
              "fuente_cpe, estado) SELECT e.id, s.id, ?, ?, ?, ?, ?, ?, ? FROM ejecucion e JOIN servicio s ON s.id = ? "
              "JOIN activo a ON a.id = s.activo_id AND a.auditoria_id = e.auditoria_id WHERE e.id = ?")
    vacia = {"cve": "", "severidad": "", "exploit_nivel": "", "enlaces_exploit": [], "origen_cpe": "", "fuente_cpe": ""}
    with con:
        for fila in filas:
            for vuln in fila.get("vulns") or [vacia]:
                con.execute(insert, (vuln["cve"], vuln.get("severidad", ""), vuln.get("exploit_nivel", ""),
                                     json.dumps(vuln.get("enlaces_exploit", []), ensure_ascii=False),
                                     vuln.get("origen_cpe", ""), vuln.get("fuente_cpe", ""), fila["estado"],
                                     fila["servicio_id"], vuln_id))
        _set_state(con, vuln_id, "completa")
        con.execute("DELETE FROM ejecucion WHERE tipo = 'vuln' AND id <> ? "
                    "AND origen_id = (SELECT origen_id FROM ejecucion WHERE id = ?)", (vuln_id, vuln_id))


def vuln_results(con, import_id: str) -> list[dict]:
    """Lo que dio el último cruce de una importación, por servicio; solo activos en el alcance vigente.

    {ip, protocolo, puerto, estado ("ok" | "sin_datos"), vulns: [{cve, severidad, exploit_nivel, enlaces_exploit,
    cpe, fuente_cpe}]}, con `cpe` el que se cruzó y `fuente_cpe` de dónde salió (nmap o deteccion). Un servicio que no
    se cruzó no aparece.
    """
    servicios: dict[int, dict] = {}
    for row in con.execute(
            "SELECT v.servicio_id, a.ip, s.protocolo, s.puerto, v.cve_id, v.severidad, v.exploit_nivel, v.enlaces, "
            "v.origen_cpe, v.fuente_cpe, v.estado FROM vulnerabilidad v JOIN ejecucion e ON e.id = v.ejecucion_id "
            "JOIN servicio s ON s.id = v.servicio_id JOIN activo a ON a.id = s.activo_id "
            "WHERE e.origen_id = ? AND e.tipo = 'vuln' ORDER BY v.id", (import_id,)):
        servicio = servicios.setdefault(row["servicio_id"], {
            "ip": row["ip"], "protocolo": row["protocolo"], "puerto": row["puerto"], "estado": row["estado"], "vulns": []})
        if row["cve_id"]:
            servicio["vulns"].append({"cve": row["cve_id"], "severidad": row["severidad"], "exploit_nivel": row["exploit_nivel"],
                                      "enlaces_exploit": json.loads(row["enlaces"]), "cpe": row["origen_cpe"],
                                      "fuente_cpe": row["fuente_cpe"]})
    if not servicios:
        return []
    current = scope(con, audit_of(con, import_id))
    return [s for s in servicios.values() if current.status(s["ip"]) == current.IN]


def start_credential_test(con, import_id: str, options: dict, created: str | None = None) -> str:
    """Crea en cola una prueba de credenciales; el último intento completo se conserva hasta que esta termine bien."""
    source = con.execute("SELECT auditoria_id, nombre FROM ejecucion WHERE id = ? AND tipo = 'importacion'",
                         (import_id,)).fetchone()
    if source is None:
        raise FileNotFoundError("Importación no encontrada")
    test_id = uuid.uuid4().hex
    with con:
        con.execute("DELETE FROM ejecucion WHERE origen_id = ? AND tipo = 'credenciales' AND estado <> 'completa'",
                    (import_id,))
        con.execute("INSERT INTO ejecucion (id, auditoria_id, tipo, origen_id, nombre, estado, opciones, creada) "
                    "VALUES (?, ?, 'credenciales', ?, ?, 'en_cola', ?, ?)",
                    (test_id, source["auditoria_id"], import_id, source["nombre"],
                     json.dumps(options, ensure_ascii=False), created or now()))
    return test_id


def begin_credential_test(con, test_id: str) -> bool:
    with con:
        return _set_state(con, test_id, "en_curso", only_from="en_cola")


def stop_credential_test(con, import_id: str) -> str | None:
    row = _derived(con, import_id, "credenciales")
    if row is None:
        return None
    with con:
        if _set_state(con, row["id"], "cancelada", "Se canceló antes de empezar.", only_from="en_cola"):
            return "cancelada"
        if _set_state(con, row["id"], "deteniendo", only_from="en_curso"):
            return "deteniendo"
    return None


def credential_status(con, import_id: str) -> dict | None:
    row = _derived(con, import_id, "credenciales")
    return {"estado": row["estado"], "error": row["error"]} if row else None


def finish_credential_test(con, test_id: str, rows: list[dict]) -> None:
    """Guarda los resultados, da la prueba por completa y solo entonces sustituye a la anterior, en una transacción."""
    with con:
        for row in rows:
            con.execute("INSERT INTO credencial_resultado (ejecucion_id, activo_id, orden, puerto, protocolo, servicio, "
                        "estado, usuario, clave, detalle) SELECT e.id, a.id, ?, ?, ?, ?, ?, ?, ?, ? FROM ejecucion e "
                        "JOIN activo a ON a.auditoria_id = e.auditoria_id AND a.ip = ? WHERE e.id = ?",
                        (row["orden"], row["puerto"], row["protocolo"], row["servicio"], row["estado"],
                         row["usuario"], row["clave"], row["detalle"], row["ip"], test_id))
        _set_state(con, test_id, "completa")
        con.execute("DELETE FROM ejecucion WHERE tipo = 'credenciales' AND id <> ? "
                    "AND origen_id = (SELECT origen_id FROM ejecucion WHERE id = ?)", (test_id, test_id))


def credential_results(con, import_id: str) -> list[dict]:
    """Lo que dieron las pruebas de una importación, en orden; solo activos en el alcance vigente."""
    rows = [dict(r) for r in con.execute(
        "SELECT a.ip, r.puerto, r.protocolo, r.servicio, r.estado, r.usuario, r.clave, r.detalle "
        "FROM credencial_resultado r JOIN ejecucion e ON e.id = r.ejecucion_id JOIN activo a ON a.id = r.activo_id "
        "WHERE e.origen_id = ? AND e.tipo = 'credenciales' ORDER BY r.orden", (import_id,))]
    if not rows:
        return rows
    current = scope(con, audit_of(con, import_id))
    return [r for r in rows if current.status(r["ip"]) == current.IN]


def start_discovery(con, audit_id: str, options: dict, nombre: str, created: str | None = None) -> str:
    """Crea en cola un descubrimiento DNS de la ficha (`origen_id` NULL: no cuelga de una importación).

    Los anteriores que no terminaron bien se borran (no guardaron nada); los completos se quedan, porque sus nombres
    siguen valiendo: uno nuevo sobre otros rangos no borra lo de los demás."""
    if not audit_exists(con, audit_id):
        raise FileNotFoundError("Ficha no encontrada")
    disc_id = uuid.uuid4().hex
    with con:
        con.execute("DELETE FROM ejecucion WHERE auditoria_id = ? AND tipo = 'descubrimiento' AND origen_id IS NULL "
                    "AND estado NOT IN ('completa', 'en_cola', 'en_curso', 'deteniendo')", (audit_id,))
        con.execute("INSERT INTO ejecucion (id, auditoria_id, tipo, origen_id, nombre, estado, opciones, creada) "
                    "VALUES (?, ?, 'descubrimiento', NULL, ?, 'en_cola', ?, ?)",
                    (disc_id, audit_id, nombre, json.dumps(options, ensure_ascii=False), created or now()))
    return disc_id


def begin_discovery(con, disc_id: str) -> bool:
    with con:
        return _set_state(con, disc_id, "en_curso", only_from="en_cola")


def discovery_of(con, audit_id: str) -> dict | None:
    """El último descubrimiento DNS de la ficha: `{id, nombre, estado, error, opciones, terminada, encontrados}`."""
    row = con.execute("SELECT id, nombre, estado, error, opciones, terminada FROM ejecucion WHERE auditoria_id = ? "
                      "AND tipo = 'descubrimiento' AND origen_id IS NULL ORDER BY creada DESC, rowid DESC LIMIT 1",
                      (audit_id,)).fetchone()
    if row is None:
        return None
    encontrados = con.execute("SELECT (SELECT COUNT(*) FROM observacion_activo WHERE ejecucion_id = ?) + "
                              "(SELECT COUNT(*) FROM observacion WHERE ejecucion_id = ?)", (row["id"], row["id"])).fetchone()[0]
    return {"id": row["id"], "nombre": row["nombre"], "estado": row["estado"], "error": row["error"],
            "opciones": json.loads(row["opciones"]), "terminada": row["terminada"], "encontrados": encontrados}


def discovery_status(con, disc_id: str) -> dict | None:
    """Estado, error y opciones de un descubrimiento por su id; None si ya no existe."""
    row = con.execute("SELECT estado, error, opciones FROM ejecucion WHERE id = ? AND tipo = 'descubrimiento'",
                      (disc_id,)).fetchone()
    return {"estado": row["estado"], "error": row["error"], "opciones": json.loads(row["opciones"])} if row else None


def include_rules(con, audit_id: str) -> list[tuple[str, str]]:
    """Las reglas `incluir` de la ficha, en el orden en que se escribieron: [(cidr, motivo)]."""
    return [(row["cidr"], row["motivo"]) for row in con.execute(
        "SELECT cidr, motivo FROM alcance WHERE auditoria_id = ? AND tipo = 'incluir' ORDER BY id", (audit_id,))]


def stop_discovery(con, audit_id: str) -> str | None:
    """Cancela (en cola) o pide parar (en curso) el último descubrimiento de la ficha; None si no había ninguno en marcha."""
    row = discovery_of(con, audit_id)
    if row is None:
        return None
    with con:
        if _set_state(con, row["id"], "cancelada", "Se canceló antes de empezar.", only_from="en_cola"):
            return "cancelada"
        if _set_state(con, row["id"], "deteniendo", only_from="en_curso"):
            return "deteniendo"
    return None


def start_scan(con, audit_id: str, options: dict, created: str | None = None, nombre: str = "") -> str:
    """Crea en cola un escaneo Nmap ligado a la ficha (no a una importación); sin `nombre`, «Escaneo Nmap · fecha».

    El vínculo con la importación que produzca va en `opciones` (link_scan_import), no en
    `origen_id`: su FK borra en cascada y borrar el escaneo se llevaría la importación.
    """
    if not audit_exists(con, audit_id):
        raise ValueError("La ficha no existe")
    scan_id, stamp = uuid.uuid4().hex, created or now()
    with con:
        con.execute("INSERT INTO ejecucion (id, auditoria_id, tipo, origen_id, nombre, estado, opciones, creada) "
                    "VALUES (?, ?, 'escaneo', NULL, ?, 'en_cola', ?, ?)",
                    (scan_id, audit_id, nombre or f"Escaneo Nmap · {stamp}", json.dumps(options, ensure_ascii=False), stamp))
    return scan_id


def _is_scan(con, scan_id: str) -> bool:
    return con.execute("SELECT 1 FROM ejecucion WHERE id = ? AND tipo = 'escaneo'", (scan_id,)).fetchone() is not None


def begin_scan(con, scan_id: str) -> bool:
    with con:
        return _is_scan(con, scan_id) and _set_state(con, scan_id, "en_curso", only_from="en_cola")


def stop_scan(con, scan_id: str) -> str | None:
    with con:
        if not _is_scan(con, scan_id):
            return None
        if _set_state(con, scan_id, "cancelada", "Se canceló antes de empezar.", only_from="en_cola"):
            return "cancelada"
        if _set_state(con, scan_id, "deteniendo", only_from="en_curso"):
            return "deteniendo"
    return None


def interrupt_scan(con, scan_id: str, error: str) -> bool:
    """Un escaneo que seguía en cola pasa a interrumpido (el portal se cierra antes de lanzarlo)."""
    with con:
        return _is_scan(con, scan_id) and _set_state(con, scan_id, "interrumpida", error, only_from="en_cola")


def close_interrupted_scans(con) -> None:
    """Al arrancar, un escaneo que seguía en cola, en curso o parando se quedó a medias al caer el portal."""
    with con:
        con.execute("UPDATE ejecucion SET estado = 'interrumpida', terminada = ?, "
                    "error = 'El portal se cerró antes de terminar el escaneo.' "
                    "WHERE tipo = 'escaneo' AND estado IN ('en_cola', 'en_curso', 'deteniendo')", (now(),))


# -- consultas LDAP --------------------------------------------------------------------------------------

def ldap_status(con, ldap_id: str) -> dict | None:
    row = con.execute("SELECT estado, error, opciones FROM ejecucion WHERE id = ? AND tipo = 'ldap'",
                      (ldap_id,)).fetchone()
    if row is None:
        return None
    return {"estado": row["estado"], "error": row["error"], "opciones": json.loads(row["opciones"])}


def import_ldap_log(con, audit_id: str, filename: str, data: bytes, root: Path, consulta: dict | None = None) -> str:
    """Crea una ejecución `ldap` ya completa a partir de un log hecho fuera: lo escribe en su carpeta como evidencia,
    sin conectar con nadie. El log ya está validado por quien llama (ver ldap.validar_log).

    Con `consulta` (dc, usuario, puerto, tls, filtro, total; nunca la contraseña) el log es de una consulta hecha desde
    el portal y se registra como tal, no como importado."""
    if not audit_exists(con, audit_id):
        raise ValueError("La ficha no existe")
    ldap_id, stamp = uuid.uuid4().hex, now()
    if consulta is None:
        nombre, opciones = f"LDAP importado · {filename}", {"origen": "importado", "fichero": filename}
    else:
        nombre = f"Consulta LDAP · {consulta['dc']}"
        opciones = {"origen": "consulta"} | {clave: consulta[clave]
                                             for clave in ("dc", "usuario", "puerto", "tls", "filtro", "total")}
    destino = Path(root) / ldap_id / "ldap.log"
    destino.parent.mkdir(parents=True, exist_ok=True)
    destino.write_bytes(data)
    with con:
        con.execute("INSERT INTO ejecucion (id, auditoria_id, tipo, origen_id, nombre, estado, opciones, creada, terminada) "
                    "VALUES (?, ?, 'ldap', NULL, ?, 'completa', ?, ?, ?)",
                    (ldap_id, audit_id, nombre[:120], json.dumps(opciones, ensure_ascii=False), stamp, stamp))
        _evidence(con, ldap_id, "registro", destino, Path(root), stamp)
    return ldap_id


def ldap_log(con, ldap_id: str, root: Path) -> Path | None:
    """La ruta del log de una consulta LDAP (su evidencia `registro`), o None si no la tiene."""
    row = con.execute("SELECT v.ruta FROM evidencia v JOIN ejecucion e ON e.id = v.ejecucion_id "
                      "WHERE v.ejecucion_id = ? AND e.tipo = 'ldap' AND v.tipo = 'registro' "
                      "ORDER BY v.id DESC LIMIT 1", (ldap_id,)).fetchone()
    if row is None:
        return None
    return (Path(root) / row["ruta"]).resolve()


def ips_con_puerto(con, audit_id: str, puerto: int, protocolo: str = "tcp") -> list[str]:
    """IP en alcance de la ficha con ese puerto abierto, para proponer controladores de dominio (636/tcp).

    Solo las que están en alcance ahora mismo (la exclusión gana); ordenadas y sin repetir."""
    alcance = scope(con, audit_id)
    vistas = {row["ip"] for row in con.execute(
        "SELECT DISTINCT a.ip FROM servicio s JOIN activo a ON a.id = s.activo_id "
        "WHERE a.auditoria_id = ? AND s.protocolo = ? AND s.puerto = ?", (audit_id, protocolo, puerto))}
    return sorted(ip for ip in vistas if alcance.status(ip) == alcance.IN)


def ldap_runs(con, audit_id: str, limit: int = 50) -> list[dict]:
    """Las consultas LDAP de la ficha, la última primero, con lo que la portada necesita de cada una."""
    result = []
    for row in con.execute("SELECT id, nombre, estado, error, opciones, creada, terminada FROM ejecucion "
                           "WHERE auditoria_id = ? AND tipo = 'ldap' ORDER BY creada DESC, rowid DESC LIMIT ?",
                           (audit_id, limit)):
        opciones = json.loads(row["opciones"])
        result.append({"id": row["id"], "nombre": row["nombre"], "estado": row["estado"], "error": row["error"] or "",
                       "creada": row["creada"], "terminada": row["terminada"], "dc": opciones.get("dc", ""),
                       "usuario": opciones.get("usuario", ""), "origen": opciones.get("origen", "consulta"),
                       "puerto": opciones.get("puerto"), "tls": opciones.get("tls"),
                       "filtro": opciones.get("filtro", ""), "total": opciones.get("total")})
    return result


def unimported_scans(con) -> list[dict]:
    """Escaneos interrumpidos que aún no produjeron ninguna importación: (id, ficha)."""
    return [{"id": row["id"], "auditoria_id": row["auditoria_id"]} for row in con.execute(
        "SELECT id, auditoria_id, opciones FROM ejecucion WHERE tipo = 'escaneo' AND estado = 'interrumpida'")
        if not json.loads(row["opciones"]).get("importacion")]


def scan_status(con, scan_id: str) -> dict | None:
    row = con.execute("SELECT estado, error, opciones FROM ejecucion WHERE id = ? AND tipo = 'escaneo'",
                      (scan_id,)).fetchone()
    if row is None:
        return None
    return {"estado": row["estado"], "error": row["error"], "importacion": json.loads(row["opciones"]).get("importacion")}


def scans(con, audit_id: str, limit: int = 50) -> list[dict]:
    """Los escaneos Nmap de la ficha, el último primero, con lo que la portada necesita de cada uno."""
    result = []
    for row in con.execute("SELECT id, nombre, estado, error, opciones, creada, terminada FROM ejecucion "
                           "WHERE auditoria_id = ? AND tipo = 'escaneo' ORDER BY creada DESC, rowid DESC LIMIT ?",
                           (audit_id, limit)):
        opciones = json.loads(row["opciones"])
        result.append({"id": row["id"], "nombre": row["nombre"], "estado": row["estado"], "error": row["error"] or "",
                       "creada": row["creada"], "terminada": row["terminada"],
                       "presets": opciones.get("presets", []), "rangos": opciones.get("rangos", []),
                       "capturar": bool(opciones.get("capturar")), "importacion": opciones.get("importacion")})
    return result


def link_scan_import(con, scan_id: str, import_id: str) -> None:
    """Anota en cada lado el id del otro, en `opciones`; sin `origen_id` (su FK borra en cascada).

    Valida los dos extremos antes de escribir y guarda ambos lados en una sola transacción.
    """
    pares = ((scan_id, import_id, "escaneo", "importacion"), (import_id, scan_id, "importacion", "escaneo"))
    with con:
        nuevas = []
        for own, other, kind, key in pares:
            row = con.execute("SELECT opciones FROM ejecucion WHERE id = ? AND tipo = ?", (own, kind)).fetchone()
            if row is None:
                raise ValueError(f"No hay {kind} con ese id")
            nuevas.append((json.dumps({**json.loads(row["opciones"]), key: other}, ensure_ascii=False), own))
        con.executemany("UPDATE ejecucion SET opciones = ? WHERE id = ?", nuevas)


def finish_discovery(con, disc_id: str, rows: list[dict]) -> None:
    """Vuelca lo encontrado a observaciones (nombres y servidores DNS) y da el descubrimiento por completo.

    Un servidor DNS es un servicio 53 udp o, si la fila lleva `"protocolo": "tcp"` (se preguntó por TCP), tcp."""
    audit_id = con.execute("SELECT auditoria_id FROM ejecucion WHERE id = ?", (disc_id,)).fetchone()["auditoria_id"]
    with con:
        for row in rows:
            if not row["encontrado"]:
                continue
            asset = _id(con, "SELECT id FROM activo WHERE auditoria_id = ? AND ip = ?",
                        "INSERT INTO activo (auditoria_id, ip) VALUES (?, ?) ON CONFLICT DO NOTHING", (audit_id, row["ip"]))
            if row["modo"] == "nombres":
                con.execute("INSERT INTO observacion_activo (ejecucion_id, activo_id, nombres, scripts) VALUES (?, ?, ?, '[]')",
                            (disc_id, asset, json.dumps([row["nombre"]], ensure_ascii=False)))
            else:
                protocolo = "tcp" if row.get("protocolo") == "tcp" else "udp"
                service = _id(con, "SELECT id FROM servicio WHERE activo_id = ? AND protocolo = ? AND puerto = 53",
                              "INSERT INTO servicio (activo_id, protocolo, puerto) VALUES (?, ?, 53) ON CONFLICT DO NOTHING",
                              (asset, protocolo))
                con.execute("INSERT INTO observacion (ejecucion_id, servicio_id, nombre, tunel, producto, version, detalle, cpe, scripts) "
                            "VALUES (?, ?, 'domain', '', '', '', ?, '[]', '[]')", (disc_id, service, row["detalle"]))
        _set_state(con, disc_id, "completa")


def discovery_results(con, audit_id: str) -> list[dict]:
    """Lo encontrado por los descubrimientos de la ficha, por IP; solo activos en el alcance vigente.

    De cada activo vale el nombre de su último descubrimiento, y de cada servicio su última respuesta. Solo el
    completo guarda observaciones (finish_discovery), así que uno posterior a medias no tapa nada.
    """
    suyos = "a.auditoria_id = ? AND e.tipo = 'descubrimiento' ORDER BY o.id"
    nombres = {r["ip"]: (json.loads(r["dato"]) or [""])[0] for r in con.execute(
        "SELECT a.ip, o.nombres AS dato FROM observacion_activo o JOIN activo a ON a.id = o.activo_id "
        "JOIN ejecucion e ON e.id = o.ejecucion_id WHERE " + suyos, (audit_id,))}
    servidores = {(r["ip"], r["protocolo"]): r["detalle"] for r in con.execute(
        "SELECT a.ip, s.protocolo, o.detalle FROM observacion o JOIN servicio s ON s.id = o.servicio_id "
        "JOIN activo a ON a.id = s.activo_id JOIN ejecucion e ON e.id = o.ejecucion_id WHERE " + suyos, (audit_id,))}
    filas = [{"ip": ip, "modo": "nombres", "nombre": nombre, "detalle": ""} for ip, nombre in nombres.items()]
    filas += [{"ip": ip, "modo": "servidores", "nombre": "", "detalle": detalle}
              for (ip, _), detalle in servidores.items()]
    current = scope(con, audit_id)
    filas.sort(key=lambda f: (ipaddress.ip_address(f["ip"]).version, int(ipaddress.ip_address(f["ip"])), f["modo"]))
    return [f for f in filas if current.status(f["ip"]) == current.IN]


def asset_names(con, audit_id: str) -> dict[str, list[str]]:
    """Los nombres de cada activo de la ficha, en el orden de los activos: los de su último Nmap (u otra ejecución que
    no sea un descubrimiento) más los de su último descubrimiento, sin repetir."""
    ultimos: dict[tuple[int, bool], list] = {}
    for row in con.execute("SELECT o.activo_id, o.nombres, e.tipo = 'descubrimiento' AS dns FROM observacion_activo o "
                           "JOIN activo a ON a.id = o.activo_id JOIN ejecucion e ON e.id = o.ejecucion_id "
                           "WHERE a.auditoria_id = ? ORDER BY o.id", (audit_id,)):
        ultimos[(row["activo_id"], bool(row["dns"]))] = json.loads(row["nombres"])
    return {row["ip"]: list(dict.fromkeys(ultimos.get((row["id"], False), []) + ultimos.get((row["id"], True), [])))
            for row in con.execute("SELECT id, ip FROM activo WHERE auditoria_id = ? ORDER BY id", (audit_id,))}


def _set_state(con: sqlite3.Connection, execution_id: str, state: str, error: str = "",
               only_from: str | None = None) -> bool:
    """Como set_state, dentro de la transacción de quien la llama.

    Con `only_from`, solo cambia si la ejecución sigue en ese estado (un UPDATE condicional:
    otro hilo que la cambie a la vez no queda pisado). Devuelve si cambió.
    """
    stamp = now()
    guard, values = ("", ()) if only_from is None else (" AND estado = ?", (only_from,))
    return con.execute("UPDATE ejecucion SET estado = ?, error = ?, "
                       "iniciada = CASE WHEN ? = 'en_curso' THEN COALESCE(iniciada, ?) ELSE iniciada END, "
                       "terminada = CASE WHEN ? THEN ? ELSE terminada END WHERE id = ?" + guard,
                       (state, error, state, stamp, state in FINAL, stamp, execution_id, *values)).rowcount == 1


def set_state(con: sqlite3.Connection, execution_id: str, state: str, error: str = "") -> None:
    """Cambia el estado de una ejecución y anota cuándo empezó y terminó."""
    with con:
        _set_state(con, execution_id, state, error)


def get_config(con: sqlite3.Connection, clave: str, defecto: str | None = None) -> str | None:
    """Valor de un ajuste de la tabla config, o `defecto` si no está."""
    row = con.execute("SELECT valor FROM config WHERE clave = ?", (clave,)).fetchone()
    return row[0] if row else defecto


def set_config(con: sqlite3.Connection, clave: str, valor: str) -> None:
    """Guarda (o reemplaza) un ajuste en la tabla config."""
    with con:
        con.execute("INSERT INTO config (clave, valor) VALUES (?, ?) "
                    "ON CONFLICT(clave) DO UPDATE SET valor = excluded.valor", (clave, valor))


def _evidence(con, execution_id: str, kind: str, path: Path, root: Path, stamp: str) -> int:
    data = path.read_bytes()
    route = path.resolve().relative_to(root.resolve()).as_posix()
    con.execute("INSERT INTO evidencia (ejecucion_id, tipo, ruta, sha256, bytes, creada) VALUES (?, ?, ?, ?, ?, ?) "
                "ON CONFLICT (ejecucion_id, ruta) DO UPDATE SET sha256 = excluded.sha256, bytes = excluded.bytes",
                (execution_id, kind, route, hashlib.sha256(data).hexdigest(), len(data), stamp))
    return con.execute("SELECT id FROM evidencia WHERE ejecucion_id = ? AND ruta = ?", (execution_id, route)).fetchone()[0]


def _manifest_date(manifest: dict) -> str:
    """Cuándo se hicieron las capturas de un manifiesto: su fin, o su inicio si no acabó; si no trae ninguno, ahora.

    Un manifiesto se puede registrar mucho después (migración, reconciliación al arrancar).
    """
    for key in ("fin", "inicio"):
        value = manifest.get(key)
        if isinstance(value, str):
            try:
                datetime.fromisoformat(value)
                return value
            except ValueError:
                pass
    return now()


def take_engine_state(con: sqlite3.Connection, execution_id: str, manifest: dict) -> tuple[str, str] | None:
    """Una captura cerrada como interrumpida cuyo motor siguió vivo y terminó: estado y fin salen del manifiesto.

    Solo cambia si sigue en «interrumpida» y el manifiesto dice «completa» o «parcial».
    Devuelve (estado, fin), o None si no cambió.
    """
    state = manifest.get("estado")
    if state not in ("completa", "parcial"):
        return None
    end = _manifest_date(manifest)
    with con:
        changed = con.execute("UPDATE ejecucion SET estado = ?, error = '', terminada = ? "
                              "WHERE id = ? AND estado = 'interrumpida'", (state, end, execution_id)).rowcount == 1
    return (state, end) if changed else None


def _respuestas_del_grupo(result_dir: Path, group: dict) -> dict[str, dict]:
    """Lo que gowitness vio de cada URL del grupo, leído de su base en disco; {} si no hay o no se puede leer.
    No conecta con nadie: solo lee lo que ya capturó el motor."""
    if not group.get("carpeta"):
        return {}
    try:
        return gowitness.read_fingerprint(report.inside(result_dir, group["carpeta"]) / gowitness.DB_NAME)
    except (OSError, sqlite3.Error, ValueError):
        return {}


def _guardar_respuesta(con: sqlite3.Connection, capture_id: int, datos: dict) -> None:
    """Cabeceras, tecnologías, TLS y código fuente de una captura; repetir el volcado la sustituye."""
    html = datos.get("html") or ""
    con.execute(
        "INSERT INTO respuesta_http (captura_id, cabeceras, tecnologias, tls, html, html_truncado) "
        "VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT (captura_id) DO UPDATE SET cabeceras = excluded.cabeceras, "
        "tecnologias = excluded.tecnologias, tls = excluded.tls, html = excluded.html, "
        "html_truncado = excluded.html_truncado",
        (capture_id, json.dumps(datos.get("headers") or {}, ensure_ascii=False),
         json.dumps(datos.get("technologies") or [], ensure_ascii=False),
         json.dumps(datos.get("tls") or {}, ensure_ascii=False),
         html[:MAX_HTML_GUARDADO], int(len(html) > MAX_HTML_GUARDADO)))


def record_captures(con: sqlite3.Connection, execution_id: str, manifest: dict, result_dir: Path, root: Path,
                    logs: list[Path] = (), mark: int | None = None) -> list[str]:
    """Vuelca en la base los resultados del manifiesto del motor; se puede repetir.

    Las subredes a las que no llegó la captura dejan sus URL como pendientes.
    Cada imagen y cada registro quedan como evidencia con su huella.

    Una imagen que el manifiesto cita y ya no está en disco no impide registrar el
    resto. Su URL queda `sin_captura`: `capturada` significa que hay una imagen
    guardada como evidencia, y `pendiente` que no se llegó a intentar. Conserva lo
    que vio el motor (código, título, URL final), sin evidencia y con el motivo en
    `error`. Devuelve las rutas de las imágenes que faltaban.

    `mark` (st_mtime_ns del manifiesto leído) se anota en la misma transacción: así el
    arranque sabe si el manifiesto cambió después de registrarse.
    """
    audit_id = con.execute("SELECT auditoria_id FROM ejecucion WHERE id = ?", (execution_id,)).fetchone()[0]
    stamp = _manifest_date(manifest)
    missing = []
    with con:
        for group in manifest["grupos"]:
            respuestas = _respuestas_del_grupo(result_dir, group)
            for row in group.get("resultados") or []:
                shot, error = None, row.get("error") or ""
                if row.get("estado") == "capturada" and row.get("captura"):
                    try:
                        shot = _evidence(con, execution_id, "captura", report.inside(result_dir, row["captura"]), root, stamp)
                        error = ""
                    except FileNotFoundError:
                        missing.append(row["captura"])
                        error = error or "La imagen no está en disco."
                code = row.get("codigo_http")
                con.execute(
                    "INSERT INTO captura (ejecucion_id, servicio_id, url, estado, url_final, codigo_http, titulo, error, evidencia_id, fecha) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT (ejecucion_id, url) DO UPDATE SET "
                    "estado = excluded.estado, url_final = excluded.url_final, codigo_http = excluded.codigo_http, "
                    "titulo = excluded.titulo, error = excluded.error, evidencia_id = excluded.evidencia_id, fecha = excluded.fecha",
                    (execution_id, _service_id(con, audit_id, row["ip"], int(row["puerto"])), row["url"],
                     "capturada" if shot else "sin_captura", row.get("url_final") or "",
                     int(code) if str(code or "").isdigit() else None, row.get("titulo") or "",
                     error, shot, stamp))
                # Los cortes del proxy se sustituyen por los del manifiesto: repetir el volcado no los duplica.
                capture_id = con.execute("SELECT id FROM captura WHERE ejecucion_id = ? AND url = ?",
                                         (execution_id, row["url"])).fetchone()[0]
                respuesta = gowitness.find_result(respuestas, row["url"])
                if respuesta:
                    _guardar_respuesta(con, capture_id, respuesta)
                con.execute("DELETE FROM captura_bloqueo WHERE captura_id = ?", (capture_id,))
                con.executemany(
                    "INSERT INTO captura_bloqueo (captura_id, destino, ip, puerto, motivo) VALUES (?, ?, ?, ?, ?)",
                    [(capture_id, cut["destino"], cut.get("ip"), cut.get("puerto"), cut["motivo"])
                     for cut in row.get("bloqueos") or []])
        for path in logs:
            if Path(path).is_file():
                _evidence(con, execution_id, "registro", Path(path), root, stamp)
        if mark is not None:
            _set_manifest_mark(con, execution_id, mark)
    return missing


def capture_blocks(con: sqlite3.Connection, execution_id: str) -> dict[str, list[dict]]:
    """Lo que el proxy cortó en cada web de una captura: URL -> cortes (solo las webs que tuvieron alguno)."""
    blocks: dict[str, list[dict]] = {}
    for row in con.execute("SELECT c.url, b.destino, b.ip, b.puerto, b.motivo FROM captura_bloqueo b "
                           "JOIN captura c ON c.id = b.captura_id WHERE c.ejecucion_id = ? ORDER BY b.id",
                           (execution_id,)):
        blocks.setdefault(row["url"], []).append(
            {"destino": row["destino"], "ip": row["ip"], "puerto": row["puerto"], "motivo": row["motivo"]})
    return blocks


def _set_manifest_mark(con: sqlite3.Connection, execution_id: str, mark: int) -> None:
    con.execute("UPDATE ejecucion SET manifiesto_registrado = ? WHERE id = ?", (mark, execution_id))


def set_manifest_mark(con: sqlite3.Connection, execution_id: str, mark: int) -> None:
    """Da por registrado el manifiesto con esa marca (st_mtime_ns) sin volver a leerlo."""
    with con:
        _set_manifest_mark(con, execution_id, mark)


def ever_recorded(con: sqlite3.Connection, execution_id: str) -> bool:
    """Si alguna vez se volcó un resultado del motor en esta captura (record_captures pone la fecha)."""
    return con.execute("SELECT 1 FROM captura WHERE ejecucion_id = ? AND fecha IS NOT NULL LIMIT 1",
                       (execution_id,)).fetchone() is not None


def portal_options(con: sqlite3.Connection, import_id: str) -> dict:
    """Lo que el portal guarda de una ejecución: {"archivos": [...], "captura": {...}}.

    Sin la clave "captura", la ejecución todavía no se ha migrado desde su
    trabajo.json (docs/MODELO_DATOS.md, paso 6).
    """
    row = con.execute("SELECT opciones FROM ejecucion WHERE id = ?", (import_id,)).fetchone()
    return json.loads(row["opciones"]) if row else {}


def set_options(con: sqlite3.Connection, execution_id: str, options: dict) -> None:
    with con:
        con.execute("UPDATE ejecucion SET opciones = ? WHERE id = ?", (json.dumps(options, ensure_ascii=False), execution_id))


def portal_jobs(con: sqlite3.Connection) -> list[sqlite3.Row]:
    """Cada importación con su captura, si ya se lanzó: el historial del portal."""
    return con.execute(
        "SELECT i.id, i.nombre, i.creada, i.opciones, c.estado, c.error, c.terminada, c.id AS captura, "
        "c.manifiesto_registrado FROM ejecucion i "
        "LEFT JOIN ejecucion c ON c.origen_id = i.id AND c.tipo = 'captura' "
        "WHERE i.tipo = 'importacion' ORDER BY i.creada").fetchall()


def planned_urls(con: sqlite3.Connection, capture_id: str) -> set[str]:
    """Las URL que se planificaron al lanzar una captura."""
    return {row[0] for row in con.execute("SELECT url FROM captura WHERE ejecucion_id = ?", (capture_id,))}


def import_capture_history(con: sqlite3.Connection, import_id: str, options: dict, groups: list[dict],
                           state: str, error: str, created: str, finished: str | None,
                           manifest: dict | None, result_dir: Path, root: Path,
                           logs: list[Path] = ()) -> tuple[str, list[str]]:
    """Registra una captura hecha antes de que la base las guardase (paso 5 del plan).

    Todo o nada: si falla, no queda una captura a medias en la base. Devuelve su id y
    las imágenes del manifiesto que ya no estaban en disco (ver record_captures).
    """
    capture_id = start_capture(con, import_id, options, groups, created)
    missing = []
    try:
        if manifest:
            missing = record_captures(con, capture_id, manifest, result_dir, root, logs)
        with con:
            con.execute("UPDATE ejecucion SET estado = ?, error = ?, iniciada = ?, terminada = ? WHERE id = ?",
                        (state, error, (manifest or {}).get("inicio"), finished or (manifest or {}).get("fin"), capture_id))
    except Exception:
        with con:
            con.execute("DELETE FROM ejecucion WHERE id = ?", (capture_id,))
        raise
    return capture_id, missing


def _nmap_xml_del_host(con: sqlite3.Connection, root: Path, ip: str, execution_id: str) -> tuple[str, bool]:
    """El `<host>` de `ip` tal cual salió en los Nmap XML originales de una ejecución: el Nmap entero de ese
    equipo (SO, scripts, traza…), no solo lo que Keres interpreta. ("", False) si no hay XML o no lo trae."""
    for row in con.execute("SELECT ruta FROM evidencia WHERE ejecucion_id = ? AND tipo = 'nmap' ORDER BY id",
                           (execution_id,)):
        try:
            text = report.inside(root, row["ruta"]).read_text(encoding="utf-8-sig", errors="replace")
            nmaprun = ET.fromstring(text)
        except (OSError, ValueError, ET.ParseError):
            continue  # fichero ausente, fuera de la carpeta o no XML (grepable/normal): no hay host entero
        for node in nmaprun.iter("host"):
            if any(a.get("addr") == ip for a in node.findall("address")):
                xml = ET.tostring(node, encoding="unicode")
                return xml[:MAX_XML_HOST], len(xml) > MAX_XML_HOST
    return "", False


def paquete_ia(con: sqlite3.Connection, audit_id: str, root: Path) -> dict:
    """Todo lo recogido de los servicios en alcance de una auditoría, listo para priorizar con IA.
    Por equipo: el Nmap entero (su `<host>` original), y por servicio lo que Nmap dijo (producto, versión, CPE,
    scripts), la captura (con la huella de su imagen) y la respuesta HTTP (cabeceras, TLS, código fuente).
    Solo sale lo que está en alcance ahora mismo (docs/CONTRATOS.md 0.3: la exclusión gana); no conecta con nadie.
    Contiene datos del cliente y, en el código fuente y las cabeceras, posibles secretos."""
    alcance = scope(con, audit_id)
    ultima_obs: dict[int, sqlite3.Row] = {}
    for row in con.execute(
            "SELECT s.id AS servicio_id, o.* FROM observacion o JOIN servicio s ON s.id = o.servicio_id "
            "JOIN activo a ON a.id = s.activo_id JOIN ejecucion e ON e.id = o.ejecucion_id "
            # Lo del descubrimiento va primero: solo vale si ningún Nmap vio ese servicio (53 tcp o udp).
            "WHERE a.auditoria_id = ? ORDER BY e.tipo <> 'descubrimiento', o.id", (audit_id,)):
        ultima_obs[row["servicio_id"]] = row
    ultima_captura: dict[int, sqlite3.Row] = {}
    for row in con.execute(
            "SELECT c.id AS captura_id, c.servicio_id, c.url, c.estado, c.url_final, c.codigo_http, c.titulo, c.error, "
            "c.fecha, e.ruta, e.sha256, e.bytes, r.cabeceras, r.tecnologias, r.tls, r.html, r.html_truncado, "
            "r.captura_id AS hay_respuesta FROM captura c JOIN servicio s ON s.id = c.servicio_id "
            "JOIN activo a ON a.id = s.activo_id LEFT JOIN evidencia e ON e.id = c.evidencia_id "
            "LEFT JOIN respuesta_http r ON r.captura_id = c.id "
            "WHERE a.auditoria_id = ? AND c.estado != 'pendiente' ORDER BY c.id", (audit_id,)):
        ultima_captura[row["servicio_id"]] = row
    activos, omitidos = [], 0
    # El descubrimiento DNS solo aporta nombres: no tapa al Nmap, ni un Nmap posterior borra lo descubierto.
    todos_nombres = asset_names(con, audit_id)
    for asset in con.execute("SELECT id, ip FROM activo WHERE auditoria_id = ? ORDER BY id", (audit_id,)).fetchall():
        if alcance.status(asset["ip"]) != targets.Scope.IN:
            omitidos += 1
            continue
        # Lo último que dijo un Nmap (scripts y su <host>).
        seen = con.execute("SELECT o.ejecucion_id, o.scripts FROM observacion_activo o "
                           "JOIN ejecucion e ON e.id = o.ejecucion_id WHERE o.activo_id = ? "
                           "AND e.tipo <> 'descubrimiento' ORDER BY o.id DESC LIMIT 1", (asset["id"],)).fetchone()
        xml, truncado = _nmap_xml_del_host(con, root, asset["ip"], seen["ejecucion_id"]) if seen else ("", False)
        servicios = []
        for svc in con.execute("SELECT id, protocolo, puerto FROM servicio WHERE activo_id = ? "
                               "ORDER BY protocolo, puerto", (asset["id"],)):
            obs, cap = ultima_obs.get(svc["id"]), ultima_captura.get(svc["id"])
            item = {"puerto": svc["puerto"], "protocolo": svc["protocolo"]}
            if obs:
                item.update(estado=obs["estado"], servicio=obs["nombre"], tunel=obs["tunel"], producto=obs["producto"],
                            version=obs["version"], detalle=obs["detalle"], cpe=json.loads(obs["cpe"]),
                            scripts=json.loads(obs["scripts"]))
            if cap:
                item["captura"] = {"url": cap["url"], "estado": cap["estado"], "url_final": cap["url_final"],
                                   "codigo_http": cap["codigo_http"], "titulo": cap["titulo"], "error": cap["error"],
                                   "fecha": cap["fecha"],
                                   "imagen": {"ruta": cap["ruta"], "sha256": cap["sha256"], "bytes": cap["bytes"]}
                                   if cap["ruta"] else None}
                if cap["hay_respuesta"] is not None:
                    item["respuesta_http"] = {"cabeceras": json.loads(cap["cabeceras"]),
                                              "tecnologias": json.loads(cap["tecnologias"]),
                                              "tls": json.loads(cap["tls"]), "html": cap["html"],
                                              "html_truncado": bool(cap["html_truncado"])}
            servicios.append(item)
        activos.append({"ip": asset["ip"], "nombres": todos_nombres[asset["ip"]],
                        "scripts": json.loads(seen["scripts"]) if seen else [],
                        "nmap_xml": xml, "nmap_xml_truncado": truncado, "servicios": servicios})
    nombre = con.execute("SELECT nombre FROM auditoria WHERE id = ?", (audit_id,)).fetchone()
    return {"version": 1, "auditoria": {"id": audit_id, "nombre": nombre["nombre"] if nombre else ""},
            "generado": now(), "activos_total": len(activos), "fuera_de_alcance_omitidos": omitidos,
            "aviso": "Datos sensibles del cliente: el código fuente y las cabeceras pueden traer secretos. "
                     "No lo subas a Git ni lo envíes a un servicio externo sin revisarlo.",
            "activos": activos}
