const $ = (id) => document.getElementById(id);
const systemTheme = window.matchMedia("(prefers-color-scheme: dark)");
let savedTheme = null;
try {
  savedTheme = localStorage.getItem("keres-theme");
  // Keres nace de Dédalo 1.0: se recupera el tema elegido allí ("dedalo-theme") y, antes, en "prometheus-theme".
  for (const previous of ["dedalo-theme", "prometheus-theme"]) {
    if (["light", "dark"].includes(savedTheme)) break;
    savedTheme = localStorage.getItem(previous);
    if (["light", "dark"].includes(savedTheme)) localStorage.setItem("keres-theme", savedTheme);
  }
} catch {}
if (!["light", "dark"].includes(savedTheme)) savedTheme = null;
function applyTheme(theme) {
  document.documentElement.dataset.theme = theme;
  const dark = theme === "dark";
  $("theme-toggle").setAttribute("aria-pressed", String(dark));
  $("theme-toggle").title = dark ? "Cambiar a modo claro" : "Cambiar a modo oscuro";
  $("theme-toggle").querySelector("span").textContent = dark ? "Modo claro" : "Modo oscuro";
}
applyTheme(savedTheme || (systemTheme.matches ? "dark" : "light"));
$("theme-toggle").addEventListener("click", () => {
  savedTheme = document.documentElement.dataset.theme === "dark" ? "light" : "dark";
  applyTheme(savedTheme);
  try { localStorage.setItem("keres-theme", savedTheme); } catch {}
});
systemTheme.addEventListener("change", event => {
  if (!savedTheme) applyTheme(event.matches ? "dark" : "light");
});
const escapeHtml = (value) => String(value ?? "").replace(/[&<>"']/g, (char) => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[char]));
// Lo que el proxy de alcance cortó: el destino lo escribe el servidor, así que todo pasa por escapeHtml.
const cutReason = (cut) => cut.motivo === "excluida" ? "excluida" : "fuera de alcance";
const cutText = (cut) => cut.motivo === "alcance_ilegible"
  ? `No se pudo comprobar el alcance; se cortó ${cut.destino}.`
  : `Intentó contactar con ${cut.destino} (${cutReason(cut)}); se cortó.`;
const cutBadge = (cuts, detail = true) => cuts?.length ? `<span class="badge error"${detail ? ` title="${escapeHtml(cuts.map(cutText).join(" "))}"` : ""}>Conexiones cortadas</span>` : "";
const cutNotes = (cuts) => cuts?.length
  ? `<div class="cuts">${cutBadge(cuts, false)}${cuts.map(cut => `<p class="cut-line">${escapeHtml(cutText(cut))}</p>`).join("")}</div>` : "";
const subnetCutsLine = (cuts) => cuts?.length
  ? `<p class="cut-line">En esta subred se cortaron conexiones a: ${escapeHtml(cuts.map(cut => cut.destino + (cut.motivo === "alcance_ilegible" ? " (alcance ilegible)" : " (" + cutReason(cut) + ")")).join(", "))}</p>` : "";
const labels = {preparada:"Preparada",en_cola:"En cola",en_curso:"Capturando",deteniendo:"Deteniendo",completa:"Completada",parcial:"Con incidencias",error:"Error",cancelada:"Cancelada",interrumpida:"Interrumpida",pendiente:"Pendiente",capturada:"Capturada",sin_captura:"Sin captura",sin_pagina:"Respondió sin página",completo:"Completada",alta:"Alta",media:"Media",baja:"Baja",sin_analisis:"Sin análisis",entrada:"Entró",fallo:"No entró"};
const activeStates = new Set(["en_cola","en_curso","deteniendo"]);
let token = "", currentId = "", current = null, activeTab = "gallery", files = [], shown = 60, engine = {};
let renderKey = "", polling = false, mutating = false;
let viewVersion = 0, deletionTarget = null;
let inventory = null, inventoryError = "";
let audits = [], currentAudit = "", editingAudit = null, resumeUpload = false, firstPoll = true, knownJobs = [];
try { currentAudit = localStorage.getItem("keres-audit") || localStorage.getItem("dedalo-audit") || ""; } catch {}
const auditById = (id) => audits.find(audit => audit.id === id);
const scopeLines = (rules) => rules.map(rule => rule.cidr + (rule.motivo ? "  # " + rule.motivo : "")).join("\n");
// Texto de fuera (Tailscale, rutas): recortado, sin caracteres de control y siempre como nodo de texto.
const cortar = (valor, largo = 120) => {
  const texto = String(valor ?? "").replace(/[\x00-\x1f\x7f]/g, " ").trim();
  return texto.length > largo ? texto.slice(0, largo - 1) + "…" : texto;
};
function nodo(etiqueta, props = {}, ...hijos) {
  const n = document.createElement(etiqueta);
  for (const [clave, valor] of Object.entries(props)) {
    if (clave === "class") n.className = valor;
    else if (clave === "text") n.textContent = valor;
    else n.setAttribute(clave, valor);
  }
  for (const hijo of hijos.flat()) if (hijo != null) n.append(hijo instanceof Node ? hijo : document.createTextNode(String(hijo)));
  return n;
}
const scopeTag = (value) => value === "excluida" ? '<span class="scope-tag excluded">Excluida</span>' : value === "fuera" ? '<span class="scope-tag">Fuera de alcance</span>' : "";
const dateText = (value) => new Date(value).toLocaleString("es-ES", {day:"2-digit",month:"short",hour:"2-digit",minute:"2-digit"});
const rangeText = (value) => value === "fuera_de_rango" ? "Fuera de rango" : value;
// Una web que contestó con un error HTTP y sin página no es una incidencia: se enseña en gris, no como fallo.
const estadoFila = (row) => row.sin_pagina ? "sin_pagina" : row.estado;
const badgeClass = (state) => state === "completa" || state === "capturada" ? "complete" : activeStates.has(state) ? "running" : ["error","parcial","sin_captura","interrumpida"].includes(state) ? "error" : "";

function notice(message) {
  $("notice").textContent = message;
  $("notice").hidden = !message;
}
// Ejecuciones antiguas que no se pudieron recuperar al arrancar: no están en el historial, así que se listan aquí.
function showMigrationFailures(failures) {
  const box = $("migration-notice");
  box.hidden = !failures.length;
  if (!failures.length) return;
  const title = failures.length === 1 ? "Una ejecución anterior no se ha podido recuperar y no aparece en el historial."
    : failures.length + " ejecuciones anteriores no se han podido recuperar y no aparecen en el historial.";
  box.innerHTML = `<strong>${title}</strong>`
    + "<p>Sus archivos siguen intactos en la carpeta de datos del portal, dentro de la carpeta que lleva ese código. Keres lo vuelve a intentar cada vez que se abre el portal; si se corrige el motivo, la ejecución aparecerá sola.</p>"
    + "<ul>" + failures.map(item => `<li>${escapeHtml(item.nombre || "Sin nombre")} (<code>${escapeHtml(item.id)}</code>): ${escapeHtml(item.error)}</li>`).join("") + "</ul>";
}
async function request(path, body) {
  const response = await fetch(path, body === undefined ? {} : {method:"POST", headers:{"Content-Type":"application/json","X-Keres-Token":token},body:JSON.stringify(body)});
  const data = await response.json();
  if (!response.ok) throw new Error(data.error || "No se pudo completar la operación");
  return data;
}
function setAudit(id) {
  currentAudit = id;
  try { localStorage.setItem("keres-audit", id); } catch {}
}
function renderAudits() {
  const html = audits.length ? audits.map(audit => `<option value="${audit.id}">${escapeHtml(audit.nombre)}</option>`).join("") : '<option value="">Sin fichas</option>';
  if ($("audit-select").innerHTML !== html) $("audit-select").innerHTML = html;
  $("audit-select").value = currentAudit;
  $("audit-select").disabled = !audits.length;
  $("edit-audit").hidden = !auditById(currentAudit);
  $("scan-audit").hidden = !auditById(currentAudit);
  // Con la salida por túnel activada, Nmap saldría desde este equipo: el portal tampoco lo lanza (y da el motivo).
  const bloqueoNmap = auditById(currentAudit)?.bloqueos?.nmap || "";
  $("scan-audit").disabled = Boolean(bloqueoNmap);
  $("scan-audit").title = bloqueoNmap;
  $("scan-socks").textContent = bloqueoNmap;
  $("scan-socks").hidden = !bloqueoNmap;
  if (socksDe !== currentAudit) refreshSocks(); else renderSocksIndicador();
  $("ldap-query-audit").hidden = !auditById(currentAudit);
  $("paquete-ia").hidden = !auditById(currentAudit);
  if (currentAudit) $("paquete-ia").href = `/api/audits/${currentAudit}/paquete-ia`;
}
// --- Salida por túnel SOCKS de la ficha: verde si la puerta responde, gris desactivada, rojo si no responde ---
// Lo que bloquea (Nmap, DNS, credenciales) y su texto llegan del portal en cada ficha (`bloqueos`), que además lo rechaza.
const socksTextos = {desactivada: "Túnel desactivado", conectada: "Túnel activo", sin_conexion: "Túnel sin conexión",
  sin_probar: "Túnel sin probar"};
// «Probar» del diálogo habla de la puerta escrita, esté o no activada la salida.
const socksPrueba = {conectada: "La puerta responde", sin_conexion: "La puerta no responde", sin_probar: "Sin probar"};
let socksInfo = null, socksDe = null;
function pintarSocks(dot, texto, estado, direccion, textos = socksTextos) {
  dot.classList.toggle("off", estado !== "conectada" && estado !== "sin_conexion");
  dot.classList.toggle("error", estado === "sin_conexion");
  texto.textContent = (textos[estado] || textos.sin_probar) + (direccion && estado && estado !== "desactivada" ? " · " + direccion : "");
}
function renderSocksIndicador() {
  const audit = auditById(currentAudit);
  $("socks-indicador").hidden = !audit;
  if (!audit) return;
  const estado = !audit.socks_activo ? "desactivada" : socksDe === currentAudit && socksInfo ? socksInfo.estado : null;
  pintarSocks($("socks-dot"), $("socks-estado"), estado, audit.socks);
  $("socks-indicador").title = audit.socks_activo
    ? "Verde: la puerta del túnel responde. No comprueba que se llegue a la red del cliente."
    : "Esta ficha conecta desde este equipo, sin túnel.";
}
async function refreshSocks() {
  const id = currentAudit;
  // Sin la ficha en la lista todavía no se sabe si tiene túnel: se vuelve a pedir cuando llegue.
  socksDe = auditById(id) ? id : null;
  socksInfo = null;
  if (auditById(id)?.socks_activo) {
    try { socksInfo = await request(`/api/audits/${id}/socks-estado`); }
    catch { socksInfo = {estado: "sin_conexion"}; }
    if (id !== currentAudit) return;  // se cambió de ficha mientras tanto: ya se pidió la suya
  }
  renderSocksIndicador();
}
// Solo se sondea con la salida activada y la pestaña a la vista, y cada 10 s (no en cada sondeo del portal).
setInterval(() => { if (!document.hidden && auditById(currentAudit)?.socks_activo) refreshSocks(); }, 10000);
async function probarSocks() {
  const button = $("audit-socks-test");
  button.disabled = true;
  pintarSocks($("audit-socks-dot"), $("audit-socks-estado"), null, "", socksPrueba);
  $("audit-socks-estado").textContent = "Probando…";
  try {
    const info = await request("/api/socks-probar", {direccion: $("audit-socks-dir").value});
    pintarSocks($("audit-socks-dot"), $("audit-socks-estado"), info.estado, info.direccion, socksPrueba);
  } catch (error) {
    pintarSocks($("audit-socks-dot"), $("audit-socks-estado"), "sin_conexion", "");
    $("audit-socks-estado").textContent = error.message;
  } finally { button.disabled = false; }
}
// --- Escaneos con Nmap de la ficha: lista con progreso y diálogo de lanzamiento ---
const presetNames = {rapido: "Rápido", completo: "Completo", vpn: "Red difícil / VPN"};
const scanLabels = {en_cola: "En cola", en_curso: "Escaneando", deteniendo: "Deteniendo", completa: "Completo", parcial: "Parcial", error: "Error", cancelada: "Cancelado", interrumpida: "Interrumpido"};
const noScans = () => ({escaneos: [], nmap: {ok: true}});
let scanInfo = noScans(), scanBlocked = "", scanSeq = 0;
const scanRanges = (scan) => scan.rangos.length > 3 ? scan.rangos.slice(0, 3).join(", ") + ` y ${scan.rangos.length - 3} más` : scan.rangos.join(", ");
function scanRow(scan) {
  const active = activeStates.has(scan.estado), progress = scan.progreso;
  const detail = active
    ? (progress ? `${progress.preset} · trozo ${progress.trozo} de ${progress.total}` : scan.estado === "en_cola" ? "Esperando su turno" : "Preparando el escaneo…")
    : "";
  const open = scan.importacion && knownJobs.some(job => job.id === scan.importacion)
    ? `<button class="link-button" type="button" data-open="${scan.importacion}">Ver resultados</button>` : "";
  // El Nmap que importó (un .xml, o un .zip si hubo varios trozos o perfiles).
  const xml = scan.importacion && /^[a-f0-9]{32}$/.test(scan.id)
    ? `<a class="link-button" href="/api/escaneos/${scan.id}/xml" download>Descargar Nmap</a>` : "";
  const stop = scan.estado === "deteniendo" ? '<button class="secondary danger" type="button" disabled>Deteniendo…</button>'
    : active ? `<button class="secondary danger" type="button" data-stop="${scan.id}">${scan.estado === "en_cola" ? "Cancelar" : "Detener"}</button>` : "";
  return `<li class="scan-row"><div>
    <div class="scan-head"><strong>${escapeHtml(scan.nombre || "Escaneo Nmap")}</strong><span class="badge ${badgeClass(scan.estado)}">${scanLabels[scan.estado] || scan.estado}</span><span>${escapeHtml(dateText(scan.creada))}</span></div>
    <p>${escapeHtml(scan.presets.map(p => presetNames[p] || p).join(" + "))} · ${escapeHtml(scanRanges(scan))}${scan.capturar ? " · con captura al terminar" : ""}</p>
    ${detail ? `<p class="scan-progress">${escapeHtml(detail)}</p>` : ""}
    ${!active && scan.error ? `<p class="scan-error">${escapeHtml(scan.error)}</p>` : ""}
  </div><div class="scan-actions">${open}${xml}${stop}</div></li>`;
}
function renderScans() {
  $("scans-panel").hidden = !scanInfo.escaneos.length;
  const html = scanInfo.escaneos.map(scanRow).join("");
  if ($("scan-list").innerHTML !== html) $("scan-list").innerHTML = html;
}
async function refreshScans(version = viewVersion) {
  const audit = currentAudit;
  if (!audit) { scanInfo = noScans(); renderScans(); return; }
  try {
    const info = await request("/api/audits/" + audit + "/escaneos");
    if (audit !== currentAudit || version !== viewVersion) return;
    scanInfo = info;
  } catch { return; }
  renderScans();
}
// -- consultas LDAP (logs para bofhound) --
const noLdap = () => ({consultas: [], controladores: [], aviso_certificado: ""});
let ldapInfo = noLdap();
const ldapLabels = {en_cola: "En cola", en_curso: "Consultando", deteniendo: "Deteniendo", completa: "Completa", parcial: "Parcial", error: "Error", cancelada: "Cancelada", interrumpida: "Interrumpida"};
function ldapRow(run) {
  const meta = [run.origen === "importado" ? "Importada" : "Consulta",
    run.dc ? escapeHtml(`${run.dc}${run.puerto ? ":" + run.puerto : ""}`) : "",
    run.tls == null ? "" : run.tls ? "TLS" : "sin TLS", escapeHtml(run.usuario || ""), escapeHtml(run.filtro || ""),
    run.total != null ? `${run.total} objetos` : ""].filter(Boolean).join(" · ");
  return `<li class="scan-row"><div>
    <div class="scan-head"><strong>${escapeHtml(run.nombre || "Consulta LDAP")}</strong><span class="badge ${badgeClass(run.estado)}">${ldapLabels[run.estado] || run.estado}</span><span>${escapeHtml(dateText(run.creada))}</span></div>
    ${meta ? `<p>${meta}</p>` : ""}
    ${run.error ? `<p class="scan-error">${escapeHtml(run.error)}</p>` : ""}
  </div><div class="scan-actions"><a class="link-button" href="/api/ldap/${run.id}/log" download>Descargar log</a></div></li>`;
}
function renderLdap() {
  $("ldap-panel").hidden = !ldapInfo.consultas.length;
  const html = ldapInfo.consultas.map(ldapRow).join("");
  if ($("ldap-list").innerHTML !== html) $("ldap-list").innerHTML = html;
}
async function refreshLdap(version = viewVersion) {
  const audit = currentAudit;
  if (!audit) { ldapInfo = noLdap(); renderLdap(); return; }
  try {
    const info = await request("/api/audits/" + audit + "/ldap");
    if (audit !== currentAudit || version !== viewVersion) return;
    ldapInfo = info;
  } catch { return; }
  renderLdap();
}
const scanChecked = (name) => [...document.querySelectorAll(`#scan-form input[name="${name}"]:checked`)].map(input => input.value);
async function updateScanSummary() {
  const ranges = scanChecked("scan-range"), presets = scanChecked("scan-preset"), seq = ++scanSeq;
  const box = $("scan-summary"), launch = $("launch-scan");
  $("scan-warning").hidden = true;
  launch.disabled = true;
  if (scanBlocked) { box.textContent = ""; return; }
  if (!ranges.length || !presets.length) { box.textContent = "Elige al menos un rango y un perfil."; return; }
  box.textContent = "Calculando…";
  try {
    const summary = await request(`/api/audits/${currentAudit}/escaneos/resumen`, {rangos: ranges, presets});
    if (seq !== scanSeq) return;
    if (!summary.ips) { box.textContent = "Ninguna IP de esos rangos está en alcance: no hay nada que escanear."; return; }
    const passes = presets.length > 1 ? ` × ${presets.length} perfiles` : "";
    box.innerHTML = `<strong>${summary.ips.toLocaleString("es-ES")}</strong> IP en alcance · ${summary.trozos} trozos de hasta 256 IP${passes} · tiempo estimado ${escapeHtml(summary.estimacion)} <small>(orden de magnitud)</small>`;
    if (summary.aviso) { $("scan-warning").textContent = summary.aviso; $("scan-warning").hidden = false; }
    launch.disabled = false;
  } catch (error) {
    if (seq === scanSeq) box.textContent = error.message;
  }
}
function openScan() {
  const audit = auditById(currentAudit);
  if (!audit) return;
  const ranges = audit.incluir.map(rule => rule.cidr).filter(cidr => !cidr.includes(":"));
  $("scan-ranges").innerHTML = ranges.map(cidr => `<label class="toggle"><input type="checkbox" name="scan-range" value="${escapeHtml(cidr)}" checked><code>${escapeHtml(cidr)}</code></label>`).join("")
    || '<p class="hint">Esta ficha no tiene rangos IPv4. Añádelos con «Editar ficha».</p>';
  document.querySelectorAll('#scan-form input[name="scan-preset"]').forEach(input => { input.checked = input.value === "rapido"; });
  $("scan-capture").checked = false;
  llevarOpcionesCaptura($("scan-capture-options"));
  $("capture-options").open = true;  // aquí solo aparecen al pedir captura: se enseñan ya desplegadas
  $("scan-capture-options").hidden = $("scan-capture-options").disabled = true;  // desactivado: no se valida oculto
  $("scan-name").value = "";
  $("scan-error").hidden = true;
  scanBlocked = !ranges.length ? "La ficha no tiene alcance IPv4 que escanear. Añade rangos con «Editar ficha»."
    : !scanInfo.nmap.ok ? scanInfo.nmap.error : "";
  $("scan-block").textContent = scanBlocked;
  $("scan-block").hidden = !scanBlocked;
  updateScanSummary();
  $("scan-dialog").showModal();
}
function clearSelection() {
  scanInfo = noScans(); renderScans();
  ldapInfo = noLdap(); renderLdap();
  ++viewVersion;
  currentId = ""; current = null; inventory = null;
  history.replaceState(null, "", location.pathname);
  // Sin esperar a la siguiente consulta: nunca mostrar ejecuciones de otro cliente.
  updateJobs(knownJobs.filter(job => job.auditoria === currentAudit));
  render();
}
function updateJobs(jobs) {
  $("job-count").textContent = jobs.length;
  const html = jobs.map(job => `<button class="job-link ${job.id === currentId ? "active" : ""}" data-id="${job.id}" ${job.id === currentId ? 'aria-current="true"' : ""} title="${escapeHtml(job.nombre)}"><strong>${escapeHtml(job.nombre)}</strong><small><span>${dateText(job.fecha)}</span><span class="job-result ${badgeClass(job.estado)}">${labels[job.estado] || job.estado}</span></small></button>`).join("");
  if ($("jobs").innerHTML !== html) $("jobs").innerHTML = html;
}
async function selectJob(id) {
  const version = ++viewVersion;
  currentId = id;
  inventory = null; inventoryError = "";
  location.hash = id;
  shown = 60;
  renderKey = "";
  $("range-filter").value = $("subnet-filter").value = $("status-filter").value = $("service-filter").value = $("search").value = "";
  const detail = await request("/api/jobs/" + id);
  if (id !== currentId || version !== viewVersion) return;
  current = detail;
  activeTab = !detail.total ? "inventory" : detail.estado === "preparada" ? "targets" : "gallery";
  render();
  await loadInventory(id, version);
  await poll();
}
async function loadInventory(id, version) {
  try {
    const data = await request("/api/jobs/" + id + "/inventory");
    if (id !== currentId || version !== viewVersion) return;
    inventory = data; inventoryError = "";
  } catch (error) {
    if (id !== currentId || version !== viewVersion) return;
    inventoryError = error.message;
  }
  render();
}
function selectOptions(element, values, placeholder, display = (v) => v) {
  const selected = element.value;
  const html = `<option value="">${placeholder}</option>` + [...new Set(values)].map(value => `<option value="${escapeHtml(value)}">${escapeHtml(display(value))}</option>`).join("");
  if (element.innerHTML !== html) {
    element.innerHTML = html;
    element.value = [...element.options].some(option => option.value === selected) ? selected : "";
  }
}
function inventoryAssets() {
  // Con -Pn Nmap da por activas IP que no responden; ocultarlas quita ruido.
  const assets = inventory?.activos || [];
  return $("hide-empty").checked ? assets.filter(asset => asset.servicios.length) : assets;
}
function inventoryRows() {
  // Una fila por servicio (o una vacía por host sin puertos) que pase los filtros.
  const query = $("search").value.toLowerCase().trim(), range = $("range-filter").value, subnet = $("subnet-filter").value, service = $("service-filter").value;
  return inventoryAssets().flatMap(asset => (asset.servicios.length ? asset.servicios : [null]).map(port => ({asset, port})))
    .filter(({asset, port}) => (!range || asset.rango === range) && (!subnet || asset.subred === subnet) && (!service || (port && (port.servicio || "Sin identificar") === service)) &&
      (!query || [asset.ip, ...asset.nombres, asset.subred, port?.puerto, port?.protocolo, port?.servicio, port?.producto, port?.version, port?.detalle, ...(port?.cpe || [])].join(" ").toLowerCase().includes(query)));
}
function exportPairs(webOnly) {
  // Web = objetivos de captura de la ejecución (80/443, otros puertos web detectados y los añadidos en opciones).
  const web = new Set(current.grupos.flatMap(g => g.objetivos.map(t => t.ip + ":" + t.puerto)));
  if (activeTab === "inventory") {
    return inventoryRows().filter(({asset, port}) => port && (!webOnly || (port.protocolo === "tcp" && web.has(asset.ip + ":" + port.puerto))))
      .map(({asset, port}) => [asset.ip, port.puerto]);
  }
  if (webOnly) return rows().map(row => [row.ip, row.puerto]);
  // Fuera de Activos solo aplican los filtros comunes de rango y subred.
  const range = $("range-filter").value, subnet = $("subnet-filter").value;
  return (inventory?.activos || []).filter(a => (!range || a.rango === range) && (!subnet || a.subred === subnet))
    .flatMap(a => a.servicios.map(s => [a.ip, s.puerto]));
}
function exportHosts(webOnly) {
  // IP:puerto, uno por línea; IPv6 entre corchetes.
  const lines = [...new Set(exportPairs(webOnly).map(([ip, port]) => (ip.includes(":") ? `[${ip}]` : ip) + ":" + port))];
  if (!lines.length) { notice("No hay servicios que exportar con estos filtros."); return; }
  const link = document.createElement("a");
  link.href = URL.createObjectURL(new Blob([lines.join("\n") + "\n"], {type: "text/plain"}));
  link.download = (webOnly ? "hosts_web_" : "hosts_") + current.nombre.replace(/[^\w.-]+/g, "_") + ".txt";
  link.click();
  setTimeout(() => URL.revokeObjectURL(link.href), 1000);
}
function updateFilters() {
  const groups = activeTab === "inventory" ? inventoryAssets() : current.grupos;
  selectOptions($("range-filter"), groups.map(g => g.rango), "Todos los rangos", rangeText);
  selectOptions($("subnet-filter"), groups.filter(g => !$("range-filter").value || g.rango === $("range-filter").value).map(g => g.subred), "Todas las subredes");
  if (activeTab === "inventory") selectOptions($("service-filter"), (inventory?.activos || []).flatMap(a => a.servicios.map(s => s.servicio || "Sin identificar")).sort(), "Todos los servicios");
}
function rows() {
  if (!current) return [];
  const query = $("search").value.toLowerCase().trim(), range = $("range-filter").value, subnet = $("subnet-filter").value, status = $("status-filter").value;
  return current.grupos.flatMap((group, gi) => group.objetivos.map((target, ti) => ({...target,range:group.rango,subnet:group.subred,subnetCuts:group.bloqueos_sin_pagina || [],key:gi+"-"+ti})))
    .filter(row => (!range || row.range === range) && (!subnet || row.subnet === subnet) && (!status || (status === "pendiente" ? ["pendiente","en_curso"].includes(row.estado) : row.estado === status)) && (!query || [row.ip,row.url,row.titulo,row.subnet].join(" ").toLowerCase().includes(query)));
}
function render() {
  if (!current) {
    $("workspace").hidden = true;
    $("empty-state").hidden = false;
    $("page-title").textContent = "Capturas web";
    $("page-description").textContent = "Inspecciona los servicios web encontrados por Nmap.";
    $("job-state").hidden = true;
    for (const id of ["stat-assets", "stat-services", "stat-targets", "stat-shots", "stat-subnets", "stat-failures"]) $(id).textContent = "0";
    $("results").innerHTML = "";
    $("logs").textContent = "";
    renderKey = "";
    return;
  }
  $("workspace").hidden = false;
  $("empty-state").hidden = true;
  $("page-title").textContent = current.nombre;
  const client = auditById(current.auditoria)?.nombre;
  $("page-description").textContent = (client ? client + " / " : "") + dateText(current.fecha) + " / " + current.archivos.length + " archivo(s) de Nmap";
  const outside = current.fuera_alcance || {fuera: 0, excluida: 0}, skipped = outside.fuera + outside.excluida;
  const skippedText = skipped ? ` ${outside.fuera} fuera de alcance y ${outside.excluida} excluido(s) no se capturarán.` : "";
  $("job-state").hidden = false;
  $("job-state").className = "badge " + badgeClass(current.estado);
  $("job-state").textContent = labels[current.estado] || current.estado;
  $("stat-targets").textContent = current.total.toLocaleString("es-ES");
  $("stat-assets").textContent = inventory ? inventory.activos_total.toLocaleString("es-ES") : "—";
  $("stat-services").textContent = inventory ? inventory.servicios_total.toLocaleString("es-ES") : "—";
  $("stat-shots").textContent = current.capturas.toLocaleString("es-ES");
  $("stat-subnets").textContent = current.subredes;
  $("stat-failures").textContent = current.sin_captura;
  const running = activeStates.has(current.estado);
  $("delete-job").disabled = mutating || running;
  $("delete-job").title = running ? "Detén la ejecución y espera a que termine antes de borrarla" : "Borrar esta ejecución y sus archivos";
  $("start-job").hidden = current.estado !== "preparada";
  $("start-job").disabled = mutating || !current.total || !engine.ready;
  $("start-job").title = !engine.ready ? "El motor de capturas no está disponible: " + engine.error
    : !current.total ? (skipped ? "Ningún objetivo web está en el alcance de la ficha del cliente"
      : "No hay puertos web que capturar en estos archivos (80/443, otros detectados como web u otros configurados en las opciones)") : "";
  $("cancel-job").hidden = !running;
  $("cancel-job").disabled = mutating || current.estado === "deteniendo";
  $("cancel-job").textContent = current.estado === "en_cola" ? "Cancelar trabajo" : current.estado === "deteniendo" ? "Parada solicitada…" : "Detener tras esta subred";
  for (const type of ["csv","json"]) {
    $(type + "-download").hidden = !current.csv;
    $(type + "-download").href = "/api/jobs/" + currentId + "/download/" + type;
  }
  $("progress").hidden = !running;
  $("progress").value = current.total ? Math.round(current.procesadas / current.total * 100) : 0;
  const activeGroup = current.grupos.find(g => g.estado === "en_curso");
  let title = "Captura finalizada";
  let description = `${current.capturas} imágenes disponibles. ${current.sin_captura} objetivos sin captura.`;
  if (current.estado === "preparada") {
    title = current.total ? "Objetivos listos para revisar" : skipped ? "Ningún objetivo web en alcance" : "No se han encontrado servicios web";
    description = current.total ? `Se capturarán ${current.total} objetivos web en alcance.${skippedText}`
      : skipped ? `Hay objetivos web, pero ninguno dentro del alcance de la ficha.${skippedText} Si falta algún rango, edita la ficha.`
      : "Puedes consultar los activos y sus servicios en la pestaña Activos. No hay objetivos web que capturar con estas opciones.";
  } else if (current.estado === "en_cola") {
    title = "En cola";
    description = "La captura comenzará cuando termine el trabajo anterior.";
  } else if (current.estado === "en_curso") {
    title = activeGroup ? "Capturando " + activeGroup.subred : "Preparando el navegador…";
    description = `${current.procesadas} de ${current.total} objetivos en subredes completadas. Puedes seguir usando el portal.`;
  } else if (current.estado === "deteniendo") {
    title = "Terminando la subred actual";
    description = "Se conservarán las capturas obtenidas; no se iniciarán más subredes.";
  } else if (current.estado === "interrumpida" || current.estado === "cancelada") {
    title = "Ejecución detenida";
    description = "Los resultados obtenidos se conservan. Los objetivos no intentados aparecen pendientes.";
  } else if (current.estado === "error") {
    title = "La ejecución necesita revisión";
    description = current.error;
  }
  if (current.aviso) description += " " + current.aviso;
  $("run-title").textContent = title;
  $("run-description").textContent = description;
  // Con qué motor de gowitness se captura (se elige en «Opciones de captura» al importar; por defecto, chromedp).
  const motor = current.opciones?.driver, otroMotor = motor === "gorod" ? "chromedp" : "gorod";
  $("run-engine").textContent = motor ? `Motor del navegador: ${motor}` + (current.opciones.reintentar
    ? `. Lo que cargue sin imagen se reintenta con ${otroMotor}.` : ", sin reintento con el otro motor.") : "";
  $("run-engine").hidden = !motor || !current.total;
  updateFilters();
  document.querySelectorAll("[data-tab]").forEach(button => button.setAttribute("aria-selected", String(button.dataset.tab === activeTab)));
  $("filters").hidden = activeTab === "logs" || activeTab === "priority" || activeTab === "vulns" || activeTab === "credentials" || activeTab === "discovery";
  $("results").hidden = activeTab === "logs";
  $("logs").hidden = activeTab !== "logs";
  $("inventory-tools").hidden = activeTab !== "inventory";
  $("priority-tools").hidden = activeTab !== "priority";
  $("vuln-tools").hidden = activeTab !== "vulns";
  $("credential-tools").hidden = activeTab !== "credentials";
  $("discovery-tools").hidden = activeTab !== "discovery";
  document.querySelector(".tab-actions").hidden = activeTab === "logs" || activeTab === "priority" || activeTab === "vulns" || activeTab === "credentials" || activeTab === "discovery";
  const analysis = current.analisis, analysing = activeStates.has(analysis?.estado), progress = analysis?.progreso;
  const whyNot = iaWhyNot();
  $("analyze-job").disabled = mutating || running || analysing || !!whyNot;
  $("analyze-job").textContent = analysing ? (progress ? `Analizando ${progress.hechos} de ${progress.total}…` : "Analizando…")
    : analysis ? "Volver a analizar" : "Analizar con IA";
  $("analyze-job").title = running ? "Espera a que termine la captura" : whyNot;
  for (const id of ["ia-url", "ia-model", "ia-accept"]) $(id).disabled = mutating;
  $("stop-analysis").hidden = !analysing;
  $("stop-analysis").disabled = mutating || analysis?.estado === "deteniendo";
  $("stop-analysis").textContent = analysis?.estado === "en_cola" ? "Cancelar análisis" : analysis?.estado === "deteniendo" ? "Parada solicitada…" : "Detener tras este host";
  const cruce = current.vuln, crossing = activeStates.has(cruce?.estado), vulnProgress = cruce?.progreso;
  $("cross-vulns").disabled = mutating || running || crossing;
  $("cross-vulns").textContent = crossing ? (vulnProgress ? `Cruzando ${vulnProgress.hechos} de ${vulnProgress.total}…` : "Cruzando…")
    : cruce ? "Volver a cruzar" : "Cruzar vulnerabilidades";
  $("cross-vulns").title = running ? "Espera a que termine la captura" : "";
  $("stop-vulns").hidden = !crossing;
  $("stop-vulns").disabled = mutating || cruce?.estado === "deteniendo";
  $("stop-vulns").textContent = cruce?.estado === "en_cola" ? "Cancelar cruce" : cruce?.estado === "deteniendo" ? "Parada solicitada…" : "Detener tras este servicio";
  const prueba = current.credenciales, testing = activeStates.has(prueba?.estado), credProgress = prueba?.progreso;
  $("test-credentials").disabled = mutating || running || testing;
  $("test-credentials").textContent = testing ? (credProgress ? `Probando ${credProgress.hechos} de ${credProgress.total}…` : "Probando…")
    : prueba ? "Volver a probar" : "Probar credenciales";
  const bloqueos = auditById(currentAudit)?.bloqueos || {};
  if (bloqueos.credenciales) $("test-credentials").disabled = true;
  $("test-credentials").title = bloqueos.credenciales || (running ? "Espera a que termine la captura" : "");
  $("credential-socks").textContent = bloqueos.credenciales || "";
  $("credential-socks").hidden = !bloqueos.credenciales;
  $("stop-credentials").hidden = !testing;
  $("stop-credentials").disabled = mutating || prueba?.estado === "deteniendo";
  $("stop-credentials").textContent = prueba?.estado === "en_cola" ? "Cancelar prueba" : prueba?.estado === "deteniendo" ? "Parada solicitada…" : "Detener tras este servicio";
  $("status-filter-label").hidden = activeTab === "inventory";
  $("service-filter-label").hidden = activeTab !== "inventory";
  $("search").placeholder = activeTab === "inventory" ? "IP, nombre, puerto o producto" : "IP, URL o título";
  $("search").setAttribute("aria-label", activeTab === "inventory" ? "Buscar IP, nombre, puerto o producto" : "Buscar IP, URL o título");
  for (const type of ["csv", "json"]) {
    $("inventory-" + type).href = "/api/jobs/" + currentId + "/download/inventory-" + type;
    $("inventory-" + type).hidden = !inventory;
  }
  renderResults();
}
function networkActions(items) {
  // El ZIP incluye todas las capturas de la subred, no solo las filtradas.
  const gi = Number(items[0].key.split("-")[0]), total = current.grupos[gi].capturas;
  const zip = total ? `<a class="secondary" href="/api/jobs/${currentId}/download/captures/${gi}" download>Descargar capturas (${total})</a>` +
    `<button class="secondary" type="button" data-onenote="${gi}" title="Copia «IP:puerto» y su captura debajo, para pegar en OneNote con Ctrl+V">Copiar para OneNote</button>` : "";
  return `<div class="network-actions"><span class="network-count">${items.length} objetivos mostrados</span>${zip}</div>`;
}
const dataUrl = (blob) => new Promise((resolve, reject) => {
  const reader = new FileReader();
  reader.onload = () => resolve(reader.result);
  reader.onerror = () => reject(reader.error);
  reader.readAsDataURL(blob);
});
function copyForOneNote(gi, button) {
  // Todas las capturas de la subred: «IP:puerto» y la imagen debajo, embebida para
  // que lo pegado en OneNote no dependa de que el portal siga abierto.
  const group = current.grupos[gi], shots = group.objetivos.filter(target => target.imagen);
  const hostPort = (target) => (target.ip.includes(":") ? `[${target.ip}]` : target.ip) + ":" + target.puerto;
  const html = Promise.all(shots.map(async target => {
    const response = await fetch(target.imagen);
    if (!response.ok) throw new Error("no se pudo leer la captura de " + hostPort(target));
    return `<p><b>${escapeHtml(hostPort(target))}</b></p><p><img src="${await dataUrl(await response.blob())}" width="720" alt="${escapeHtml(hostPort(target))}"></p>`;
  })).then(parts => new Blob([parts.join("")], {type: "text/html"}));
  const text = new Blob([shots.map(hostPort).join("\n") + "\n"], {type: "text/plain"});
  button.disabled = true;
  button.textContent = "Copiando…";
  // write() se llama dentro del clic, con promesas: el navegador conserva el permiso
  // aunque las imágenes tarden en cargarse.
  navigator.clipboard.write([new ClipboardItem({"text/html": html, "text/plain": text})])
    .then(() => notice(`Copiadas ${shots.length} capturas de ${group.subred}. Pégalas en OneNote con Ctrl+V.`))
    .catch(error => notice("No se pudo copiar al portapapeles: " + error.message))
    .finally(() => { button.disabled = false; button.textContent = "Copiar para OneNote"; });
}
// Servidor y modelo de IA (global, /api/ia-config) y los modelos que ofrece (/api/modelos); se piden al arrancar y
// al abrir Priorización. Un servidor que no está en este equipo no se usa hasta que se marca la casilla de aceptación.
let iaConfig = null, models = null;
function iaWhyNot() {  // por qué no se puede analizar ahora, o "" si se puede
  if (!iaConfig) return models?.error || "Buscando el servidor de IA…";
  if (iaConfig.error) return iaConfig.error;
  if (!iaConfig.modelo) return "Escribe el modelo de IA";
  if (iaConfig.externo && !iaConfig.aceptado) return "Acepta que los datos salgan hacia " + iaConfig.host;
  return "";
}
async function loadModelList() {
  try { models = await request("/api/modelos"); }
  catch (error) { models = {modelos: [], error: error.message}; }
}
async function loadModels(force = false) {
  try { iaConfig = await request("/api/ia-config"); }
  catch (error) { iaConfig = null; models = {modelos: [], error: error.message}; }
  if (iaConfig) await loadModelList();
  renderModels(force);
  if (current) render();
}
function renderModels(force = false) {
  const status = $("ia-status");
  if (!iaConfig) { status.textContent = iaWhyNot(); return; }
  // Lo que el operador está escribiendo no se pisa hasta que lo confirma (change); tras guardar, sí (force).
  if (force || document.activeElement !== $("ia-url")) $("ia-url").value = iaConfig.url;
  if (force || document.activeElement !== $("ia-model")) $("ia-model").value = iaConfig.modelo;
  $("ia-models").innerHTML = (models?.modelos || []).map(item => `<option value="${escapeHtml(item.nombre)}"></option>`).join("");
  $("ia-accept-row").hidden = !iaConfig.externo;
  $("ia-accept").checked = !!iaConfig.aceptado;
  $("ia-accept-host").textContent = iaConfig.host;
  const parts = [iaConfig.error || (iaConfig.externo ? iaConfig.aviso : "Servidor en este equipo: los datos del cliente no salen de él.")];
  if (!iaConfig.error && !(iaConfig.externo && !iaConfig.aceptado)) {
    const names = (models?.modelos || []).map(item => item.nombre);
    parts.push(models?.error ? "No se pudo leer la lista de modelos (" + models.error + "); puedes escribir el nombre a mano."
      : `${names.length} modelos disponibles.`);
    if (!models?.error && names.length && !names.includes(iaConfig.modelo)) parts.push(`«${iaConfig.modelo}» no está en esa lista.`);
  }
  if (!iaConfig.externo) parts.push(iaConfig.clave_definida ? "Clave definida en KERES_IA_CLAVE." : "");
  status.textContent = parts.filter(Boolean).join(" ");
}
async function saveIaConfig(changes) {
  const before = iaConfig;
  try { iaConfig = await request("/api/ia-config", changes); }
  catch (error) { notice(error.message); }  // iaConfig se queda como estaba y la pantalla vuelve a ello
  // La lista de modelos y el aviso de la detección solo dependen del servidor y de su aceptación, no del modelo.
  if (!before || before.url !== iaConfig.url || before.aceptado !== iaConfig.aceptado) {
    await loadModelList();
    loadVersionConfig();
  }
  renderModels(true);
  if (current) render();
}
$("ia-url").addEventListener("change", () => saveIaConfig({url: $("ia-url").value}));
$("ia-model").addEventListener("change", () => saveIaConfig({modelo: $("ia-model").value}));
$("ia-accept").addEventListener("change", () => saveIaConfig({acepta: $("ia-accept").checked}));
$("ia-probe").addEventListener("click", async () => {
  $("ia-probe").disabled = true;
  try { await loadModels(); } finally { $("ia-probe").disabled = false; }
});
function renderPriority() {
  // Lo que escribe el modelo puede venir influido por el equipo analizado: todo pasa por escapeHtml.
  const analysis = current.analisis, items = current.prioridades || [];
  $("more").hidden = true;
  $("result-count").textContent = items.length ? items.length + " host(s) priorizados" : "";
  const key = JSON.stringify(["priority", currentId, analysis, items]);
  if (key === renderKey) return;
  renderKey = key;
  let message = "";
  if (!analysis) message = "Esta ejecución no se ha analizado todavía. Pulsa «Analizar con IA» para ordenar sus hosts en alcance.";
  else if (analysis.estado === "en_cola") message = "El análisis empezará cuando termine el trabajo anterior.";
  else if (analysis.estado === "deteniendo") message = "Deteniendo: el modelo termina el host en curso y no empieza más.";
  else if (analysis.estado === "en_curso") message = "El modelo local está analizando los hosts" +
    (analysis.progreso ? ` (${analysis.progreso.hechos} de ${analysis.progreso.total} hechos)` : "") + ". Puedes seguir usando el portal.";
  else if (analysis.estado !== "completa") message = (labels[analysis.estado] || analysis.estado) + ": " + (analysis.error || "el análisis no terminó.");
  else if (!items.length) message = "No hay hosts en el alcance de la ficha que analizar.";
  if (message && !items.length) { $("results").innerHTML = `<div class="empty-results">${escapeHtml(message)}</div>`; return; }
  // Un análisis nuevo en marcha o que falló no borra el último completo: se avisa encima de su lista.
  const previous = message ? `<div class="notice">${escapeHtml(message + " Se muestra el último análisis completo.")}</div>` : "";
  $("results").innerHTML = previous + '<ol class="priority-list">' + items.map((item, index) => `<li>
    <span class="priority-rank">${index + 1}</span>
    <div class="priority-head"><span class="priority-ip">${escapeHtml(item.ip)}</span><span class="priority-role">${escapeHtml(item.rol || "Rol sin determinar")}</span><span class="badge ${escapeHtml(item.nivel)}">${escapeHtml(labels[item.nivel] || item.nivel)}</span></div>
    <p class="priority-reason">${escapeHtml(item.motivo)}</p>
    ${item.siguiente ? `<p class="priority-next"><strong>Siguiente paso:</strong> ${escapeHtml(item.siguiente)}</p>` : ""}
  </li>`).join("") + "</ol>";
}
function renderCredentials() {
  // Lo que anuncia el equipo (usuario, clave, servicio, detalle) puede venir influido por él: todo pasa por escapeHtml.
  const prueba = current.credenciales, items = current.credenciales_resultados || [];
  $("more").hidden = true;
  const entrados = items.filter(r => r.estado === "entrada").length;
  $("result-count").textContent = items.length ? `${entrados} con contraseña de fábrica, de ${items.length} servicio(s)` : "";
  const key = JSON.stringify(["credentials", currentId, prueba, items]);
  if (key === renderKey) return;
  renderKey = key;
  let message = "";
  if (!prueba) message = "Esta ejecución no se ha probado todavía. Pulsa «Probar credenciales» para intentar las contraseñas de fábrica en sus servicios en alcance.";
  else if (prueba.estado === "en_cola") message = "La prueba empezará cuando termine el trabajo anterior.";
  else if (prueba.estado === "deteniendo") message = "Deteniendo: termina el servicio en curso y no empieza más.";
  else if (prueba.estado === "en_curso") message = "Probando contraseñas de fábrica en los servicios en alcance" +
    (prueba.progreso ? ` (${prueba.progreso.hechos} de ${prueba.progreso.total} servicios)` : "") + ". Puedes seguir usando el portal.";
  else if (prueba.estado !== "completa") message = (labels[prueba.estado] || prueba.estado) + ": " + (prueba.error || "la prueba no terminó.");
  else if (!items.length) message = "No se probó ningún servicio: ningún equipo en alcance encaja con la libreta de credenciales.";
  if (message && !items.length) { $("results").innerHTML = `<div class="empty-results">${escapeHtml(message)}</div>`; return; }
  const previous = message ? `<div class="notice">${escapeHtml(message + " Se muestra la última prueba completa.")}</div>` : "";
  $("results").innerHTML = previous + '<ol class="priority-list">' + items.map((item, index) => `<li>
    <span class="priority-rank">${index + 1}</span>
    <div class="priority-head"><span class="priority-ip">${escapeHtml(item.ip)}:${escapeHtml(String(item.puerto))}</span><span class="priority-role">${escapeHtml(item.servicio)}</span><span class="badge ${escapeHtml(item.estado)}">${escapeHtml(labels[item.estado] || item.estado)}</span></div>
    ${item.estado === "entrada" ? `<p class="priority-reason"><strong>Entró con</strong> ${escapeHtml(item.usuario)} / ${escapeHtml(item.clave)}</p>` : item.detalle ? `<p class="priority-reason">${escapeHtml(item.detalle)}</p>` : ""}
  </li>`).join("") + "</ol>";
}
// Vulnerabilidades: CVE, severidad (en mayúsculas, como la NVD) y nivel de exploit. Los enlaces vienen de fuentes
// públicas y de la NVD: todo pasa por escapeHtml y solo se enlaza http(s).
const SEVERIDAD_LABEL = {CRITICAL: "Crítica", HIGH: "Alta", MEDIUM: "Media", LOW: "Baja"};
const EXPLOIT_LABEL = {confirmado: "Exploit confirmado", sin_verificar: "PoC sin verificar"};
const PRIORIDAD_LABEL = ["exploit confirmado", "CVE crítica", "con CVE", "PoC sin verificar", "sin hallazgos"];
const safeHref = (url) => /^https?:\/\//i.test(String(url)) ? String(url) : "";
function externalLink(url, text) {
  const href = safeHref(url);
  return href ? `<a href="${escapeHtml(href)}" target="_blank" rel="noopener noreferrer">${escapeHtml(text)}</a>` : "";
}
function hostOf(url) { try { return new URL(url).hostname; } catch { return "enlace"; } }
function vulnLine(v) {
  const sev = SEVERIDAD_LABEL[v.severidad] ? `<span class="badge sev-${escapeHtml(v.severidad.toLowerCase())}">${SEVERIDAD_LABEL[v.severidad]}</span>` : "";
  const exploit = EXPLOIT_LABEL[v.exploit_nivel] ? `<span class="badge exploit-${escapeHtml(v.exploit_nivel)}">${EXPLOIT_LABEL[v.exploit_nivel]}</span>` : "";
  const links = (v.enlaces_exploit || []).map(url => externalLink(url, "Exploit en " + hostOf(url))).filter(Boolean).join(" ");
  const sinVersion = v.sin_version ? '<span class="badge sin_version" title="El CPE no trae versión: puede no afectar a este servicio.">Sin versión</span>' : "";
  return `<li><span class="cve-id">${externalLink(v.enlace, v.cve) || escapeHtml(v.cve)}</span>${sinVersion}${sev}${exploit}${links}</li>`;
}
// Las CVE de un CPE sin versión se listan pero no suben la prioridad: con solo esas, el servicio queda en 4.
const priorityText = (servicio) => servicio.prioridad === 4 && servicio.vulns.length ? "solo CVE sin versión" : PRIORIDAD_LABEL[servicio.prioridad] || "";
function vulnSummary(servicio) {
  // Para la columna del inventario: qué se sabe de este servicio, sin confundir «sin datos» con «limpio».
  if (!servicio) return "—";
  if (servicio.estado === "sin_datos") return '<span class="badge sin_datos" title="No se pudo mirar: falta CPE o la base de la NVD no está completa. No significa que esté limpio.">Sin datos</span>';
  if (!servicio.vulns.length) return '<span class="badge sin_vulnerabilidades">Sin vulnerabilidades</span>';
  const worst = servicio.vulns[0];  // la lista llega ordenada: lo más urgente (y con versión), primero
  const tone = worst.sin_version ? "sin_version" : worst.exploit_nivel === "confirmado" ? "exploit-confirmado" : "sev-" + String(worst.severidad).toLowerCase();
  return `<span class="badge ${escapeHtml(tone)}">${servicio.vulns.length} CVE · ${escapeHtml(priorityText(servicio))}</span>` +
    `<details><summary>Ver CVE</summary><ul class="vuln-lines">${servicio.vulns.map(vulnLine).join("")}</ul></details>`;
}
const vulnKey = (ip, protocolo, puerto) => ip + "|" + protocolo + "|" + puerto;
function renderVulns() {
  const cruce = current.vuln, items = current.vulnerabilidades || [];
  $("more").hidden = true;
  const con = items.filter(r => r.vulns.length).length, sinDatos = items.filter(r => r.estado === "sin_datos").length;
  $("result-count").textContent = items.length ? `${con} con vulnerabilidades, de ${items.length} servicio(s)` + (sinDatos ? `; ${sinDatos} sin datos` : "") : "";
  const key = JSON.stringify(["vulns", currentId, cruce, items]);
  if (key === renderKey) return;
  renderKey = key;
  let message = "";
  if (!cruce) message = "Esta ejecución no se ha cruzado todavía. Pulsa «Cruzar vulnerabilidades» para buscar las CVE y los exploits de sus servicios en alcance.";
  else if (cruce.estado === "en_cola") message = "El cruce empezará cuando termine el trabajo anterior.";
  else if (cruce.estado === "deteniendo") message = "Deteniendo: termina el servicio en curso y no empieza más.";
  else if (cruce.estado === "en_curso") message = "Cruzando los servicios en alcance" +
    (cruce.progreso ? ` (${cruce.progreso.hechos} de ${cruce.progreso.total} servicios)` : "") + ". Puedes seguir usando el portal.";
  else if (cruce.estado !== "completa") message = (labels[cruce.estado] || cruce.estado) + ": " + (cruce.error || "el cruce no terminó.");
  else if (!items.length) message = "No se cruzó ningún servicio: ninguno de los de esta ejecución está en el alcance de la ficha.";
  if (message && !items.length) { $("results").innerHTML = `<div class="empty-results">${escapeHtml(message)}</div>`; return; }
  const previous = message ? `<div class="notice">${escapeHtml(message + " Se muestra el último cruce completo.")}</div>` : "";
  $("results").innerHTML = previous + '<ol class="priority-list">' + items.map((item, index) => `<li>
    <span class="priority-rank">${index + 1}</span>
    <div class="priority-head"><span class="priority-ip">${escapeHtml(item.ip)}:${escapeHtml(String(item.puerto))}</span><span class="priority-role">${escapeHtml(item.protocolo.toUpperCase())}${item.prioridad != null ? " · " + escapeHtml(priorityText(item)) : ""}</span>${item.estado === "sin_datos" ? '<span class="badge sin_datos">Sin datos</span>' : item.vulns.length ? "" : '<span class="badge sin_vulnerabilidades">Sin vulnerabilidades</span>'}</div>
    ${item.estado === "sin_datos" ? '<p class="priority-reason">No se pudo mirar este servicio: no tiene CPE, o la base local de la NVD no está completa y no hubo consulta en línea. No significa que esté limpio.</p>' : ""}
    ${item.vulns.length ? `<ul class="vuln-lines">${item.vulns.map(vulnLine).join("")}</ul>` : ""}
  </li>`).join("") + "</ol>";
}
// Pestaña DNS de la ficha: sus rangos y lo descubierto, en tablas que pagina el portal. Los nombres vienen de
// respuestas DNS: se pintan solo con textContent (nodo), nunca con innerHTML.
let dnsData = null, dnsError = "", dnsAudit = "", dnsSeq = 0, dnsVersion = 0, dnsConsulta = {rp: 1, hp: 1}, dnsRangos = new Set(),
  dnsRaiz = null, dnsEnviando = false;
const dnsActivo = () => activeStates.has(dnsData?.descubrimiento?.estado);
const dnsOcupado = () => dnsActivo() || dnsEnviando;
async function dnsCargar() {
  const audit = currentAudit, seq = ++dnsSeq;
  if (audit !== dnsAudit) {
    dnsAudit = audit; dnsData = null; dnsError = ""; dnsConsulta = {rp: 1, hp: 1}; dnsRangos = new Set(); dnsRaiz = null;
    $("dns-server").value = "";  // el servidor de otra ficha no vale aquí: se propone el de esta
  }
  try {
    const data = await request(`/api/audits/${audit}/dns?${new URLSearchParams(dnsConsulta)}`);
    if (seq !== dnsSeq || audit !== currentAudit) return;
    dnsData = data; dnsError = "";
  } catch (error) {
    if (seq !== dnsSeq || audit !== currentAudit) return;
    dnsError = error.message;
  }
  dnsVersion++;
  if (activeTab === "discovery" && current) renderResults();
}
async function dnsPedir(ruta, cuerpo) {
  // Lanzar o detener: la respuesta solo trae el estado; la vista entera se vuelve a pedir con la página que se ve.
  if (dnsEnviando) return;
  dnsEnviando = true; notice(""); renderResults();
  try { await request(`/api/audits/${currentAudit}/${ruta}`, cuerpo); }
  catch (error) { notice(error.message); }
  finally { dnsEnviando = false; await dnsCargar(); }
}
function dnsLanzarRangos(todos) {
  // Servidor DNS (solo nombres), por TCP y la espera entre consultas. El portal lo vuelve a comprobar todo.
  const modo = $("discovery-mode").value, servidor = $("dns-server").value.trim(), tcp = $("dns-tcp").checked;
  const espera = Number($("dns-espera").value || 0);
  if (!Number.isFinite(espera) || espera < 0 || espera > 10) {
    notice("La espera entre consultas va de 0 a 10 segundos."); $("dns-espera").focus(); return;
  }
  if (modo === "nombres" && tcp && !servidor) {
    notice("Por TCP hace falta un servidor DNS: el resolvedor de este equipo no sirve."); $("dns-server").focus(); return;
  }
  dnsPedir("dns", {modo, rangos: todos ? [] : [...dnsRangos], tcp, ...(espera > 0 ? {espera} : {}),
    ...(modo === "nombres" && servidor ? {servidor} : {})});
}
function tabla(cabeceras, filas) {
  return nodo("div", {class: "table-wrap"}, nodo("table", {},
    nodo("thead", {}, nodo("tr", {}, cabeceras.map(texto => nodo("th", {text: texto})))), nodo("tbody", {}, filas)));
}
function paginador(datos, clave, etiqueta) {
  const ir = (pagina) => { dnsConsulta[clave] = pagina; dnsCargar(); };
  const anterior = nodo("button", {class: "secondary", type: "button", text: "Anterior", "aria-label": `${etiqueta}: página anterior`});
  const siguiente = nodo("button", {class: "secondary", type: "button", text: "Siguiente", "aria-label": `${etiqueta}: página siguiente`});
  anterior.disabled = datos.pagina <= 1; siguiente.disabled = datos.pagina >= datos.paginas;
  anterior.addEventListener("click", () => ir(datos.pagina - 1));
  siguiente.addEventListener("click", () => ir(datos.pagina + 1));
  return nodo("div", {class: "paginador"}, nodo("span", {text: `Página ${datos.pagina} de ${datos.paginas} · ${datos.total.toLocaleString("es-ES")} en total`}), anterior, siguiente);
}
function dnsTablaRangos(datos, ocupado) {
  const filas = datos.filas.map(fila => {
    const casilla = nodo("input", {type: "checkbox", "aria-label": `Marcar ${fila.cidr}`});
    casilla.checked = dnsRangos.has(fila.cidr); casilla.disabled = ocupado;
    // Marcar solo cambia el recuento de los botones: la tabla no se repinta y el foco se queda.
    casilla.addEventListener("change", () => { if (casilla.checked) dnsRangos.add(fila.cidr); else dnsRangos.delete(fila.cidr); dnsBotones(); });
    const numero = (valor) => nodo("td", {class: "numero", text: valor.toLocaleString("es-ES")});
    return nodo("tr", {}, nodo("td", {class: "celda-casilla"}, casilla), nodo("td", {}, nodo("code", {text: fila.cidr})),
      nodo("td", {text: cortar(fila.motivo) || "—"}), numero(fila.direcciones), numero(fila.activos), numero(fila.con_nombre));
  });
  if (!filas.length) return nodo("div", {class: "empty-results", text: "La ficha no tiene rangos autorizados. Edítala para añadirlos."});
  return nodo("div", {}, tabla(["", "Rango", "Motivo", "Direcciones", "Activos", "Con nombre"], filas),
    datos.paginas > 1 ? paginador(datos, "rp", "Rangos") : null);
}
function dnsTablaResultados(datos) {
  if (!datos.total) return nodo("div", {class: "empty-results", text: "Todavía no hay nombres ni servidores DNS de las IP en alcance."});
  const filas = datos.filas.map(item => nodo("tr", {}, nodo("td", {}, nodo("code", {text: item.ip})),
    nodo("td", {text: item.modo === "nombres" ? "Nombre (DNS inverso)" : "Servidor DNS"}),
    nodo("td", {text: cortar(item.modo === "nombres" ? item.nombre : item.detalle, 253)})));
  return nodo("div", {}, tabla(["IP", "Qué", "Respuesta"], filas), datos.paginas > 1 ? paginador(datos, "hp", "Encontrado") : null);
}
function dnsEstadoTexto(disc) {
  if (!disc) return "Todavía no se ha lanzado ningún descubrimiento DNS en esta ficha.";
  const nombre = cortar(disc.nombre, 80);
  if (disc.estado === "en_cola") return `${nombre}: en cola, empezará cuando termine el trabajo anterior.`;
  if (disc.estado === "deteniendo") return `${nombre}: deteniendo, no se hacen más consultas.`;
  if (disc.estado === "en_curso") return `${nombre}: consultando` + (disc.progreso ? ` ${disc.progreso.hechas} de ${disc.progreso.total}` : "") + ". Puedes seguir usando el portal.";
  if (disc.estado === "completa") return `${nombre}: completado, ${disc.encontrados} resultado(s).`;
  return `${nombre}: ${labels[disc.estado] || disc.estado}. ${cortar(disc.error, 200)}`;
}
function renderDiscovery() {
  $("more").hidden = true;
  if (!dnsData || dnsAudit !== currentAudit) {
    $("result-count").textContent = "";
    $("results").innerHTML = `<div class="empty-results">${escapeHtml(dnsError || "Cargando…")}</div>`;
    $("stop-discovery").hidden = true; $("dns-estado").textContent = "";
    dnsRaiz = null; renderKey = "";
    return;
  }
  const disc = dnsData.descubrimiento, activo = dnsActivo(), ocupado = dnsOcupado();
  $("dns-estado").textContent = dnsEstadoTexto(disc) + (dnsError ? ` No se pudo actualizar: ${dnsError}` : "");
  $("stop-discovery").hidden = !activo;
  $("stop-discovery").textContent = disc?.estado === "en_cola" ? "Cancelar" : disc?.estado === "deteniendo" ? "Parada solicitada…" : "Detener";
  $("stop-discovery").disabled = dnsEnviando || disc?.estado === "deteniendo";
  const servidor = $("dns-server");
  if (!servidor.value && dnsData.servidor_sugerido && document.activeElement !== servidor) servidor.value = dnsData.servidor_sugerido;
  for (const id of ["discovery-mode", "dns-server", "dns-tcp", "dns-espera"]) $(id).disabled = activo;
  $("discovery-server-field").hidden = $("discovery-mode").value !== "nombres";
  $("result-count").textContent = `${dnsData.rangos.total} rango(s) / ${dnsData.resultados.total} resultado(s)`;
  const nueva = !dnsRaiz || !$("results").contains(dnsRaiz);
  const key = `dns|${currentAudit}|${dnsVersion}|${dnsEnviando}`;
  // Las tablas solo se repintan si cambian los datos.
  if (nueva || key !== renderKey) {
    renderKey = key;
    const boton = (clase, todos, datos) => { const b = nodo("button", {class: clase, type: "button", ...datos}); b.addEventListener("click", () => dnsLanzarRangos(todos)); return b; };
    dnsRaiz = nodo("div", {class: "dns-vista"},
      nodo("section", {}, nodo("h3", {text: "Rangos de la ficha"}),
        nodo("div", {class: "dns-acciones"}, boton("secondary", false, {"data-dns-marcados": ""}), boton("primary", true, {"data-dns-todos": ""})),
        dnsTablaRangos(dnsData.rangos, ocupado)),
      nodo("section", {}, nodo("h3", {text: "Encontrado"}), dnsTablaResultados(dnsData.resultados)));
    $("results").replaceChildren(dnsRaiz);
  }
  dnsBotones();
}
function dnsBotones() {
  // Con la salida por túnel no se lanza: el texto llega del portal, que además lo rechaza.
  const bloqueo = auditById(currentAudit)?.bloqueos?.dns || "";
  $("discovery-socks").textContent = bloqueo;
  $("discovery-socks").hidden = !bloqueo;
  if (!dnsRaiz || !dnsData) return;
  const ocupado = dnsOcupado() || Boolean(bloqueo);
  const marcar = (selector, texto, deshabilitado) => { const b = dnsRaiz.querySelector(selector); b.textContent = texto; b.disabled = deshabilitado; };
  marcar("[data-dns-marcados]", `Lanzar en los marcados (${dnsRangos.size})`, ocupado || !dnsRangos.size);
  marcar("[data-dns-todos]", "Lanzar en todos", ocupado || !dnsData.rangos.total);
}
const ORIGEN_LABEL = {gowitness: "gowitness", ia: "IA", nmap: "Nmap"};
function versionTags(ip, puerto) {
  // Lo que la detección estimó para este servicio (gowitness tal cual + lo que afinó la IA).
  const lecturas = puerto != null ? (current.versiones || {})[ip + ":" + puerto] || [] : [];
  if (!lecturas.length) return "";
  const chips = lecturas.map(l => {
    const texto = [l.producto, l.version].filter(Boolean).join(" ") || "—";
    const conf = l.confianza != null ? ` ${l.confianza}%` : "";
    return `<span class="version-chip version-${l.origen}">${escapeHtml(texto)}<small>${ORIGEN_LABEL[l.origen] || escapeHtml(l.origen)}${conf}</small></span>`;
  }).join("");
  return `<div class="version-tags" aria-label="Producto y versión estimados">${chips}</div>`;
}
function renderResults() {
  if (!current || activeTab === "logs") { $("more").hidden = true; return; }
  if (activeTab === "inventory") { renderInventory(); return; }
  if (activeTab === "priority") { renderPriority(); return; }
  if (activeTab === "vulns") { renderVulns(); return; }
  if (activeTab === "credentials") { renderCredentials(); return; }
  if (activeTab === "discovery") { renderDiscovery(); return; }
  const filtered = rows(), visible = filtered.slice(0, shown);
  $("result-count").textContent = filtered.length + " objetivo(s)";
  $("more").hidden = filtered.length <= shown;
  $("more").textContent = "Mostrar más (" + Math.max(0, filtered.length - shown) + " restantes)";
  const key = JSON.stringify([activeTab,visible,currentId]);
  if (key === renderKey) return;
  renderKey = key;
  if (!filtered.length) {
    $("results").innerHTML = '<div class="empty-results">No hay objetivos que coincidan con estos filtros.</div>';
    return;
  }
  if (activeTab === "targets") {
    $("results").innerHTML = '<div class="table-wrap"><table><thead><tr><th>IP / Puerto</th><th>Protocolo</th><th>Rango</th><th>Subred</th><th>Estado</th><th>HTTP</th></tr></thead><tbody>' +
    visible.map(row => `<tr><td>${escapeHtml(row.ip)}:${row.puerto}</td><td>${row.url.startsWith("https:") ? "HTTPS" : "HTTP"}</td><td>${escapeHtml(rangeText(row.range))}</td><td>${escapeHtml(row.subnet)}</td><td><span class="badge ${badgeClass(estadoFila(row))}">${labels[estadoFila(row)] || row.estado}</span> ${cutBadge(row.bloqueos)}</td><td>${row.codigo || "—"}</td></tr>`).join("") + "</tbody></table></div>";
    return;
  }
  const grouped = new Map();
  for (const row of visible) {
    const key = row.range + "|" + row.subnet;
    if (!grouped.has(key)) grouped.set(key, []);
    grouped.get(key).push(row);
  }
  $("results").innerHTML = [...grouped.values()].map(items => `<section class="network-section"><header class="network-heading"><div><h3>Subred <span>${escapeHtml(items[0].subnet)}</span></h3><p>${items[0].range === "fuera_de_rango" ? "Sin rango asignado" : "Rango " + escapeHtml(items[0].range)}</p>${subnetCutsLine(items[0].subnetCuts)}</div>${networkActions(items)}</header><div class="card-grid">${items.map(row => `<article class="capture-card">
    <div class="card-top"><strong>${escapeHtml(row.ip)}</strong><span class="protocol">${row.url.startsWith("https:") ? "HTTPS" : "HTTP"} :${row.puerto}</span></div>
    ${row.imagen ? `<button class="shot-button" data-image="${row.key}" aria-label="Ampliar captura de ${escapeHtml(row.ip)} puerto ${row.puerto}"><img src="${row.imagen}" alt="Captura de ${escapeHtml(row.url)}" loading="lazy"><span class="shot-hint">Ampliar captura</span></button>` : `<div class="shot-placeholder"><span>${labels[estadoFila(row)] || row.estado}</span>${row.error ? `<p class="capture-error">${escapeHtml(row.error)}</p>` : ""}</div>`}
    <div class="card-info"><p class="card-title" title="${escapeHtml(row.titulo)}">${escapeHtml(row.titulo || (row.imagen ? "Página sin título" : row.sin_pagina ? "Respondió con un error HTTP y sin página" : row.estado === "sin_captura" ? "No se pudo obtener la imagen" : "Pendiente de captura"))}</p><div class="card-bottom"><p class="card-url">${escapeHtml(row.url)}</p>${row.codigo ? `<span class="response-code">HTTP ${row.codigo}</span>` : ""}</div>${cutNotes(row.bloqueos)}${versionTags(row.ip, row.puerto)}</div>
    </article>`).join("")}</div></section>`).join("");
}
function renderInventory() {
  if (!inventory) {
    $("more").hidden = true;
    $("result-count").textContent = "";
    $("results").innerHTML = `<div class="empty-results">${escapeHtml(inventoryError || "Cargando inventario…")}${inventoryError ? '<p><button class="secondary" data-retry-inventory>Reintentar</button></p>' : ""}</div>`;
    renderKey = "";
    return;
  }
  const captures = new Map(current.grupos.flatMap((g, gi) => g.objetivos.map((t, ti) => [t.ip + ":" + t.puerto, {...t, key:gi+"-"+ti}])));
  const empty = inventory.activos.filter(asset => !asset.servicios.length).length;
  $("empty-count").textContent = empty ? ` (${empty})` : "";
  const filtered = inventoryRows();
  const visible = filtered.slice(0, shown);
  $("result-count").textContent = `${new Set(filtered.map(row => row.asset.ip)).size} activos / ${filtered.filter(row => row.port).length} servicios`;
  $("more").hidden = filtered.length <= shown;
  $("more").textContent = "Mostrar más (" + Math.max(0, filtered.length - shown) + " restantes)";
  const cruzados = new Map((current.vulnerabilidades || []).map(s => [vulnKey(s.ip, s.protocolo, s.puerto), s]));
  const key = JSON.stringify(["inventory", visible, currentId, [...captures.values()].map(t => [t.key, t.imagen, t.estado]), current.vulnerabilidades || []]);
  if (key === renderKey) return;
  renderKey = key;
  if (!filtered.length) {
    $("results").innerHTML = '<div class="empty-results">No hay activos o servicios que coincidan con estos filtros.</div>';
    return;
  }
  const grouped = new Map();
  for (const row of visible) {
    const groupKey = row.asset.rango + "|" + row.asset.subred;
    if (!grouped.has(groupKey)) grouped.set(groupKey, []);
    grouped.get(groupKey).push(row);
  }
  $("results").innerHTML = [...grouped.values()].map(items => `<section class="network-section"><header class="network-heading"><div><h3>Subred <span>${escapeHtml(items[0].asset.subred)}</span></h3><p>${escapeHtml(rangeText(items[0].asset.rango))}</p></div></header><div class="table-wrap"><table class="inventory-table"><thead><tr><th>IP / Nombre</th><th>Puerto</th><th>Servicio</th><th>Producto / Versión</th><th>Vulnerabilidades</th><th>Captura web</th></tr></thead><tbody>${items.map(({asset, port}) => {
    const capture = port?.protocolo === "tcp" ? captures.get(asset.ip + ":" + port.puerto) : null;
    const scripts = [...asset.scripts, ...(port?.scripts || [])];
    const details = [port?.detalle, ...(port?.cpe || []), ...scripts.map(s => s.id + ": " + s.output)].filter(Boolean).join("\n\n");
    return `<tr><td>${escapeHtml(asset.ip)}${scopeTag(asset.alcance)}${asset.nombres.length ? `<small>${escapeHtml(asset.nombres.join(", "))}</small>` : ""}</td><td>${port ? port.puerto + "/" + escapeHtml(port.protocolo.toUpperCase()) : "—"}</td><td>${port ? escapeHtml((port.tunel ? port.tunel + "/" : "") + (port.servicio || "Sin identificar")) : "Sin puertos abiertos"}</td><td class="service-data">${escapeHtml([port?.producto, port?.version].filter(Boolean).join(" ") || "—")}${details ? `<details><summary>Datos Nmap</summary><pre>${escapeHtml(details)}</pre></details>` : ""}${port ? `<button class="link-button" data-add-catalog data-producto="${escapeHtml(port.producto||"")}" data-version="${escapeHtml(port.version||"")}" data-servicio="${escapeHtml(port.servicio||"")}">+ catálogo</button>` : ""}${port ? versionTags(asset.ip, port.puerto) : ""}</td><td class="vuln-cell">${port ? vulnSummary(cruzados.get(vulnKey(asset.ip, port.protocolo, port.puerto))) : "—"}</td><td>${capture?.imagen ? `<button class="secondary" data-image="${capture.key}">Ver captura</button>` : capture ? escapeHtml(labels[capture.estado] || capture.estado) : "—"}</td></tr>`;
  }).join("")}</tbody></table></div></section>`).join("");
}
async function loadLogs() {
  const id = currentId;
  const result = await request("/api/jobs/" + id + "/logs");
  if (id === currentId) $("logs").textContent = result.text;
}
async function poll() {
  if (polling || mutating) return;
  polling = true;
  const version = viewVersion;
  try {
    const [allJobs, auditList] = await Promise.all([request("/api/jobs"), request("/api/audits")]);
    if (version !== viewVersion || mutating) return;
    audits = auditList;
    knownJobs = allJobs;
    const hashJob = allJobs.find(job => job.id === location.hash.slice(1));
    // Un enlace a una ejecución abre su cliente; si no, se mantiene el elegido.
    if ((firstPoll && hashJob) || !auditById(currentAudit)) setAudit(hashJob?.auditoria || allJobs[0]?.auditoria || audits[0]?.id || "");
    firstPoll = false;
    renderAudits();
    await refreshScans(version);
    await refreshLdap(version);
    const jobs = allJobs.filter(job => job.auditoria === currentAudit);
    updateJobs(jobs);
    if (currentId && !jobs.some(job => job.id === currentId)) {
      currentId = ""; current = null;
      history.replaceState(null, "", location.pathname);
      render();
    }
    if (!currentId && jobs.length) {
      const id = jobs.some(j => j.id === hashJob?.id) ? hashJob.id : jobs[0].id;
      polling = false;
      await selectJob(id);
      return;
    }
    if (currentId) {
      const id = currentId;
      const detail = await request("/api/jobs/" + id);
      if (id === currentId && version === viewVersion && !mutating) {
        current = detail; render();
        // El avance y el final de un descubrimiento DNS se ven sin recargar.
        if (activeTab === "discovery" && (dnsActivo() || dnsAudit !== currentAudit)) await dnsCargar();
        if (activeTab === "logs") await loadLogs();
      }
    }
  } catch (error) { notice("No se pudo actualizar el portal: " + error.message); }
  finally { polling = false; }
}
function fileList() {
  $("file-list").innerHTML = files.map((file,index) => `<li><span>${escapeHtml(file.name)} · ${Math.ceil(file.size / 1024)} KB</span><button type="button" data-remove="${index}" aria-label="Quitar ${escapeHtml(file.name)}">×</button></li>`).join("");
}
function addFiles(incoming) {
  for (const file of incoming) {
    if (!files.some(f => f.name === file.name && f.size === file.size && f.lastModified === file.lastModified)) files.push(file);
  }
  fileList();
  if (!$("job-name").value && files.length) $("job-name").value = files[0].name.replace(/\.[^.]+$/, "");
}
function scopeSummary(audit) {
  const list = (rules) => "<ul>" + rules.slice(0, 6).map(rule => `<li><code>${escapeHtml(rule.cidr)}</code>${rule.motivo ? " · " + escapeHtml(rule.motivo) : ""}</li>`).join("") +
    (rules.length > 6 ? `<li>y ${rules.length - 6} más</li>` : "") + "</ul>";
  return `<strong>${escapeHtml(audit.nombre)}</strong>` +
    (audit.incluir.length ? `<p>Rangos autorizados (${audit.incluir.length})</p>${list(audit.incluir)}`
      : '<p class="scope-warning">Esta ficha no tiene rangos autorizados: podrás revisar los activos, pero no capturar.</p>') +
    (audit.excluir.length ? `<p>Excluidos (${audit.excluir.length})</p>${list(audit.excluir)}` : "") +
    '<button type="button" class="link-button" data-edit-audit>Editar ficha</button>';
}
// «Opciones de captura»: un solo bloque, el mismo al importar y al escanear con captura; se mueve al diálogo que se abre.
const opcionesCaptura = () => ({hilos:Number($("threads").value),timeout:Number($("timeout").value),delay:Number($("delay").value),formato:$("format").value,
  puertos:$("ports").value,por_servicio:$("by-service").checked,pagina_completa:$("fullpage").checked,driver:$("driver").value,
  reintentar:$("retry").checked,barra_url:$("opt-url-bar").checked});
function llevarOpcionesCaptura(destino) {
  destino.append($("capture-options"));
  // Vuelven a sus valores por defecto (los del HTML) cada vez que se abre un diálogo.
  $("capture-options").querySelectorAll("input, select").forEach(campo => {
    if (campo.type === "checkbox") campo.checked = campo.defaultChecked;
    else if (campo.tagName === "SELECT") campo.value = [...campo.options].find(o => o.defaultSelected)?.value ?? campo.options[0].value;
    else campo.value = campo.defaultValue;
  });
}
function openUpload() {
  const audit = auditById(currentAudit);
  if (!audit) {
    resumeUpload = true;
    openAudit(null, "Antes de subir un Nmap, crea la ficha del cliente con sus rangos autorizados.");
    return;
  }
  llevarOpcionesCaptura($("upload-capture-options"));
  $("capture-options").open = false;
  $("upload-form").reset();
  files = [];
  fileList();
  $("upload-scope").innerHTML = scopeSummary(audit);
  $("upload-error").hidden = true;
  $("upload-dialog").showModal();
  $("job-name").focus();
}
function openAudit(audit, message = "") {
  editingAudit = audit;
  $("audit-title").textContent = audit ? "Editar ficha de cliente" : "Nueva ficha de cliente";
  // Al crear no hay capturas que recalcular: el pie dice qué hará este alcance.
  $("audit-footer").textContent = audit ? "Las capturas ya lanzadas no cambian; las preparadas se recalculan con el alcance nuevo."
    : "Lo que importes o escanees en esta ficha usará este alcance; podrás cambiarlo con «Editar ficha».";
  $("audit-name").value = audit?.nombre || "";
  $("audit-include").value = audit ? scopeLines(audit.incluir) : "";
  $("audit-exclude").value = audit ? scopeLines(audit.excluir) : "";
  $("audit-include-file").value = "";
  $("detect-vpn").hidden = true;
  $("detect-vpn-list").replaceChildren();
  $("audit-socks-dir").value = audit?.socks || "";
  $("audit-socks-on").checked = Boolean(audit?.socks_activo);
  pintarSocks($("audit-socks-dot"), $("audit-socks-estado"), null, "", socksPrueba);
  $("audit-error").textContent = message;
  $("audit-error").hidden = !message;
  $("audit-dialog").showModal();
  $("audit-name").focus();
}
document.querySelectorAll(".new-job").forEach(button => button.addEventListener("click", openUpload));
document.querySelector(".close-upload").addEventListener("click", () => $("upload-dialog").close());
$("nmap-files").addEventListener("change", (event) => addFiles(event.target.files));
$("file-list").addEventListener("click", event => { const button = event.target.closest("[data-remove]"); if (button) { files.splice(Number(button.dataset.remove),1); fileList(); } });
$("upload-scope").addEventListener("click", event => {
  if (!event.target.closest("[data-edit-audit]")) return;
  $("upload-dialog").close();
  openAudit(auditById(currentAudit));
});
$("audit-select").addEventListener("change", () => { setAudit($("audit-select").value); renderAudits(); clearSelection(); poll(); });
$("new-audit").addEventListener("click", () => { resumeUpload = false; openAudit(null); });
$("edit-audit").addEventListener("click", () => { resumeUpload = false; openAudit(auditById(currentAudit)); });
document.querySelector(".close-audit").addEventListener("click", () => $("audit-dialog").close());
function toggleCatalogRecipe() { $("catalog-recipe").hidden = $("catalog-servicio").value !== "http-form"; }
function openCatalog(data) {
  $("catalog-fabricante").value = "";
  $("catalog-producto").value = data.producto || "";
  $("catalog-version").value = data.version || "";
  $("catalog-servicio").value = (data.servicio || "").toLowerCase() === "ftp" ? "ftp" : "http-form";  // adivina; el operador lo ajusta
  for (const id of ["catalog-usuario", "catalog-clave", "catalog-fuente", "catalog-texto-falla"]) $(id).value = "";
  $("catalog-factory").checked = false;
  $("catalog-error").hidden = true;
  toggleCatalogRecipe();
  $("catalog-dialog").showModal();
}
$("catalog-servicio").addEventListener("change", toggleCatalogRecipe);
document.querySelector(".close-catalog").addEventListener("click", () => $("catalog-dialog").close());
$("catalog-form").addEventListener("submit", async event => {
  event.preventDefault();
  const button = $("save-catalog");
  button.disabled = true; $("catalog-error").hidden = true;
  try {
    const servicio = $("catalog-servicio").value;
    const body = {fabricante: $("catalog-fabricante").value, producto: $("catalog-producto").value,
      version: $("catalog-version").value, servicio, fuente: $("catalog-fuente").value,
      credenciales: [{usuario: $("catalog-usuario").value, clave: $("catalog-clave").value}]};
    if (servicio === "http-form") {
      const exito = $("catalog-texto-falla").value ? {texto_falla: $("catalog-texto-falla").value} : {redirige: $("catalog-redirige").checked};
      body.receta = {ruta: $("catalog-ruta").value || "/login", campo_usuario: $("catalog-campo-usuario").value || "usuario", campo_clave: $("catalog-campo-clave").value || "clave", exito};
    }
    await request("/api/catalogo", body);
    $("catalog-dialog").close();
    notice("Añadida al catálogo. Compártela con el equipo subiendo el cambio del repo.");
    if (currentId) await loadInventory(currentId, viewVersion);
  } catch (error) { $("catalog-error").hidden = false; $("catalog-error").textContent = error.message; }
  finally { button.disabled = false; }
});
$("audit-socks-test").addEventListener("click", probarSocks);
$("audit-include-file").addEventListener("change", async (event) => {
  try { const file = event.target.files[0]; if (file) { if (file.size > 256000) throw new Error("El fichero de rangos es demasiado grande"); $("audit-include").value = await file.text(); } }
  catch (error) { $("audit-error").hidden = false; $("audit-error").textContent = error.message; }
});
$("audit-form").addEventListener("submit", async event => {
  event.preventDefault();
  const button = $("save-audit");
  button.disabled = true;
  $("audit-error").hidden = true;
  try {
    const body = {nombre: $("audit-name").value, incluir: $("audit-include").value, excluir: $("audit-exclude").value};
    // La ficha puede llegar guardada y con un aviso: alguna captura en marcha no recibió el alcance nuevo.
    let {aviso, ...saved} = await request(editingAudit ? "/api/audits/" + editingAudit.id : "/api/audits", body);
    // La salida por túnel va aparte y solo si cambió; su aviso nombra las capturas en marcha que siguen como empezaron.
    const salida = {direccion: $("audit-socks-dir").value.trim(), activo: $("audit-socks-on").checked};
    if (salida.direccion !== (saved.socks || "") || salida.activo !== Boolean(saved.socks_activo)) {
      try {
        const {aviso: avisoSocks, ...conSalida} = await request(`/api/audits/${saved.id}/socks`, salida);
        saved = conSalida;
        aviso = [aviso, avisoSocks].filter(Boolean).join(" ");
        socksDe = null;  // el indicador se vuelve a pedir con la salida nueva
      } catch (error) {
        // La ficha ya existe: volver a guardar la edita, no crea otra.
        audits = [saved, ...audits.filter(audit => audit.id !== saved.id)];
        editingAudit = saved;
        setAudit(saved.id); renderAudits();
        throw new Error("La ficha se guardó, pero la salida por túnel no: " + error.message);
      }
    }
    audits = [saved, ...audits.filter(audit => audit.id !== saved.id)];
    const switched = saved.id !== currentAudit;
    setAudit(saved.id);
    renderAudits();
    $("audit-dialog").close();
    if (switched) clearSelection();
    else if (currentId) await loadInventory(currentId, viewVersion);  // el alcance cambia las etiquetas
    // notice() escribe con textContent: el aviso del portal nunca entra como HTML.
    notice(aviso || (editingAudit ? "Ficha guardada. Las capturas sin lanzar se han recalculado con el alcance nuevo." : ""));
    await poll();
    if (resumeUpload) { resumeUpload = false; openUpload(); }
  } catch (error) { $("audit-error").hidden = false; $("audit-error").textContent = error.message; }
  finally { button.disabled = false; }
});
for (const type of ["dragenter","dragover"]) $("dropzone").addEventListener(type, event => { event.preventDefault(); $("dropzone").classList.add("dragging"); });
for (const type of ["dragleave","drop"]) $("dropzone").addEventListener(type, event => { event.preventDefault(); $("dropzone").classList.remove("dragging"); if (type === "drop") addFiles(event.dataTransfer.files); });
$("upload-form").addEventListener("submit", async event => {
  event.preventDefault();
  $("upload-error").hidden = true;
  const button = $("prepare-job");
  button.disabled = true; button.textContent = "Analizando archivos…";
  try {
    if (!files.length || files.length > 20) throw new Error("Selecciona entre 1 y 20 archivos de nmap.");
    if (files.some(f => f.size > 10 * 1024 * 1024) || files.reduce((s,f)=>s+f.size,0) > 24 * 1024 * 1024) throw new Error("Máximo 10 MB por archivo y 24 MB en total.");
    const payload = {nombre:$("job-name").value,auditoria:currentAudit,archivos:await Promise.all(files.map(async file => ({nombre:file.name,contenido:await file.text()}))),
      opciones:opcionesCaptura()};
    const result = await request("/api/jobs", payload);
    $("upload-dialog").close();
    notice("");
    await selectJob(result.id);
  } catch (error) { $("upload-error").hidden = false; $("upload-error").textContent = error.message; }
  finally { button.disabled = false; button.textContent = "Revisar objetivos"; }
});
$("jobs").addEventListener("click", event => { const button = event.target.closest("[data-id]"); if (button) selectJob(button.dataset.id).catch(error => notice(error.message)); });
for (const id of ["range-filter","subnet-filter","status-filter","service-filter","hide-empty","search"]) $(id).addEventListener(id === "search" ? "input" : "change", () => { shown=60; updateFilters(); renderResults(); });
document.querySelectorAll("[data-tab]").forEach(button => button.addEventListener("click", () => { activeTab=button.dataset.tab; shown=60; render(); if (activeTab === "logs") loadLogs().catch(error=>notice(error.message)); if (activeTab === "priority") loadModels(); if (activeTab === "discovery") dnsCargar(); }));
$("more").addEventListener("click", () => { shown += 60; renderResults(); });
async function action(type, body = {}) {
  if (mutating) return;
  const id = currentId;
  mutating = true; render(); notice("");
  try { const result = await request("/api/jobs/" + id + "/" + type, body); if (id === currentId) { current=result; if (type === "start") activeTab="gallery"; render(); } await poll(); }
  catch (error) { notice(error.message); }
  finally { mutating=false; render(); }
}
// Ajuste de la detección de versión (global y persistente): apagada de serie, con motor elegible.
let versionConfig = null;
async function loadVersionConfig() {
  try { versionConfig = await request("/api/version-config"); }
  catch { versionConfig = {enabled: false, engine: "openai"}; }
  renderVersionSetting();
}
function renderVersionSetting() {
  if (!versionConfig) return;
  $("version-enabled").checked = !!versionConfig.enabled;
  $("version-engine").value = versionConfig.engine || "openai";
  // El aviso lo da el servidor: con Claude, o con un servidor de IA que no está en este equipo.
  $("version-warning").hidden = !versionConfig.aviso;
  $("version-warning").textContent = versionConfig.aviso || "";
}
async function saveVersionConfig() {
  // Con el servidor de IA de arriba, la detección usa su modelo; con Claude, el del servidor del portal.
  const engine = $("version-engine").value;
  try {
    versionConfig = await request("/api/version-config", {enabled: $("version-enabled").checked, engine});
    renderVersionSetting();
  } catch (error) { notice("No se pudo guardar el ajuste de detección: " + error.message); }
}
$("version-enabled").addEventListener("change", saveVersionConfig);
$("version-engine").addEventListener("change", saveVersionConfig);
$("start-job").addEventListener("click", () => action("start"));
$("analyze-job").addEventListener("click", () => action("analizar"));
$("stop-analysis").addEventListener("click", () => action("detener-analisis"));
$("test-credentials").addEventListener("click", () => {
  if (confirm("Esto intentará entrar en los servicios en alcance de esta ejecución con sus contraseñas de fábrica. ¿Seguir?")) action("probar-credenciales");
});
$("stop-credentials").addEventListener("click", () => action("detener-credenciales"));
$("cross-vulns").addEventListener("click", () => action("cruzar-vulnerabilidades"));
$("stop-vulns").addEventListener("click", () => action("detener-vulnerabilidades"));
$("discovery-mode").addEventListener("change", () => { $("discovery-server-field").hidden = $("discovery-mode").value !== "nombres"; });
$("stop-discovery").addEventListener("click", () => dnsPedir("dns-detener", {}));
async function detectNetworks(fill) {
  // Lee las interfaces, las rutas de VPN y Tailscale del equipo (solo sugiere); el alcance lo revisa el usuario.
  $("detect-vpn").hidden = true;          // la lista de un clic anterior no sobrevive a uno que no encuentra nada
  try {
    const data = await request("/api/redes");
    if (!data.redes.length && !data.vpn.length) { notice("No se detectaron redes en este equipo; escríbelas a mano."); return; }
    fill(data.redes, data.vpn);
  } catch (error) { notice("No se pudieron detectar las redes: " + error.message); }
}
// Cómo llega cada línea de «Detectadas por VPN» y por qué no se añadió, si no se añadió. Todo es texto
// (el portal ya recorta los campos; `cortar` quita además los caracteres de control).
const vpnOrigen = (e) => e.tipo === "ruta" ? "ruta por " + cortar(e.nombre)
  : e.tipo === "subred" ? "subred de Tailscale, vía " + cortar(e.nombre) : "Tailscale" + (e.so ? " · " + cortar(e.so) : "");
const vpnEstado = (e) => e.propuesta ? "añadida"
  : [e.ajena && "de " + (cortar(e.dueno) || "otro usuario"), !e.en_linea && "sin conexión", "no añadida"].filter(Boolean).join(" · ");
const vpnMotivo = (e) => (e.tipo === "ruta" ? "VPN: " : "Tailscale: ") + cortar(e.nombre);
const valorDeLinea = (linea) => linea.split("#")[0].trim();
$("detect-networks").addEventListener("click", () => detectNetworks((redes, vpn) => {
  // Añade lo propio que falte a los rangos autorizados, sin pisar lo escrito; lo de VPN, con su origen tras «#».
  const lineas = $("audit-include").value.split("\n").map(s => s.trim()).filter(Boolean);
  const valores = new Set(lineas.map(valorDeLinea));
  const deVpn = scopeLines(vpn.filter(e => e.propuesta).map(e => ({cidr: e.red, motivo: vpnMotivo(e)}))).split("\n");
  for (const linea of [...redes, ...deVpn].filter(Boolean)) {
    if (!valores.has(valorDeLinea(linea))) { valores.add(valorDeLinea(linea)); lineas.push(linea); }
  }
  $("audit-include").value = lineas.join("\n");
  $("detect-vpn-list").replaceChildren(...vpn.map(e => nodo("li", {},
    nodo("code", {text: e.red}), e.tipo === "maquina" ? " " + cortar(e.nombre) : null,
    nodo("small", {text: vpnOrigen(e) + " · " + vpnEstado(e)}))));
  $("detect-vpn").hidden = !vpn.length;
}));
$("detect-networks-scope").addEventListener("click", () => detectNetworks((redes, vpn) => {
  const propuestas = vpn.filter(e => e.propuesta);
  const partes = [];
  if (redes.length) partes.push("Redes de este equipo: " + redes.join(", ") + ".");
  if (propuestas.length) partes.push("Por VPN: " + propuestas.map(e => e.red + " (" + vpnMotivo(e) + ")").join(", ") + ".");
  if (vpn.length > propuestas.length) partes.push(`Por VPN, ${vpn.length - propuestas.length} más de otros usuarios o sin conexión, que no se proponen.`);
  notice(partes.join(" ") + " Añade las que toquen al alcance de la ficha para descubrir en ellas.");
}));
$("export-hosts").addEventListener("click", () => exportHosts(false));
$("export-web").addEventListener("click", () => exportHosts(true));
$("cancel-job").addEventListener("click", () => action("cancel"));
$("delete-job").addEventListener("click", () => {
  if (!current || mutating || activeStates.has(current.estado)) return;
  deletionTarget = {id: current.id, nombre: current.nombre};
  $("delete-name").textContent = current.nombre;
  $("delete-error").hidden = true;
  $("delete-dialog").showModal();
  $("cancel-delete").focus();
});
$("cancel-delete").addEventListener("click", () => $("delete-dialog").close());
$("delete-dialog").addEventListener("cancel", event => { if (mutating) event.preventDefault(); });
$("confirm-delete").addEventListener("click", async () => {
  if (!deletionTarget || mutating) return;
  const target = deletionTarget;
  mutating = true; ++viewVersion; render(); notice("");
  $("delete-error").hidden = true;
  $("confirm-delete").disabled = $("cancel-delete").disabled = true;
  $("confirm-delete").textContent = "Borrando…";
  let deleted = false;
  try {
    const answer = await request("/api/jobs/" + target.id + "/delete", {});
    deleted = true;
    if (currentId === target.id) {
      currentId = ""; current = null;
      history.replaceState(null, "", location.pathname);
    }
    $("delete-dialog").close();
    deletionTarget = null;
    // notice() escribe con textContent: el aviso del portal nunca entra como HTML.
    notice("Ejecución borrada: " + target.nombre + (answer.aviso ? ". " + answer.aviso : ""));
  } catch (error) {
    $("delete-error").textContent = error.message;
    $("delete-error").hidden = false;
  } finally {
    mutating = false; render();
    $("confirm-delete").disabled = $("cancel-delete").disabled = false;
    $("confirm-delete").textContent = "Borrar definitivamente";
  }
  if (deleted) {
    await poll();
    document.querySelector(".new-job").focus();
  }
});
$("results").addEventListener("click", event => {
  if (event.target.closest("[data-retry-inventory]")) { loadInventory(currentId, viewVersion); return; }
  const addCat = event.target.closest("[data-add-catalog]");
  if (addCat) { openCatalog(addCat.dataset); return; }
  const onenote = event.target.closest("[data-onenote]");
  if (onenote) { copyForOneNote(Number(onenote.dataset.onenote), onenote); return; }
  const button = event.target.closest("[data-image]");
  if (!button) return;
  const [gi,ti] = button.dataset.image.split("-").map(Number), group=current.grupos[gi], target=group.objetivos[ti];
  $("image-title").textContent = target.titulo || target.ip;
  $("image-url").textContent = target.url;
  $("image-meta").textContent = "Subred " + group.subred + " / " + rangeText(group.rango) + " / HTTP " + target.codigo;
  $("full-image").src = target.imagen; $("full-image").alt = "Captura de " + target.url;
  $("image-download").href = target.imagen;
  $("image-dialog").showModal();
});
$("close-image").addEventListener("click", () => $("image-dialog").close());
$("scan-audit").addEventListener("click", openScan);
document.querySelector(".close-scan").addEventListener("click", () => $("scan-dialog").close());
$("scan-form").addEventListener("change", event => {
  // Las opciones de captura no cambian lo que se escanea: no hace falta recalcular el resumen.
  if (event.target.closest("#capture-options")) return;
  $("scan-capture-options").hidden = $("scan-capture-options").disabled = !$("scan-capture").checked;
  updateScanSummary();
});
$("scan-form").addEventListener("submit", async event => {
  event.preventDefault();
  const launch = $("launch-scan");
  launch.disabled = true;
  $("scan-error").hidden = true;
  try {
    const capturar = $("scan-capture").checked;
    await request(`/api/audits/${currentAudit}/escanear`, {rangos: scanChecked("scan-range"), presets: scanChecked("scan-preset"), capturar,
      nombre: $("scan-name").value, ...(capturar ? {captura: opcionesCaptura()} : {})});
    $("scan-dialog").close();
    await refreshScans();
  } catch (error) {
    $("scan-error").textContent = error.message;
    $("scan-error").hidden = false;
    launch.disabled = false;
  }
});
$("scan-list").addEventListener("click", async event => {
  const stop = event.target.closest("[data-stop]"), open = event.target.closest("[data-open]");
  if (open) { await selectJob(open.dataset.open); return; }
  if (!stop) return;
  stop.disabled = true;
  try { await request("/api/escaneos/" + stop.dataset.stop + "/detener", {}); }
  catch (error) { notice(error.message); }
  await refreshScans();
});
$("ldap-open-import").addEventListener("click", () => {
  $("ldap-query-dialog").close();
  $("ldap-import-error").hidden = true;
  $("ldap-import-form").reset();
  $("ldap-import-dialog").showModal();
});
document.querySelector(".close-ldap-import").addEventListener("click", () => $("ldap-import-dialog").close());
$("ldap-import-form").addEventListener("submit", async event => {
  event.preventDefault();
  const launch = $("launch-ldap-import"), file = $("ldap-import-file").files[0];
  $("ldap-import-error").hidden = true;
  if (!file) return;
  launch.disabled = true;
  try {
    const contenido = await file.text();
    await request(`/api/audits/${currentAudit}/ldap-importar`, {nombre: file.name, contenido});
    $("ldap-import-dialog").close();
    $("ldap-import-form").reset();
    await refreshLdap();
  } catch (error) {
    $("ldap-import-error").textContent = error.message;
    $("ldap-import-error").hidden = false;
  } finally { launch.disabled = false; }
});

// -- Consulta LDAP (interactiva: resultados en pantalla + log guardado en la ficha) --
let ldapLibrary = null;

function ldapAttrTokens(raw) { return (raw || "").split(/[\s,]+/).filter(Boolean); }

// true si los atributos son una lista concreta (no vacía, sin «*») que NO incluye objectClass: se ha quitado a mano.
function ldapAttrsOmitObjectClass(raw) {
  const toks = ldapAttrTokens(raw);
  if (!toks.length || toks.some(t => t === "*")) return false;   // vacío o «*» ya devuelven objectClass
  return !toks.some(t => t.toLowerCase() === "objectclass");
}

// objectClass añadido si la lista es concreta y no lo tenía; vacío o «*» se dejan igual. El log es para
// bofhound y sin objectClass los objetos salen como «Unknown Objects».
function ldapAttrsWithObjectClass(raw) {
  if (!ldapAttrsOmitObjectClass(raw)) return raw;
  const limpio = (raw || "").trim();
  return limpio ? limpio + ", objectClass" : "objectClass";
}

async function loadLdapLibrary() {
  if (ldapLibrary) return ldapLibrary;
  const data = await request("/api/ldap-biblioteca");
  ldapLibrary = data.biblioteca || [];
  const groups = {};
  ldapLibrary.forEach((e, i) => { (groups[e.seccion] = groups[e.seccion] || []).push([i, e.titulo]); });
  let html = '<option value="">— Elige una consulta para empezar —</option>';
  for (const [sec, items] of Object.entries(groups)) {
    html += `<optgroup label="${escapeHtml(sec)}">` +
      items.map(([i, t]) => `<option value="${i}">${escapeHtml(t)}</option>`).join("") + "</optgroup>";
  }
  $("ldap-query-lib").innerHTML = html;
  return ldapLibrary;
}

const LDAP_AVISO_TLS = "No se verifica el certificado del DC: con un LDAPS sin verificar, quien esté en medio " +
  "podría leer la contraseña del bind. Úsalo solo en redes de confianza.";
const LDAP_AVISO_PLANO = "Sin TLS, el usuario y la contraseña viajan sin cifrar. Una VPN solo los protege dentro " +
  "del túnel, no desde su salida hasta el DC.";
function ldapTlsNotice() {
  $("ldap-query-notice").textContent = $("ldap-query-tls").checked ? LDAP_AVISO_TLS : LDAP_AVISO_PLANO;
}

function openLdapQuery() {
  if (!currentAudit) return;
  $("ldap-dc-list").innerHTML = (ldapInfo.controladores || []).map(ip => `<option value="${escapeHtml(ip)}">`).join("");
  $("ldap-query-dc").value = ldapInfo.controladores?.[0] || "";
  $("ldap-query-user").value = ""; $("ldap-query-pass").value = "";
  $("ldap-query-filter").value = "(objectClass=*)"; $("ldap-query-attrs").value = ""; $("ldap-query-base").value = "";
  $("ldap-query-scope").value = "2"; $("ldap-query-lib").value = "";
  $("ldap-query-port").value = "636"; $("ldap-query-tls").checked = true; ldapTlsNotice();
  $("ldap-query-note").hidden = true; $("ldap-query-error").hidden = true;
  $("ldap-query-results").hidden = true;
  $("ldap-query-sent").textContent = ""; $("ldap-query-sent").className = "badge";
  loadLdapLibrary().catch(() => {});   // si falla, los campos siguen editables a mano
  $("ldap-query-dialog").showModal();
}

$("ldap-query-lib").addEventListener("change", event => {
  const e = ldapLibrary && ldapLibrary[event.target.value];
  if (!e) return;
  $("ldap-query-filter").value = e.filtro;
  // Las plantillas CRTO llegan verbatim; muchas no listan objectClass. Se añade para que bofhound lo reciba.
  $("ldap-query-attrs").value = ldapAttrsWithObjectClass((e.atributos || []).join(", "));
  $("ldap-query-scope").value = String(e.scope == null ? 2 : e.scope);
  $("ldap-query-base").value = e.base || "";
  const note = $("ldap-query-note");
  if (e.nota) { note.textContent = e.nota; note.hidden = false; } else { note.hidden = true; }
});

function renderLdapEntries(res) {
  $("ldap-query-summary").textContent =
    `${res.objetos} objeto(s)${res.truncado ? ` · mostrando ${res.filas.length}` : ""} · base ${res.base}` +
    (res.dns_host ? ` · ${res.dns_host}` : "");
  const warn = $("ldap-query-warnings"), avisos = res.avisos || [];
  if (avisos.length) { warn.textContent = avisos.join(" · "); warn.hidden = false; } else { warn.hidden = true; }
  $("ldap-query-entries").innerHTML = res.filas.map(f => {
    const attrs = f.atributos.map(([n, v]) =>
      `<div class="ldap-attr"><span class="ldap-attr-name">${escapeHtml(n)}</span><span class="ldap-attr-val">${escapeHtml(v)}</span></div>`).join("");
    return `<div class="ldap-entry"><div class="ldap-dn">${escapeHtml(f.dn)}</div>${attrs}</div>`;
  }).join("") || '<p class="field-hint">Sin resultados para este filtro.</p>';
  const sent = $("ldap-query-sent");
  if (res.ldap_id) { sent.textContent = "Log guardado"; sent.className = "badge complete"; }
  else if (res.objetos > 0) { sent.textContent = "Log no guardado"; sent.className = "badge error"; }
  else { sent.textContent = ""; sent.className = "badge"; }
  $("ldap-query-log").hidden = !res.ldap_id;
  if (res.ldap_id) $("ldap-query-log").href = `/api/ldap/${res.ldap_id}/log`;
  $("ldap-query-results").hidden = false;
}

$("ldap-query-tls").addEventListener("change", () => {
  // Con los puertos estándar, el puerto sigue a la casilla; uno a medida se respeta.
  const port = $("ldap-query-port"), tls = $("ldap-query-tls").checked;
  if (tls && port.value === "389") port.value = "636";
  else if (!tls && port.value === "636") port.value = "389";
  ldapTlsNotice();
});
$("ldap-query-audit").addEventListener("click", openLdapQuery);
document.querySelector(".close-ldap-query").addEventListener("click", () => $("ldap-query-dialog").close());
$("ldap-query-form").addEventListener("submit", async event => {
  event.preventDefault();
  const atributos = $("ldap-query-attrs").value.trim();
  let omitirObjectClass = false;
  if (ldapAttrsOmitObjectClass(atributos)) {
    if (!window.confirm("Has quitado objectClass de los atributos. Sin objectClass, bofhound no puede clasificar " +
        "los objetos y en BloodHound salen como «Unknown Objects», sin datos útiles. " +
        "¿Ejecutar la consulta igualmente?")) return;   // se queda en el formulario para que vuelva a ponerlo
    omitirObjectClass = true;
  }
  const launch = $("launch-ldap-query");
  launch.disabled = true; $("ldap-query-error").hidden = true;
  try {
    const res = await request(`/api/audits/${currentAudit}/ldap-consulta`, {
      dc: $("ldap-query-dc").value.trim(), usuario: $("ldap-query-user").value.trim(),
      contrasena: $("ldap-query-pass").value, filtro: $("ldap-query-filter").value.trim(),
      atributos, scope: Number($("ldap-query-scope").value),
      puerto: Number($("ldap-query-port").value), tls: $("ldap-query-tls").checked,
      base: $("ldap-query-base").value.trim(), omitir_objectclass: omitirObjectClass});
    $("ldap-query-pass").value = "";   // la contraseña no se queda en el formulario
    renderLdapEntries(res);
    if (res.ldap_id) await refreshLdap();   // la consulta aparece en «Consultas LDAP de esta ficha»
  } catch (error) {
    $("ldap-query-error").textContent = error.message; $("ldap-query-error").hidden = false;
  } finally { launch.disabled = false; }
});
async function boot() {
  try {
    const bootstrap = await request("/api/bootstrap");
    token=bootstrap.token; engine=bootstrap.engine;
    if (bootstrap.version) $("app-version").textContent = " · v" + bootstrap.version.split(".").slice(0, 2).join(".");
    $("engine-status").textContent = engine.ready ? "Motor preparado" : "Motor no disponible";
    $("engine-dot").classList.toggle("error", !engine.ready);
    if (!engine.ready) notice(engine.error);
    showMigrationFailures(bootstrap.migration_failures || []);
    loadModels();
    loadVersionConfig();
    await poll();
  } catch (error) { notice("No se pudo conectar: " + error.message); }
  setInterval(poll, 2000);
}
boot();
