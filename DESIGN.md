# Keres

## Función y jerarquía

Herramienta local para revisar capturas web obtenidas a partir de Nmap. La unidad de trabajo es una ejecución; dentro de ella, una subred y sus IP/puertos. La imagen de la web es el contenido principal. La marca Keres se acompaña del logo elegido por el usuario: un laberinto en rombo entre dos alas rojas, con fondo transparente. El original, de 1254 px, está en `design/logo.webp` y es el que muestra el README. El portal usa `keres/static/logo.png`, una copia de 128 px y 21 KB sacada de ese original con el decodificador de imágenes de Windows (cualquier editor que exporte PNG con transparencia sirve para regenerarla). La sirve el propio portal (sin recursos externos), mide 48 px en la columna lateral y es también el icono de la pestaña. Sus degradados y relieve se apartan del diseño plano del resto de la interfaz: es una elección expresa del usuario, como la paleta.

El historial permanece en una columna lateral en escritorio y una fila desplazable en móvil. El encabezado identifica la ejecución. Los recuentos son una franja compacta, seguidos por las acciones, las vistas y los filtros. Cada subred abre un grupo de capturas. IP y protocolo aparecen encima de la imagen; título, URL y estado HTTP debajo. Una imagen sin título no se presenta como pendiente.

## Paleta Pizarra

Grises azulados fríos y el verde del logo, `#6FB8A0`. Se eligió entre tres propuestas (Salvia, Pizarra y Bosque) el 2026-11-12; sustituye a la paleta negro/rojo de la etapa Dédalo. Los estados conservan un texto descriptivo además del color.

| Rol | Claro | Oscuro |
| --- | --- | --- |
| Fondo | #edf0f4 | #0d1319 |
| Superficie | #ffffff | #151c24 |
| Agrupación | #e0e5eb | #1b242d |
| Texto | #17202b | #e8eef3 |
| Texto secundario | #505e6d | #a3b0bd |
| Acción de marca | #217a6c | #6fb8a0 |
| Enlace | #1b6a5f | #86cdb6 |
| Selección | #d5ebe6 | #17332e |

En oscuro la acción es el verde exacto del logo; en claro `#6FB8A0` solo llega a 2,32:1 sobre blanco, así que acción y enlace usan un verde más profundo y el logo conserva el original. Los botones oscuros usan texto casi negro sobre verde; los claros, blanco sobre verde profundo. Éxito es un verde oliva en claro y amarillento en oscuro, distinto del de marca; atención y error conservan ámbar y rojo. Todos son tokens independientes, reservados para estados reales. El contraste se verifica con `python design/check-contrast.py`: 4.5:1 para texto normal y 3:1 para iconos y foco.

## Tipografía

- Tahoma para controles y lectura: disponible en el Windows de uso, formas compactas y claras. Verdana como alternativa.
- Bahnschrift local para título y recuentos, con Tahoma como alternativa. Fuente comprobada en `C:/Windows/Fonts/bahnschrift.ttf`; no se descargan fuentes externas.
- Consolas exclusivamente para IP, CIDR, URLs, código y registros, con Liberation Mono como alternativa.
- Texto de interfaz 12–14 px; IP 17 px; títulos 27–30 px. Sin etiquetas decorativas en mayúsculas espaciadas.

## Componentes y estados

- Bordes de 3–4 px de radio en controles e imágenes; 8 px en diálogos. Sin sombras de tarjetas ni fondos borrosos.
- Las capturas no se envuelven en otra tarjeta: imagen y ficha comparten alineación.
- Los errores de captura ocupan el espacio de la imagen y explican el motivo.
- Vulnerabilidades (pestaña propia y columna del inventario): sin tokens nuevos. Crítica, alta y exploit confirmado usan el token de error; media y PoC sin verificar, el de atención; baja, «Sin datos» y «Sin versión» (CVE de un CPE sin versión, que no suben la prioridad), el secundario; «Sin vulnerabilidades», el de éxito. Cada marca lleva su texto, y «Sin datos» nunca se pinta como «Sin vulnerabilidades». Los enlaces externos (NVD, exploits) solo se enlazan si son http(s) y abren con `rel="noopener noreferrer"`.
- «Detectadas por VPN», bajo «Detectar mis redes» en el diálogo de la ficha: un título de 13 px y una lista con desplazamiento propio (168 px como máximo), una entrada por línea separada por el borde: la IP o el CIDR en fuente de datos y el nombre; debajo, en texto secundario, de dónde sale y si se añadió («añadida», o «de usuario · sin conexión · no añadida»). Sin colores nuevos: lo no añadido se distingue por el texto. Todo lo que viene de Tailscale se pinta como texto, recortado.
- Pestaña DNS: junto al modo, «Servidor DNS» (`model-choice`, solo en «Nombres»), la casilla «Por TCP» (`toggle`) y «Espera entre consultas (s)» (`model-choice`, campo estrecho). Debajo, dos bloques con título («Rangos de la ficha», con casillas y «Lanzar en los marcados» / «Lanzar en todos», y «Encontrado»), cada uno con su tabla paginada de 50 en 50 («Página N de M», «Anterior», «Siguiente»). Marcar una casilla solo cambia el recuento del botón: la tabla no se repinta y el foco se queda. Lo que viene de la red se pinta como texto, recortado. Sin colores nuevos.
- Salida por túnel SOCKS, al final del diálogo de la ficha y separada por una línea como «Opciones avanzadas»: una fila con la puerta (fuente de datos), «Activar», «Probar» y el punto con su texto («La puerta responde» / «La puerta no responde»). Arriba, el indicador dice «Túnel desactivado» (gris), «Túnel activo · puerta» (verde) o «Túnel sin conexión · puerta» (rojo); solo se sondea con la salida activada, cada 10 s. Con ella activada, «Escanear con Nmap» los botones de lanzar de la pestaña DNS y «Probar credenciales» quedan desactivados y una línea explica por qué. Sin colores nuevos.
- Foco visible de 2 px. Los controles de archivos tienen foco en el contenedor. Los diálogos conservan cierre por Escape y restauración del foco.
- Los temas se guardan en `keres-theme`; se recupera la preferencia anterior de `dedalo-theme` o `prometheus-theme` si todavía no existe una válida. Sin elección previa, se respeta el sistema. La paleta no altera las imágenes capturadas.
- Rejilla de capturas adaptable. A 760 px o menos, historial horizontal y filtros en dos columnas; búsqueda y estado ocupan la fila completa. Las tablas tienen desplazamiento propio.
- Transiciones de estado cortas, sin zoom de imágenes ni animaciones decorativas; se respeta movimiento reducido.

## Validación y mantenimiento

La implementación está en `keres/static/`. API, rutas, archivos históricos y ejecución del motor mantienen su contrato. El registro de aplicación de la skill está en `design/AUDIT.md`. Mantener estos tokens también en las vistas Objetivos, Registro y los dos diálogos.
