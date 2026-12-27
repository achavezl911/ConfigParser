# CHANGELOG

## 1.10.0 (2026-12-28) — motor de ConfigParser 1.8.0

Diseño: `docs/ARQUITECTURA.md` §21. Lo que ve el cliente, en el `CHANGELOG.md` de la raíz. Selftest: cambia la versión esperada.

- **Estado de cada fuente** (§21.4): `truncated`, `empty`, `no_end`, `no_records`, `source_error` y `parser_error` dejan sus
  verificaciones en `partly evaluated: …`; `fuentes` declara de qué depende cada una (§21.6).
- **Copias del mismo comando** (§21.5) y equipos con el mismo nombre: una regla para un archivo y para varios.
- **Reglas:** lectura mínima y máxima de lo que no se resuelve (§21.7).
- **Secretos por contexto** (§20.10).
- **Verificaciones nuevas (53):** FW-13, FW-14, FL-06, FL-07, RT-04, MG-12, MG-13, L2-02 y L2-03.
- **Tabla nueva:** `tunnels` (49). **Columnas nuevas, al final:** `devices` (`last_config_saved`, `unsaved_changes`),
  `interfaces` (`in_rate_bps`, `out_rate_bps`, `rate_interval`), `span_sessions` (`span_kind`, `source_kind`, `vlan_filter`) y
  `vendor` en `arp`, `mac_table` e `ip_inventory`.
- **Dominios:** `THIRD-PARTY` y filas `vrf:<nombre>`; manda la red más específica.

## 1.9.1 (2026-12-08) — motor de ConfigParser 1.6.1

Primer parche. Sin verificaciones, tablas ni columnas nuevas: sin observador, las tablas, los reportes y el paquete
son los de la 1.9.0 (salvo la versión). Selftest 608/608 (cambia la versión esperada).

- **Observador opcional de la corrida** (`Options.observer`; eventos fijos en `util.OBSERVER_EVENTS`): inicio, fin y
  error de cada archivo, falla de un parser (`error_comando`), `FatalError` y excepción inesperada. Lo usa la traza
  técnica de ConfigParser (`local_only\diagnostico.txt`); un error del observador no cambia la corrida y el
  autochequeo de secretos no lee su archivo.
- **«ERROR interno»** lleva la referencia legible que le pasa el orquestador (`[ref corrida:244@1.6.1]`).

## 1.9.0 (2026-12-05) — motor de ConfigParser 1.6.0

Ronda «listo para sitio» (diseño: `docs/ARQUITECTURA.md` §18). Sin verificaciones, tablas ni columnas nuevas: con
una entrada que no ejercita un cambio, las tablas y los reportes son los de la 1.8.0 (salvo la versión). Lo que no
es de Netcap (verificación previa, cifrado, lanzadores, cierre de sitio, kit) está en el `CHANGELOG.md` del
producto. Selftest 608/608 (cambia la versión esperada).

- **D39: nombres derivados acotados — cambio de comportamiento.** `util.safe_name(s, max_len=120)`: un nombre de
  más de 120 caracteres queda `<primeros 30>~<8 hex>~<últimos 80>` (8 hex = inicio del SHA-256 del original, en
  UTF-8 con `surrogatepass`); el `_` de un nombre reservado de Windows se pone antes de acotar. Todos los nombres
  de `export/` que salen de la entrada ya pasaban por ella. Hasta 120 caracteres, sin cambio.
- **D40: fallas de escritura.** `Exporter.is_derived` clasifica cada salida (derivada: `raw_sanitized/`,
  `configs_sanitized/`, `devices/`, `acp/`); toda escritura pasa por `Exporter._guarded`, que borra el parcial.
  Derivada: `outputs_not_written` (manifiesto, solo si hay alguna), `message` del archivo de origen en `files.csv` y
  el Excel, sección «Salidas no escritas» en `00_LEEME_REVISION.md`, consola y código 2. Común, disco lleno o más
  de 20 derivadas: `FatalError` con `WRITE_FATAL_TEXT` (tipo y `errno`, nunca la ruta ni `str(exc)`), limpieza de
  emergencia y código 1. Las tablas se escriben después de las derivadas.
- **D41: docx y rtf dañados — cambio de comportamiento.** `entradas.DamagedDocument`: zip roto, sin
  `word/document.xml`, XML inválido, `zlib.error`, `NotImplementedError` o `RuntimeError` (cifrado) en un `.docx`;
  grupos sin cerrar o más de `RTF_MAX_DEPTH` (1000) anidados en un RTF → `skipped_corrupted` con
  `DAMAGED_DOCUMENT_MESSAGE`. `zlib` entra a los módulos permitidos.
- **D42: fachada con el Python portátil.** Como guion, `netcap_parser.py` agrega su carpeta a `sys.path` antes de
  cargar el paquete (el Python embebible de Windows y `-I` no lo hacen); importada como paquete no cambia nada.
- **D46: código 3 — cambio de texto en consola.** `pipeline._secret_guidance`: «Archivos de entrada implicados
  (N):» calculado sobre todas las coincidencias (por `line_maps` o por el origen único de una salida de manejador
  externo); «Qué hacer: …» solo si todas se atribuyen; si no, «Coincidencias sin archivo de entrada atribuible: N.
  No entregue nada y avise…». Mismas líneas en consola y `local_only/run.log`; nunca un valor.
- **D47: avance.** `Run.progress(i, n)`: «Procesando archivo i de N» si pasaron 5 s desde la última línea
  (`PROGRESS_SECONDS`); la primera llamada solo marca el comienzo; nada con `quiet` (selftest). El reloj es
  `corrida._now`, parcheable en las pruebas.

## 1.8.0 (2026-12-04) — motor de ConfigParser 1.5.0

Cinco decisiones (D26 a D30; diseño: `docs/ARQUITECTURA.md` §17). Cambios de comportamiento: D27 (referencia de
hora) y D28 (CSV no reconocido). Columnas nuevas, al final y con su entrada en el diccionario del libro:
`devices.config_filter` y `devices.clock_ref`; `ospf_lsdb_router.process`, `.age`, `.seq`;
`ospf_lsdb_external.tag_decoded`, `.seq`. Selftest 608/608 (cambia la versión esperada).

- **D26: configuración filtrada por exclusión.** Un `show running-config` (familia `cisco`; también
  `show running-configuration` de Dell OS10) cuyo filtro solo **excluye** líneas (`| exclude`, `| except`,
  `| grep -v`, `| egrep -v`, más las etapas neutras `no-more`/`nomore`), con su terminador y sin argumentos extra, es
  la configuración completa menos lo que quita el patrón: alcance **filtrado**. `comandos.exclusiones(cmd)` lee los
  patrones del eco del comando (`re`, sensible a mayúsculas; `_` de IOS = delimitador); otra etapa (`include`,
  `section`, `begin`…), un patrón que no compila o uno que quita el propio terminador dejan el bloque parcial, como
  antes. El bloque sigue sin ser `complete` (`config_complete` = no). EdgeOS, RouterOS y pfSense no cambian.
- `DeviceData.config_scope()` (`completa`/`filtrada`/`parcial`/vacío) y `config_hides(*líneas)`. La bandera
  `config_secret_filtered` desaparece. Una sola ayuda (`verificaciones.ayudas.afirma_ausencia`) decide si se puede
  afirmar ausencia: completa → sí; filtrada → sí salvo que el filtro quite las líneas de ejemplo de la verificación;
  parcial → como antes. Con el filtro recomendado: MG-01, MG-02 (IOS), MG-03, MG-06, FW-11 y FW-12 se evalúan;
  MG-04, MG-07 y MG-10 quedan no evaluadas con el motivo fijo «línea excluida por el filtro de la captura» (salvo
  evidencia presente); MG-05 la decide `show ntp associations` si está (sin ella, el mismo motivo). El texto de
  MG-05/MG-06 en alcance filtrado no dice «configuración completa». `mgmt_plane.evaluated` sigue la misma regla.
- Dos capturas filtradas del mismo equipo no se suman: se evalúa la más reciente, como con dos completas; con la
  misma «Last configuration change», la completa sin filtro gana a la filtrada.
- `devices`: columna nueva al final `config_filter` (patrones de exclusión separados por `;`; vacía sin filtro).
- `comandos_faltantes`: una verificación no evaluada por el filtro pide el comando operativo que la resuelve
  (`show ntp associations`; NX-OS `show ntp peer-status`).
- Muestras: solo cambia `devices.csv` (columna `config_filter` vacía). Selftest 608/608.
- **D28: CSV que no es del FMC — cambio de comportamiento.** Un `.csv` que ningún manejador reconoce (sin el
  encabezado de eventos de conexión del FMC) se omite **sin pasar por el procesador de texto**: `skipped_unsupported`
  con el mensaje fijo `CSV_UNRECOGNIZED_MESSAGE`, que no cita ni cuenta su contenido (antes decía cuántas columnas
  tenía la primera fila); en `files.csv` solo quedan nombre, tamaño, huella, estado y ese mensaje (codificación y
  finales de línea vacíos, como el PDF que no es ACP). Código de salida 2. Motivo: un CSV con secretos en columnas
  no tiene palabras clave que permitan redactarlo. Consecuencia: una captura con prompts guardada como `.csv` ya no
  se procesa; debe ir como `.txt`. El CSV del FMC, el CSV dañado y el `.xlsx` no cambian. Muestras sin cambios.
- **D27: referencia de hora — cambio de comportamiento.** El desfase del reloj (`clock_offset_s`, MG-11)
  **nunca** se mide contra la hora de la corrida. Referencias válidas, en este orden: (1) la anotación con zona tras
  `show clock` (como antes); (2) un sello ISO 8601 con `Z` u offset `±hh:mm` en el prefijo de la línea de
  `show clock` o de su salida (`[2026-12-04T10:43:03Z] `; el prefijo con `T`, fracción o zona ahora también se
  quita de la línea); (3) un sello ISO 8601 con zona en el encabezado del archivo (antes del primer prompt);
  (4) un sello en el nombre del archivo (`<equipo>_<AAAAMMDDTHHMM[SS]Z>.<ext>`). Un sello sin zona nunca es
  referencia. Sin referencia, `clock_offset_s` y `clock_ref` quedan vacíos y MG-11 queda no evaluada con el motivo
  fijo «sin referencia de hora con zona explícita en la captura»; el hallazgo por `show clock` con `*` o `.` se
  conserva. Motivo: la hora de la corrida mide la antigüedad de la captura, no el reloj, y hacía la corrida no
  determinista.
- La hora del equipo pasa a UTC con su configuración (IOS, IOS-XE, ASA, NX-OS) si `clock timezone <nombre> <h>
  [<m>]` tiene el nombre que muestra `show clock`: con `clock summer-time` (`recurring`, `date` o la forma de NX-OS),
  decide la abreviatura si el nombre de verano es distinto y la regla (EE. UU. por defecto) aplicada a la hora local
  si es el mismo. Sin esa configuración, la tabla de abreviaturas, como antes.
- Los hallazgos de desfase de MG-11 llevan confianza `inferido` (antes `confirmado por salida`): la referencia la
  declara el operador o su herramienta de captura. El texto dice de qué referencia sale.
- `devices`: columna nueva al final `clock_ref` (`archivo:línea` de la referencia, o el nombre del archivo para la
  fuente 4). El diccionario del libro corrige el texto de `clock_offset_s`.
- Determinismo: dos corridas sobre la misma entrada dan las mismas tablas también en `clock_offset_s`, con
  cualquier hora de corrida.
- Muestras: lab-asa-01, lab-core-01, lab-pf-01 y lab-wan-r1 (sin referencia) pierden el desfase contra la hora de la
  corrida y MG-11 pasa a no evaluada con el motivo fijo; lab-sw-30 y lab-fw-31 (anotación) ganan `clock_ref` y su
  hallazgo de desfase pasa a `inferido`. `expected_results.json` no cambia; el fixture `p6_funcionalidad` espera el
  desfase vacío (antes −120 y 60 contra la hora de la corrida). Selftest 608/608.

- **LSDB de OSPF sin duplicados (D29).** Las tablas `ospf_lsdb_*` siguen siendo por equipo que reporta, pero
  lo derivado cuenta cada LSA una vez: `ospf_routers.links`, `.externals` y `.external_tags`, las aristas y los DOT.
  La identidad del LSA no lleva la secuencia: router (área, anunciante, LSA), externa (anunciante, prefijo, longitud),
  de red (área, anunciante, LSA). Si varios equipos o procesos lo reportan se usa una sola versión completa, la de
  mayor secuencia (entero con signo de 32 bits: `0x80000001` es la menor; una con secuencia gana a una sin ella); a
  igual secuencia o sin secuencia, la del primero que lo reporta. Todos los enlaces de un LSA de router salen de esa versión. Motivo: con la misma LSDB
  capturada en varios equipos los conteos se multiplicaban, y un LSA refrescado entre dos capturas contaba dos veces.
  El área se compara punteada (`0` = `0.0.0.0`) y la secuencia normalizada (`0x80000005`).
- Columnas al final: `ospf_lsdb_router` + `process` (encabezado `Process ID` o el del comando), `age` (LS age),
  `seq`; `ospf_lsdb_external` + `tag_decoded` (`decode_ospf_tag`: `0xD000FDE8` → «BGP AS 65000»), `seq`. Entradas
  nuevas en el diccionario del libro (`age` describe también la edad del LSA). La deduplicación por equipo ignora
  `age` en `lsdb_router`: el mismo comando capturado dos veces sigue dando una fila por enlace.
- `topology_edges`: aristas `via = lsdb` después de las actuales (que no cambian). Punto a punto = router ↔ router;
  red de tránsito = cada router adjunto (LSA de red) o con enlace de tránsito (LSA de router) ↔
  `red <prefijo>/<máscara>` (`red DR <IP>` si no hay LSA de red). El extremo es el `device_id` si el RID es de un
  equipo capturado (índice de la topología o RID del encabezado `OSPF Router with ID` de su LSDB); si no, el RID.
  `resolved = si` cuando se resolvieron todos los extremos que son routers. `topology.dot` no las usa y solo se
  escribe si hay aristas que no son de la LSDB.
- `diagrams/ospf_area_<área>.dot`: un grafo por área (routers con ABR/ASBR, punto a punto con métrica, redes de
  tránsito). Con `--pseudonymize` el área punteada del nombre se seudonimiza como en el contenido.
  `ospf_graph.dot` no cambia.
- ASA/FTD (`show ospf database router|external|network`) y NX-OS (`show ip ospf database … detail`): `TOS   0
  Metric:` (NX-OS) ya se lee; banderas `Area border router` / `AS border router` (NX-OS) y banderas escritas después
  del `Link State ID` (IOS, ASA, NX-OS) llegan a `ospf_routers`; encabezados `Network Link States`, `Summary Network
  Link States` y `Summary ASBR Link States` (NX-OS) dan el área.
- Muestras: `samples/` y `fixtures_v12` ganan las filas nuevas de `topology_edges` y un `ospf_area_*.dot`; sin cambios
  en los resultados esperados. Pruebas: `tests/netcap/test_lsdb_ospf.py`.

- **D30: comandos abreviados coherentes en todo el registro.** Una sola forma de comparar palabras del comando
  (`comandos.casa_palabra`; `comandos.resto_tras` para el inicio del comando): prefijo de la palabra completa con un
  mínimo de letras, sin distinguir mayúsculas. La usan los patrones y ahora también los comparadores por función,
  que exigían palabras completas: LSDB de OSPF (`sh ip os data ro`, `sh ospf da net`), proceso OSPF,
  `show ip route <ip>`, `show ip bgp [<prefijo>]` y `show interface[s] <nombre>`.
- El mínimo de cada palabra es el menor prefijo no ambiguo entre las palabras registradas en esa posición para la
  familia (en CLISH cuentan también las de lina); si dos comparten prefijo, la más común se queda con él: `vl` =
  vlan (`vlt` pide 3), `tr` = trunk (transceiver pide 3), `vr` = vrf (vrrp pide 3), `sys` = system (sysinfo pide 4),
  `ru` = running-config (running-configuration pide 15). La primera palabra (el verbo: `show`, `failover`, `more`,
  `write`) pide al menos dos letras aunque ninguna otra la dispute: los equipos rechazan `s ver` por ambiguo y una
  letra tras el prompt no basta para asignar parser (`s ver`, `s ip int b` y `f exec mate show version` quedan sin
  parser; `sh ver` y `fa ex mate sh ver` lo tienen). Bajan 84 mínimos (por ejemplo `failover` 4→2, `brief` 2→1,
  `spanning-tree` 5→2, `description` 4→3, `transceiver` 6→3); suben solo los ambiguos: `standby` y
  `startup-config` 3→4 (`sh sta br` iba al parser de la configuración), `vlt` y `vrrp` 2→3, `sysinfo` 3→4,
  `running-configuration` 9→15. Un comando abreviado que casa con un parser se trata igual que el completo; el texto
  del comando en las salidas sigue siendo el tecleado.
- Dentro de los parsers, las palabras del comando se leen con la misma ayuda: `failover exec mate show inventory`
  abreviado ya no carga el inventario de la otra unidad como propio; `show route management-only` y
  `show ntp peer-status` (NX-OS) abreviados; el proceso de `show ip ospf <n> database …` abreviado. MG-05 cita el
  bloque de NTP también con el comando abreviado.
- `show interface[s] <x>`: una palabra que puede abreviar un subcomando desde una letra (`d`, `c`, `p`…) ya no es un
  nombre de interfaz para el detalle de interfaz.
- Corrección: el patrón con literal `system:running-config` hacía fallar la búsqueda de parser (`ValueError`) con
  `more system:running-config`.
- Ajuste de D27: MG-11 con `*` o `.` en `show clock` y sin referencia de hora queda **evaluada** («si», hay hallazgo)
  con el motivo fijo «evaluada la marca de show clock; el desfase no se midió por falta de referencia de hora con
  zona explícita en la captura». Sin marca y sin referencia sigue «no» con el motivo de D27.
- Muestras: solo cambia la cobertura de MG-11 de lab-core-01 (no → si, motivo nuevo); `expected_results.json` no
  cambia. Pruebas: `tests/netcap/test_abreviaturas.py` (tabla de casos, coherencia del registro con dos excepciones
  que ya existían y el verbo con dos letras, misma captura con comandos completos y abreviados).

- **Pospuesto** (1.6.0 de ConfigParser o cuando haya salida real): manejador del export «Network Devices» de ISE;
  parsers nuevos de NX-OS, Dell OS9/OS10, HiOS, WLC e ISE hasta tener salida real; dominio por VRF y de terceros;
  túnel sin cifrar entre dominios; acceso remoto directo a OT; NTP y syslog operativos; último cambio de
  configuración; verificaciones de SPAN (el parser y la tabla ya existen); fabricante por OUI.

## 1.7.0 (2026-12-03) — motor de ConfigParser 1.4.0

- Sin cambios de comportamiento. El código vive en el paquete `netcap/` (51 módulos ordenados por capas) y
  `netcap_parser.py` es la fachada que lo carga y reexporta todos sus nombres (también los privados): `import
  netcap_parser`, `from motor import netcap_parser` y la línea de comandos siguen igual. Arquitectura del paquete:
  `docs/ARQUITECTURA.md`.
- `script_sha256` (manifiesto y fila «SHA-256 del script» del libro) pasa a ser la huella de la fachada y de todos
  los módulos del paquete, y `product_files_sha256` los lista.
- Sin cambios en las 48 tablas ni en `raw_sanitized/` de las muestras. Selftest 608/608 (solo cambia la versión
  esperada).

## 1.6.0 (2026-12-03) — motor de ConfigParser 1.3.0

- **D22: `show tech-support` por secciones** (familia `cisco`; `sh tech`, `show tech`, `SH TECH`,
  `show tech-support`). El show tech es un contenedor (estado `control`) y cada encabezado de sección de su salida
  (`TECH_SECTION_RE`: columna 0, seis guiones o más, un espacio y un comando `show`, `sh`, `dir`, `more` o
  `remote command`; los guiones finales pueden faltar) abre un bloque del mismo equipo por el flujo de `_on_prompt`:
  redacción con el contexto del comando, parser, `commands.csv` y `source_ref` con la línea real. Las reglas de
  tabla (`------ ----- -----`) no son encabezados, y fuera de un show tech una línea así es salida normal. El modo
  termina con el siguiente prompt real del mismo equipo; dentro del modo `Switch#  Role …`, `Switch#<TAB>UDI` o
  `otro-equipo#show …` son salida.
- Estado nuevo de `commands.csv`: **`tech_section`** (sección de show tech sin parser). No es advertencia: no cuenta
  para el código 2 ni para las listas "Sin parser"; se cuenta en la consola y en los reportes. `remote command …`
  nunca usa parser (`TECH_NO_PARSER_RE`).
- **D23:** una sección sin parser solo se copia a `raw_sanitized/` si su comando está en `TECH_RAW_SAFE_RES`; si no,
  el archivo lleva el motivo fijo `sección de show tech-support sin parser`. La redacción y el registro de secretos
  corren sobre todas las secciones.
- **D24:** una captura (texto, RTF o DOCX) que empieza con `show tech…` sin prompt (antes solo líneas de control como
  `term len 0`, también con basura de terminal) abre una sesión `cisco` sin nombre. El nombre sale de `show version`
  (`<equipo> uptime is …`, nuevo: `ParseContext.set_hostname_if_unknown`, solo si la sesión no tiene nombre), del
  `hostname` de la configuración o del prompt final.
- **D25:** la consola imprime el motivo (texto fijo) debajo de cada archivo no procesado y
  `Detalle por archivo: export/tables/files.csv`. Todo archivo no procesado tiene mensaje (`FILE_STATUS_REASONS`); el
  del texto sin prompts (`TEXT_WITHOUT_PROMPTS_MESSAGE`) menciona show tech-support. La nota que cita comandos de la
  captura (eco incompleto reconstruido) marca `message_cites_input` y no va a la consola (S-07).
- `raw_blocks` lleva un sexto elemento (motivo de omisión de la sección).
- Sin cambios en las 48 tablas ni en `raw_sanitized/` de las muestras. Selftest 608/608 (solo cambia la versión
  esperada).

## 1.5.0 (2026-12-03) — motor de ConfigParser 1.2.0

- Tabla nueva `inventario_ip` (`tables/inventario_ip.csv`, hoja "Inventario IP", Diccionario): consolida las IPv4
  de `interfaces`, `devices`, `arp`, `neighbors`, `routes`, `vpn_peers`, `ntp_associations`, `mgmt_plane`,
  `nat_rules`, `objects` y `flows`, con una fila por (dirección, equipo, rol, contexto). No agrega parsers ni cambia
  las otras 47 tablas. Reglas: solo tokens que son exactamente una IPv4, un CIDR, un rango o `ip:puerto`; dirección
  seguida de máscara o wildcard = red; fuera `0.0.0.0`, `255.255.255.255`, `127.0.0.0/8` y máscaras o wildcards
  solas; rangos a CIDR exactos. Detalle en `docs/ARQUITECTURA.md` §14.
- `resumen.md`, `reporte.html`, `00_LEEME_REVISION.md`, la hoja Resumen y la consola:
  `Inventario de IP: N hosts y M redes únicos (K filas)`.
- `00_LEEME_REVISION.md` y la portada de `reporte.html` avisan si el paquete lleva las IP reales o seudónimos.
- Selftest 608/608 (solo cambia la versión esperada).

## 1.4.0 (2026-12-03) — motor de ConfigParser 1.1.0

- Políticas del PDF "Access Control Policy Report" del FMC (vía `manejador.politicas(carga)`): una evaluación por
  política en un equipo virtual `acp-<política>` (plataforma `cisco_fmc_acp`), con FW-01, FW-03, FW-04, FW-05, FW-06,
  FW-09 y FW-10; FW-02 no evaluable (sin contadores); FL-03 con las reglas any-any del PDF en cada destino; nueva
  **FL-05** (regla con registro activo sin conexiones en los eventos exportados del FMC). Versión más reciente por
  política, la CLI gana, reglas "(disable)" informativas, referencias `archivo.pdf:p.N`. Especificación: sección 12
  de `ESPECIFICACION_v1.2.5.md`; diseño: `docs/ARQUITECTURA.md` §13.
- Sin manejadores con `politicas()`, el comportamiento y las tablas de las muestras son los de la 1.3.0 (los equipos
  reales no reciben fila FL-05 en `checks_coverage.csv`). Selftest 608/608.
- **Corregido (defecto heredado de la 1.2.x): frontera de la redacción.** Un valor coincidía solo si ni antes ni
  después había letra, dígito, `_`, `.` o `-`, así que un secreto reusado en un texto libre seguido de un punto,
  un guion o un guion bajo (`description clave Zq9vLx7Kp3. reusada`, `Zq9vLx7Kp3-viejo`, `Zq9vLx7Kp3_bk`) quedaba
  visible en `configs_sanitized`, `interfaces.csv`, `devices/*.md` y el Excel, y el autochequeo daba OK porque
  usaba la misma frontera. Ahora, para los valores con forma de secreto (`SecretMatcher`, usado por la depuración
  y por el autochequeo, con todas las formas con escape):
  1. una aparición cuenta si el carácter anterior y el siguiente no son alfanuméricos ASCII;
  2. si el valor tiene 8 caracteres o más, cuenta cualquier aparición, aunque esté pegada a letras o dígitos;
  3. los valores con forma de palabra común, número o dirección (`public`, `1234`) conservan la regla anterior.
  La búsqueda sigue siendo lineal: índice por el tramo alfanumérico más largo (4 a 7 caracteres) y por los primeros
  8 caracteres en un árbol de prefijos (8 o más). Si dos apariciones se solapan, se redacta también la parte que
  sobresale. Sin cambios en el selftest ni en las tablas de las muestras.

## 1.3.0 (2026-12-03) — motor de ConfigParser 1.0.0

- Punto de extensión por extensión de archivo (`Options.external_handlers`): las salidas de un manejador externo
  (en ConfigParser, el Excel de cada Access Control Policy) se escriben en `export/<kind>/` antes del autochequeo y
  quedan cubiertas por la redacción, la seudonimización, el manifiesto y `export.zip`. Sin manejadores, el
  comportamiento es el de la 1.2.5. También `Options.manifest_extra`, `options_from_args()` y `run_guarded()`: una
  interrupción (Ctrl+C) ejecuta la limpieza de emergencia. Detalle en `docs/ARQUITECTURA.md` §7.1.
- **Corregido (defecto heredado de la 1.2.x): fuga parcial de un secreto en el libro Excel con `--pseudonymize`.**
  Si un valor redactado contenía una IPv4 (por ejemplo `standby 1 authentication K-10.20.30.40-z` reusado en una
  `description`), el libro Excel aplicaba el seudónimo antes de la redacción: el valor dejaba de coincidir y quedaba
  visible el resto (`K-N6d2b89.40-z`, incluido el último octeto). Los CSV y Markdown no estaban afectados (ya
  redactaban primero). El autochequeo daba OK porque buscaba solo el valor completo. Ahora:
  1. `XlsxWriter` redacta cada celda de texto (`scrub_text(..., False)`) **antes** del seudónimo; la redacción del XML
     completo de cada miembro se conserva como segunda barrera.
  2. Las salidas externas (`external_transform`) usan el mismo orden: redacción y después seudónimo.
  3. Red de seguridad: con seudonimización, `SecretValueCheck` busca también la forma seudonimizada de cada valor
     registrado y la decide con las mismas reglas que el valor original; cualquier salida que vuelva a seudonimizar
     antes de redactar termina en código 3, sin paquete.
  Sin cambios en el selftest (608/608) ni en las salidas de las muestras.

## 1.2.5 (2026-12-03)

Objetivo: que el paquete traiga todo lo que el cliente capturó, salvo los secretos. Se probó con una captura real en Word (un switch IOS-XE, 2 128 líneas) y con tres juegos de capturas reales; el detalle está en `INFORME_PRUEBAS_v1.2.5.md`.

### Salida cruda completa y por defecto

- `raw_sanitized/` se escribe **por defecto** y trae, ya redactada, la salida de **todos** los comandos con salida, también de los que tienen parser. Antes solo se copiaban los comandos sin parser (y solo con `--include-raw`), así que se perdía lo que las tablas no guardan: dúplex, velocidad y tipo de puerto; el método de IP; casi todo `show version`; la versión, capacidades, VLAN nativa y dúplex de los vecinos CDP/LLDP; el estado del stack.
- `--no-raw` la omite. `--include-raw` se acepta por compatibilidad (no se puede usar junto con `--no-raw`).
- Lista de comandos omitidos mucho más corta: ya no se omiten `show license`, `show crypto ipsec|isakmp sa`, `show users`, `dir`, `show aaa`, `show startup-config`, `show standby brief`, certificados de PKI ni otros que no muestran secretos. Siguen omitidos `show snmp ...`, `show tech`, `show key chain`, `show crypto isakmp key`, `show standby` (muestra la clave de HSRP en claro), `/ppp secret`, scripts y similares.
- En la salida cruda, un candidato a secreto que ninguna regla redactó queda como `<REDACTED:candidato>`; también `Password: X`, `secret = X`, `psk: X` en cualquier caja y, en español, `clave ...` o `contraseña: ...`.

### Certificados

- Los certificados se conservan completos: el volcado hexadecimal de `crypto pki|ca certificate chain` y los bloques PEM públicos (`CERTIFICATE`, `PUBLIC KEY`, `CERTIFICATE REQUEST`, `X509 CRL`...). Son públicos; antes el volcado era la mayor parte de lo que no llegaba al paquete.
- Las llaves privadas PEM (y cualquier tipo PEM no público) siguen omitidas, ahora como `<REDACTED:private_key>` y contadas como secreto (antes como `certificate_block`).
- Un certificado o un bloque PEM cortado (sin `quit` o sin `END`) ya no se traga el resto de la captura: termina en la primera línea que no es hexadecimal o base64, y esa línea pasa por las reglas.

### Corridas que terminaban sin paquete

- Una descripción de interfaz con `key`, `password` o `secret` seguida de una palabra con mayúscula o dígito (`key Server01`) llegaba desde `show interfaces status|description` a las tablas y el autochequeo detenía la corrida (código 3, sin paquete). Ya pasaba en la 1.2.4. Ahora la salida de los comandos de estado (interfaces, CDP/LLDP, VLAN, MAC, ARP, STP, inventario, `show switch`, `show module`...) es texto libre, igual que `description` en la configuración.

### RouterOS

- `/export` se escribe en `configs_sanitized` (antes solo se interpretaba). Los cuerpos de scripts (`source=`, `on-event=`, `up-script=`...) se redactan enteros, también sus líneas continuadas. Un valor secreto cortado en la misma línea (`valor\n    resto`) se redacta completo. `enc-key=` de `installed-sa` se redacta.
- Un `/export` sin prompt (respaldo) con líneas `set` se identificaba como EdgeOS: ahora el encabezado `# ... by RouterOS` se revisa primero y se le aplican las reglas de RouterOS desde la primera línea.

### Columnas nuevas

- `interfaces.csv`: `port_status`, `duplex`, `speed`, `media_type`, `ip_method`.
- `devices.csv`: `rom_version`, `image_file`, `config_register`, `license`.
- `neighbors.csv`: `remote_version`, `capabilities`, `native_vlan`, `duplex`.

### Otros

- Topología: el mismo enlace visto en la tabla breve de CDP/LLDP (`Ten 1/1/1`, `Gig 0`) y en el detalle aparece una sola vez. Se agregaron las abreviaturas de CDP `Ten`, `Gig`, `Fas`, `For`, `Hun`, `Two`, `Fiv`, `App`, `Por`. `neighbors.csv` conserva el texto de la captura.
- Word: el guion no separable (`w:noBreakHyphen`) se lee como `-`.
- `--diff`: un secreto reusado en una descripción ya no aparece siempre como «modificado».
- Una anotación de la herramienta de captura con sangría se descarta como las demás.
- El selftest corre con la salida cruda (como la línea de comandos) y tiene dos muestras sintéticas nuevas (29 y 30) y la sección `v125` de `expected_results.json`.

### Sin cambios a propósito

- El texto antes del primer prompt y los archivos sin prompts no se copian: sin un comando no hay contexto para redactar, y una lista `usuario,clave` no tiene palabra clave que la delate.

## 1.2.4 (2026-12-03)

Correcciones de la auditoría independiente de la 1.2.3 (`INFORME_AUDITORIA_netcap_parser_1.2.3.md`, 125 bugs con reproducción mínima). El detalle bug por bug, con su estado y cómo se verificó, está en `INFORME_CORRECCIONES_v1.2.4.md`. Todos los casos de prueba son sintéticos; el script se volvió a correr además sobre las tres capturas reales anteriores: las tres generan paquete, sin fugas, con `configs_sanitized` alineado línea por línea.

### Seguridad: redacción (S-01 a S-04, S-06, S-09, S-11, ROB-02, ROB-03, B-01, B-03)

- Reglas nuevas:
  - autenticación de HSRP, VRRP y GLBP (`standby|vrrp|glbp N authentication [text|md5 key-string] X`, también el `authentication text|md5 key-string` indentado de NX-OS); `md5 key-chain <nombre>` no se redacta;
  - `ip nhrp authentication X`;
  - OSPFv3 con IPsec (`authentication|encryption ipsec spi N ...`);
  - `passwd <hash> encrypted` del ASA y `key config-key password-encryption` (forma del ASA);
  - `enable algorithm-type scrypt secret X`;
  - PSK de WLAN (`security wpa psk set-key ascii 0 X` del Catalyst 9800 y de AireOS);
  - `test aaa group ... <usuario> <contraseña>` y `test aaa-server ... password X` tecleados en EXEC;
  - contraseña con eco tras el aviso (`Password: X`, `[sudo] password for u: X`);
  - EdgeOS/VyOS: `preshared-key`, `plaintext-key`, `encrypted-key` y `radius-server ... key X`;
  - RouterOS: `trap-community`, `tcp-md5-key`, `mschapv2-password`, `static-key-N`, `auth-key` y `trap-community:` de `/snmp print`;
  - HiOS y AireOS: comunidades, `users password`, secretos de RADIUS/TACACS y `config mgmtuser`;
  - `PrivateKey =` y `PresharedKey =` de `wg showconf`.
- `snmp-server host` con nombre de host, IPv6 o `inform`; `use-vrf`, `source-interface`, `filter-vrf` y `udp-port` ya no se toman por comunidad (corrige además los SEC-01 y MG-04 falsos de A-01). La forma sin `community` no aplica al ASA.
- Secretos de varias palabras: `enable`, `username`, `line ... password`, llaves de TACACS/RADIUS, `radius-common-pw`, `server-private` y `neighbor ... password` toman el resto de la línea (como IOS), y se detienen antes de `encrypted`, `pbkdf2`, `privilege`, `role` o `authentication`/`accounting`. La comunidad entre comillas se redacta completa.
- Las reglas de Cisco no distinguen mayúsculas (`ENABLE SECRET 0 X`).
- `snmp-server user ... priv [des|3des|aes-128|aes 128] <llave> localizedkey` de NX-OS: se redacta la llave, no `localizedkey`. Antes todo `show running-config` de NX-OS con usuarios SNMPv3 terminaba en código 3.
- XML (pfSense `config.xml` y cualquier XML): valores en CDATA, con atributos, en su propia línea o truncados a mitad de la etiqueta de cierre; etiquetas nuevas (`tls`, `tlsauth`, `static_key`, `radiuskey`, `radmac_secret`, `presharedkey`, `stats_password`, `bind_pw`, `auth_pass`, `proxy_passwd`, `passwordenc` y toda etiqueta terminada en `password`, `secret`, `psk`, `bindpw`, `_pass`, `privatekey`). Las llaves públicas (`publickey`, `authorizedkeys`) no se redactan.
- Valores partidos por un salto de línea: el resto de un hash en la línea siguiente (ancho de terminal), un valor que termina en separador o llena la línea, y la continuación `\` de RouterOS.
- Comandos tecleados en modo configuración (S-06): se redactan con el contexto del submodo (`(config-line)#password X`, `(config-radius-server)#key X`) y con las abreviaturas expandidas (`snmp-s comm X`, `usern u priv 15 sec X`); en `commands.csv`, `files.csv` y la bitácora se publica solo el verbo (`snmp-server <comando de configuración omitido>`). `do show ... | include <patrón>` publica el comando sin el patrón del filtro.

### Seguridad: autochequeo por valor (S-05, S-07, S-10, P-01, B-02, B-04)

- **Decisión por acierto, no por valor (S-05).** En las salidas alineadas con la fuente (`configs_sanitized`, `raw_sanitized`), un valor hallado en la línea donde se registró es fuga siempre, aunque el mismo texto aparezca en otra línea u otro archivo. Un valor redactado por regla con forma de secreto es fuga en cualquier salida. «Ambiguo» queda solo para un acierto en otra línea o para valores con forma de palabra común (`public`, `cisco`, `1234`). Un candidato con forma de palabra común en su posición se informa como advertencia (código 2) con archivo y línea, sin detener la corrida.
- **Depuración de valores conocidos.** Un valor redactado con forma de secreto que reaparece en otra parte de una salida (reúso en una forma sin regla, `| include <valor>`, una descripción) se redacta también ahí antes de escribir, incluso dentro del `.xlsx`. `manifest.json` lo cuenta en `values_scrubbed`.
- **Sin descarte silencioso (S-10).** Los valores redactados no tienen tope. Los candidatos tienen un tope de 1 000 000; si se supera, la corrida falla cerrada (código 3, sin paquete) con un mensaje explícito.
- **Bitácora (S-07).** Los avisos de comandos que modifican el equipo traen solo el conteo y los números de línea. Si el autochequeo falla, `run.log` se reescribe sin ninguna línea que contenga un valor registrado.
- **Búsqueda lineal (P-01).** Cada valor se indexa por su tramo más largo de caracteres de valor y se interseca con las palabras del texto: 32 000 secretos pasan de 94 s a 6 s.
- **Falsos positivos que detenían la corrida (B-02, B-04).** Los asteriscos del ASA (`*****`) no son candidatos; no se toman candidatos en descripciones, banners (también multilínea), `snmp-server location|contact|enable` ni comentarios `comment=` de RouterOS; palabras como `address`, `strength-check`, `export`, `linkdown` no son valores; `public-keys ... key`, `<publickey>` y `<authorizedkeys>` son llaves públicas; una palabra clave en mayúscula inicial (`Shared License : Disabled`) no es palabra clave.

### Seguridad: salidas (S-08, ROB-01)

- `--include-raw` ya no copia a `raw_sanitized/` los bloques cuyo comando muestra configuración, llaves, comunidades o usuarios (`show snmp ...`, `show standby`, `show key chain`, `show crypto ...`, `show tech`, `wg showconf`, `/export`, `cat` de archivos, entre otros): queda el encabezado y el motivo.
- Un CSV que no es del FMC ya no copia su primera fila al mensaje; se intenta como captura de texto (con redacción normal) y, si no lo es, se informa cuántas columnas tiene.

### Robustez y línea de comandos

- Ninguna excepción inesperada imprime una traza: `ERROR interno: <tipo> en <función> (línea N del script)`, código 1, y se borra `export/` y `export.zip` si ya se habían escrito (ROB-07).
- RTF: los pares sustitutos (emoji) se combinan, un `\uN` fuera de rango no cae y `\binN` se salta (ROB-07, ROB-21).
- `--zones` y `--networks` inexistentes o con encabezado incorrecto: `ERROR` y código 1 (C-01, CHK-23). `--output` con un enlace o unión en `export/` o `local_only/`: `ERROR` (C-02). `--input` dentro de `--output`: `ERROR` (ROB-19). Las uniones y enlaces dentro de `--input` no se siguen (ROB-20). `--logo` inexistente: `ERROR`; un archivo que no es PNG da una advertencia (C-03). Umbrales negativos o `--max-file-mb 0`: `ERROR`; un umbral 0 se respeta (C-04, CHK-29).
- Nombres reservados de Windows (`CON`, `NUL`, `COM1`...) llevan `_` delante en los archivos de salida (C-05).
- Caracteres de control (NUL, BEL), `ESC ( B`, `ESC >` y secuencias CSI cortadas se limpian (ROB-08, ROB-09). Un BOM en medio del archivo (capturas concatenadas) se quita (ROB-15). Un archivo con CR solo y un LF final se divide por CR (ROB-14).
- Un texto con forma de prompt cuyo «comando» no tiene forma de comando no es un prompt: rutas de FRR (`K>* 0.0.0.0/0 ...`) ya no crean un equipo fantasma y `Switch#   Role   Mac Address` dentro de `show switch` ya no corta la salida (ROB-10, ROB-11).
- Word: una captura pegada en una tabla de una columna o en un cuadro de texto da una línea por párrafo (ROB-12).
- Líneas con miles de coincidencias: el costo deja de ser cuadrático (ROB-13).
- CSV del FMC: delimitador `;` o tabulador, encabezado repetido, filas con columnas corridas (se omiten y se cuentan), valores extremos y celdas de más de 128 KB (ROB-06, OTR-19, OTR-24, ROB-17, ROB-18).
- `;` en el nombre de un archivo se reemplaza por `_` (es el separador de referencias archivo:línea) (ROB-05).
- Registros repetidos dentro de una misma captura (el mismo comando dos veces, `show ip route` + `show ip route static`) se cuentan una vez (ROB-16, OTR-21).
- Configuración reemplazada por una más reciente del mismo equipo: sus interfaces y sus campos de configuración ya no sobreviven (ROB-04, CHK-16).

### Interpretación (parsers)

- Cisco: `show ip bgp` con el estado pegado a la red y con el prefijo en una línea (CIS-1, CIS-2); ACL `standard` del ASA en `show access-list` (CIS-3) y ACE con dos `object-group` (CIS-4), también expandida con `object-group-search`; `show ip route vrf *` (CIS-5); contextos del ASA multicontexto como equipos distintos (`fw_contexto`) (CIS-7); `show mac address-table` del Catalyst 4500 (CIS-12); filtro de protocolo o `|` en `show ip route` sin `truncated` falso (CIS-6); `show bgp ipv4 unicast neighbors` (CIS-8); `show interfaces <if> transceiver|counters errors` (CIS-9); `show vrf` y `show lldp neighbors detail` de NX-OS (CIS-10, CIS-11); `show ip ospf interface` con `Interface ID` y `brief` (CIS-13, CIS-22); LSA tipo 4 (CIS-14); ECMP por interfaz (CIS-15); vecino BGP dinámico (CIS-16); modelo del ISR G2, serie y motivo de reinicio de NX-OS, IOS 12.x (CIS-17 a CIS-19); `show interface status` de NX-OS (CIS-20); comandos de lina tecleados en CLISH del FTD (CIS-21); tablas breves de CDP y LLDP de IOS (CIS-22); `Translated (PAT):` (CIS-23); `Port ID ... Port 1` (CIS-24); edad del ARP del ASA y de NX-OS, `ERROR: ... does not exist` como error en la fuente y ruta `V` del ASA (CIS-25); `object network` con bloque `nat` sin fila repetida (CIS-26); `Null0` en NX-OS.
- RouterOS: lector de tablas por columnas para `print` de RouterOS 6 y 7 (banderas separadas o pegadas, filas sin número, comentario `;;;`, continuación ECMP, `ip%interfaz`) y `detail` (clave=valor, con las claves con punto de RouterOS 7): rutas, direcciones, interfaces, VLAN, BGP, IPsec y vecinos (OTR-1 a OTR-4, OTR-14 a OTR-16, OTR-20); errores (`expected end of command`) y prompts `<SAFE>` y dentro de un menú (OTR-22); `/export` (archivo `.rsc` o comando): identidad, direcciones, rutas y VLAN, sin escribir el export en `configs_sanitized` (OTR-26).
- pfSense: `pfctl -sr -vv` (OTR-6), dos `label` (gana `USER_RULE`) (OTR-5), `ifconfig` punto a punto, `laggport` y `vlan` (OTR-11, OTR-25), dirección propia en `netstat -rn` (OTR-17), `nat ... all` (OTR-25) y `config.xml` suelto: hostname, plataforma, interfaces, NTP, syslog, SSH, NAT de puertos, reglas y alias (OTR-12).
- EdgeOS/VyOS: `show configuration` en formato de llaves (OTR-7), ECMP con `[AD/métrica]` (OTR-8), rutas de FRR (`O>*`, `weight 1`) (OTR-9), `show interfaces` de VyOS 1.4 (OTR-9), `show lldp neighbors` en tabla (OTR-10), rutas estáticas y NAT desde `show configuration commands` (OTR-23), endpoint WireGuard IPv6 (OTR-25).
- HiOS: prompt con `!` inicial (OTR-13). `router.db`: estados distintos de up/down, separador `:` con `;` en el comentario (OTR-18).

### Verificaciones

- Ausencias solo con evidencia completa (CHK-1, CHK-2): FW-11, FW-12, MG-08/MG-09 de EdgeOS y FW-09 de pfSense exigen configuración (o reglas) sin filtro; MG-01, MG-03, MG-04 y MG-10 con una configuración parcial quedan «no evaluada» si no encuentran evidencia. Con el filtro de secretos que recomienda `comandos_faltantes.txt`, una ACL estándar sin referencia es «no concluyente».
- FW-11: una referencia es el nombre después de una palabra que remite a una ACL (`access-group`, `access-class`, `match address`, `RO|RW`, `value`...), no un nameif, una descripción ni una VLAN con el mismo texto (CHK-5).
- L2-01 decide por `switchport mode` (CHK-3); FW-03: una ACE con `time-range` no cubre a las siguientes (CHK-4); HA-01 también si la secundaria activa es la otra unidad (CHK-6); ST-02 con `show failover | include host` (CHK-7); RT-01 sin entradas ARP `Incomplete` y por VRF (CHK-8, CHK-9); MG-02 respeta el dominio de `--zones` (CHK-10); MG-09 con `default-action accept` (CHK-11); FW-04/FW-10 resuelven una dirección por la red conectada de una interfaz con dominio conocido (CHK-12); ST-08/ST-06 con VTI del ASA (CHK-13); NX-OS: configuración completa sin `end` y `feature telnet` (CHK-14); MG-01 inferido en IOS clásico sin `transport input` (CHK-15); RT-03 no compara tramos de tránsito hacia otro equipo capturado (CHK-17).
- Evidencia y confianza: MG-05, HA-01, ST-03 y FTD apuntan a la línea correcta (CHK-18 a CHK-20); la confianza sale de la fuente (configuración o salida) y el hallazgo agrupado ya no usa el valor `mixta` (CHK-21); `.` inicial de `show clock` (CHK-22); zone-policy de EdgeOS (CHK-24); par de respaldo de un crypto map (CHK-25); reinicio administrativo de BGP (CHK-26); dos zonas distintas de dominio desconocido (CHK-27); NAT de destino hacia EXTERNAL (CHK-28); `ntp peer` (CHK-30); ST-02 sin unidades repetidas (CHK-31); 2WAY contra DR/BDR (ST-01); FW-02 sin reglas inactivas; MG-11 no evaluada con una zona horaria desconocida.

### Muestras, valores esperados y pruebas

- Muestras nuevas, sintéticas: `26_v124_ios_lab-sw-50.txt`, `27_v124_asa_lab-fw-51.txt` y `28_v124_routeros_lab-mt-52.txt`.
- `expected_results.json`: sección `v124`, totales actualizados (28 archivos, 23 equipos, 41 redacciones), `canary_lines_scrubbed_by_file`, y la versión pasa de `v123` a `v124`.
- `test_netcap_parser.py`: clase `TestV124` (27 pruebas); las pruebas usan `fs_path` para rutas largas (C-06); las expectativas que fijaban un comportamiento corregido se actualizaron (bloque crudo omitido, mensaje del CSV, edad del ARP del ASA).

## 1.2.3 (2026-12-03)

Revisión con otro juego de capturas reales: exportes de terminal en RTF, capturas repetidas del mismo equipo, una copia con el eco dañado, comandos de configuración tecleados durante la captura y un perfil XML de AnyConnect. Con la 1.2.2, los RTF se omitían (un equipo que solo venía en RTF se perdía) y el mismo equipo en varias capturas duplicaba registros y hallazgos. Al procesar los RTF, el autochequeo por valor detuvo la corrida (código 3, sin paquete) por tres valores que se habrían filtrado. Esos huecos de redacción se corrigieron abajo. Todos los casos de prueba son sintéticos (archivos 22 a 25 de `samples/inputs/`).

### Seguridad

- **`no <comando>` tecleado con un secreto** (`no snmp-server host ... <comunidad>`): la redacción de comandos ahora aplica las reglas a lo que sigue al `no`.
- **`show snmp host`**: con v1/v2c, `user: <valor>` es la comunidad y se redacta (también entra en el autochequeo); con v3 es un usuario y queda igual. «security model» se agregó al prefiltro de redacción.
- **Comandos que modifican el equipo** dentro de una captura (`wr`, `copy ... startup-config`, `reload`, `clear ...`, `debug ...` y todo lo tecleado en `equipo(config)#`): quedan `control`, no se interpretan, y `files.csv` los lista ya redactados, con su línea.
- **`join-key`** (telemetry transform) ya no es candidato a secreto. Era un falso positivo que detenía la corrida.

### Entradas

- **RTF** (exportes de MobaXterm o SecureCRT, WordPad, Word guardado como RTF), con cualquier extensión: se extrae el texto con la biblioteca estándar. Un RTF sin texto queda `skipped_unsupported`.
- **Archivos idénticos** (mismo SHA-256): el segundo queda `skipped_duplicate` (estado nuevo de `files.csv`) y no se procesa.
- **XML que no es de pfSense** (por ejemplo, un perfil de AnyConnect): mensaje específico.

### El mismo equipo en varias capturas

- Si dos capturas traen configuraciones completas distintas, se evalúa la más reciente según `! Last configuration change`; sin esa marca, la del archivo procesado después. La otra queda en `configs_sanitized`, marcada como no evaluada, y `files.csv` dice qué archivo la reemplazó.
- Una configuración idéntica en dos capturas se evalúa una vez.
- Los registros repetidos entre capturas se cuentan una vez. En las capturas que motivaron el cambio había 1 206 filas de MAC, 90 de inventario y 31 de vecinos repetidas.
- Los hallazgos idénticos se informan una vez. Antes salían, por ejemplo, dos MG-02 por la misma línea vty.
- `last_config_change` del equipo es el de la configuración evaluada.

### Interpretación

- Abreviaturas de IOS: `show cdp ne [de]`, `show lldp ne [de]`, `show mac add`, `show sw`.
- Eco incompleto: `ow mac add`/`how ...` se interpretan como `show ...` solo si el equipo respondió con la salida del comando, no con error.
- Plataforma por firma desde la configuración: `version 17.x` en `show running-config` (sin `show version`) da `cisco_iosxe`.

### Muestras, valores esperados y pruebas

- Muestras nuevas, sintéticas:
  - `22_v123_rtf_mobaxterm_lab-sw-41.rtf.doc`: exporte de MobaXterm con banner, modo configuración, `wr`, comunidad en `show snmp host` y en comandos, y `join-key`;
  - `23_v123_lab-sw-42_reciente.txt` y `24_v123_lab-sw-42_anterior.txt`: el mismo switch con dos configuraciones, la más reciente procesada primero, abreviaturas y eco incompleto;
  - `25_v123_lab-sw-42_copia.txt`: copia idéntica de la 23.
- `expected_results.json`:
  - `run.input_files` pasa de 21 a 25 y `run.devices_total` de 18 a 20;
  - `secrets.canary_lines_in_inputs` suma 4 (las del RTF) y `secrets.redactions_total` pasa de 32 a 36;
  - `findings.total` pasa de 50 a 51 (MG-04 de `lab-sw-41`);
  - nuevo `must_not_fire` de MG-06 en `lab-sw-42`;
  - sección nueva `v123` (31 aserciones), y `version` pasa de `v122` a `v123`;
  - el archivo se reescribió con sangría uniforme de 2 espacios.
- Selftest: 538 aserciones (499 en la 1.2.2), 0 FAIL.
- Suite: 148 pruebas (138 en la 1.2.2), 0 fallas, 1 omitida (`soffice`). `TestV123` agrega 9 pruebas:
  - conversor RTF;
  - `show snmp host`;
  - `no <comando>`;
  - `join-key`;
  - comandos que modifican;
  - abreviaturas;
  - configuración más reciente en los dos órdenes de archivo;
  - archivos idénticos;
  - registros repetidos.
- Regresión: en `corrida_capturas`, las tablas solo cambian en el desfase de reloj (que depende de la hora de la corrida) y en 3 filas de `mgmt_plane` que eran copias exactas. En las capturas de la 1.2.2, solo cambian 11 filas de `mgmt_plane` (zona horaria repetida por varios `show clock` del mismo console server).

## 1.2.2 (2026-12-03)

Robustez ante capturas con basura. El motivo fueron unas capturas reales hechas a través de un console server con una herramienta que intercala anotaciones entre el prompt y el comando. Con la 1.2.1, en esas capturas `show version` y `show ip interface brief` quedaban pegados al comando anterior, y 12 de 13 equipos salían con plataforma `unknown`. Todos los casos de prueba son sintéticos (archivos 20 y 21 de `samples/inputs/`); las capturas reales no se incluyen en nada.

### Basura en las capturas

- **Anotaciones de la herramienta de captura** (`#### NOMBRE [fecha ISO] ...`): se ignoran antes de buscar prompts y no llegan a ninguna salida. `files.csv` → `message` dice cuántas hubo por archivo.
- **Comando separado de su prompt**: un prompt sin comando seguido (tras basura o líneas vacías) de una línea con forma de comando se reúne con ella. También vale para el primer prompt de un equipo nuevo tras un salto `telnet`/`ssh` desde un console server. `files.csv` dice cuántos comandos se reunieron.
- **Saltos `telnet`/`ssh`/`connect`**: son comandos de control. Sus banners y avisos no se interpretan.
- **Configuración con basura después de `end`**: ya no queda como truncada (el terminador se busca en las últimas 10 líneas con contenido).
- **`show interfaces` de EdgeOS**: una línea que no tiene forma de fila (por ejemplo, un banner) ya no se toma como interfaz.

### Defectos corregidos

- **`show ip route` de IOS con `X/len is subnetted, N subnets`.** La red mayor es la red con clase de X y /len es el largo de cada subred. Antes, toda subred distinta de la primera quedaba con /32 y el bloque se marcaba como truncado. En las capturas que motivaron el cambio había 291 rutas mal registradas. El defecto venía de la 1.0; `corrida_capturas` y `samples` no tenían ese formato y no cambian.
- **ASA sin `show version`**: `show failover`, también con `| include`, es firma de ASA. Las dos unidades del par van a `units.csv` aunque el filtro oculte `Failover On`, y HA-01 se evalúa.
- **MG-05 en ASA sobre Firepower**: si `show clock detail` dice `Time source is FXOS`, un `show ntp associations` vacío no es hallazgo. MG-05 queda «no evaluada», con la indicación de capturar NTP en FXOS.
- **Desfase de reloj (MG-11) medido contra la hora anotada en la captura.** Si una anotación con hora UTC (`[... Z ...]` o `[... UTC ...]`) sigue a `show clock` antes del siguiente comando, esa hora es la referencia de `clock_offset_s` y de MG-11, en lugar de la hora de la corrida.
  - El desfase es real y no depende de cuándo se corre el script.
  - No aplica la ventana de una hora que evita confundir la antigüedad de la captura con un desfase.
  - La descripción trae el desfase en unidades legibles. En un ASA con hora de FXOS indica revisar el NTP del chasis.
  - Sin esa anotación, todo sigue como en la 1.2.1.

### Muestras, valores esperados y pruebas

- Muestras nuevas, sintéticas:
  - `20_v122_basura_consola_lab-sw-30.txt`: console server, salto telnet, banner, ANSI, anotaciones, comandos separados y `is subnetted`;
  - `21_v122_basura_asa_lab-fw-31.txt`: ASA con `\r` al inicio de línea, `show failover | include` y hora de FXOS.
- `expected_results.json`:
  - `run.input_files` pasa de 19 a 21 y `run.devices_total` de 15 a 18 (`lab-cs-30`, `lab-sw-30` y `lab-fw-31`), con sus entradas en `run.files` y `findings.by_device`;
  - `findings.total` no cambia (50);
  - sección nueva `v122` (28 aserciones, entre ellas el desfase de reloj de `lab-sw-30` y `lab-fw-31` contra la hora anotada), y `version` pasa de la sección `v121` a la `v122`.
- Selftest: 499 aserciones (466 en la 1.2.1), 0 FAIL.
- Suite: 138 pruebas (129 en la 1.2.1), 0 fallas, 1 omitida (`soffice`). `TestV122Garbage` agrega 8 pruebas:
  - expresión de anotación;
  - comando reunido con su prompt;
  - salida que no se confunde con comando;
  - primer comando tras un salto;
  - `is subnetted`;
  - hora anotada como referencia del reloj;
  - anotaciones en cualquier línea de todas las muestras, con resultado idéntico;
  - basura variada antes de cada prompt de todas las muestras, con los mismos equipos, plataformas, hallazgos y redacciones, sin errores de parser y con autochequeo `ok`.

## 1.2.1 (2026-12-02)

Correcciones pedidas en «netcap_parser 1.2.1 — correcciones sobre la 1.2.0» (C-01 a C-25). Cada corrección tiene un caso sintético en `samples/inputs/` (archivos 13 a 19, solo RFC 5737/1918 y nombres `lab-*`) y su valor esperado en la sección `v121` de `samples/expected/expected_results.json`. Las decisiones de interpretación están en `SUPUESTOS.md` (W-01 a W-20) y el resultado de las pruebas en `INFORME_PRUEBAS_v1.2.1.md`.

### IDs de verificación nuevos

Se compararon contra la tabla vigente (FW-01..12, FL-01..04, MG-01..11, ST-01..07, SEC-01, HA-01..02, RT-01..03). Ninguno se reutiliza.

| ID | Verificación | Severidad | Corrección |
|---|---|---|---|
| ST-08 | IPsec: `tunnel-group` L2L sin crypto map que lo use (configuración huérfana) | baja | C-08 |
| ST-09 | IPsec: par con el túnel deshabilitado administrativamente | informativa | C-09 |
| L2-01 | VLAN referenciada en un puerto que no existe en la base de VLAN | media (acceso) / baja (troncal) | C-13 |

### §1 `comandos_faltantes.txt`

- **C-01. Nunca pedir configuración completa sin filtro.**
  - En IOS, IOS-XE y ASA, `show running-config` solo se pide con el filtro exacto `| exclude password|passwd|secret|key|community|snmp-server|authentication|://`; en NX-OS, con el mismo conjunto como `exclude` encadenados.
  - En EdgeOS, pfSense y RouterOS no se pide ningún comando de configuración: la configuración va en la sección «Exports» del final, como export del repositorio.
  - Nueva lista de bloqueo, `command_blocked()`. Cada comando pasa por ella antes de escribirse; el que falla no se escribe y queda una vez en `local_only/run.log`. La lista se calcula una sola vez por corrida, así que el aviso ya no se repite por producto.
  - La lista bloquea: `show tech-support`, `show startup-config`, `more system:`, `show snmp ...`, `show vtp password`, `show standby`/`show vrrp` sin `brief`, `key`/`community`/`password`/`secret` antes del `|`, `show configuration`, `wg showconf`, `config.xml`, `/export`, comandos de respaldo y todo lo que no sea lectura.
  - Ajuste encontrado por la prueba nueva: la regla de exports bloqueaba `ifconfig -a` de pfSense por contener «config». Ahora exige palabra completa.
- **C-02. Solo comandos de funciones presentes.**
  - No se piden OSPF, BGP, IPsec, WireGuard ni failover a un equipo cuya configuración no tiene esa función.
  - Sin configuración en la fuente, esos comandos van como condicionales, con la nota «si el equipo corre X» en línea propia.
  - Si la fuente ya muestra la función (vecinos, LSDB o border-routers OSPF, RIB BGP, SA), el comando va sin condición.
- **C-03. Sintaxis y formato por plataforma.**
  - EdgeOS: `show ip route <prefijo>/<len>`, sin `longer-prefixes` ni máscara punteada.
  - La nota va en su propia línea, antes del comando (`!` en Cisco, Dell y Hirschmann; `#` en EdgeOS, pfSense y RouterOS), sin tabuladores.
  - La sintaxis de RouterOS v7 con barras se corrige a la del catálogo.
  - No se vuelve a pedir un comando cuya sintaxis correcta ya está capturada.
- **C-04. Objetos sin miembros.**
  - pfSense: `pfctl -t <tabla> -T show` para cada tabla de una regla de usuario sin miembros en la fuente (sin las tablas de sistema).
  - ASA: `show object-group id <nombre>` para cada `object-group` referenciado en una ACL y no definido.

### §2 Falsos positivos y clasificación

- **C-05.** El digest MD5 de VTP (`vtp_md5_digest`) se sigue redactando, pero ya no genera SEC-01. En un equipo que además trae una URL con contraseña, SEC-01 cuenta solo `url_password`.
- **C-06.** En un export RANCID de IOS/IOS-XE sin líneas `snmp-server community`, una ACL estándar sin referencia queda en FW-11 como `informativa` y `no concluyente` (valor nuevo de `confianza`), y no cuenta en FW-11 media. Las ACL extendidas no cambian.
- **C-07.** RT-01 no se evalúa para next-hops por interfaces punto a punto: VTI, túnel, GRE, IPsec, WireGuard, PPP/PPPoE, L2TP, OpenVPN, dialer.
- **C-08.** En ASA/FTD, ST-06 evalúa solo los pares de un crypto map. Un `tunnel-group ... type ipsec-l2l` sin crypto map va a **ST-08** (baja), salvo que tenga SA activa en la salida.
- **C-09.** Un par IPsec cuyo VTI está deshabilitado (`set interfaces vti vtiN disable` con `vti bind vtiN`) sale de ST-06 y se reporta en **ST-09** (informativa).

### §3 Falsos negativos

- **C-10.** MG-09 en EdgeOS resuelve `address-group`, `network-group` y `port-group`. Hay una ocurrencia por (firewall local, regla), con todas las interfaces WAN donde aplica y todos los orígenes, sin ítems repetidos. El objeto pasa a ser `<firewall> rule <n>`.
- **C-11.** MG-09 en pfSense: una interfaz es WAN por IPv4 pública, descripción WAN, ruta por defecto o `reply-to` a un gateway público. Las reglas de usuario desde una tabla `<...>` hacia el propio firewall en puertos de administración (o con etiqueta de administración) cuentan como administración desde Internet. Si la tabla no tiene miembros, la confianza es «confirmado por salida» y la nota dice «miembros de la tabla no capturados»; el comando se pide por C-04. El objeto pasa a ser `<etiqueta> (<interfaz>)`.
- **C-12.** ST-07 trae el mensaje `Notification Error Message` y si la notificación fue enviada o recibida. Columna nueva al final de `neighbors.csv`: `notification`.
- **C-13.** Verificación nueva **L2-01**.
  - Base de VLAN: `!VLAN:` de RANCID, `vlan N` y `show vlan`, más 1 y 1002–1005.
  - Referencias: `switchport access vlan` y `switchport trunk allowed vlan`, con rangos y `add`.
  - Severidad: media en puerto de acceso, baja en troncal.

### §4 Datos

- **C-14.** `pf_state_stats`: el uptime va en su propia fila (`status`/`uptime`), `rate` es solo numérico (sin `/s`) o vacío, y la columna IPv6 de las secciones dobles va en la columna nueva `ipv6`, al final.
- **C-15.** `ospf_routers.areas` sin duplicados ni `[Stub]`. Columna nueva al final: `stub_areas`.
- **C-16.** `units.source_ref` da una referencia por campo (`serial=archivo:línea; ha_role=...; ha_state=...`) cuando los campos salen de archivos distintos. El rol y el estado del prompt `/sec/act` citan el archivo del prompt.
- **C-17.** Certificados: la línea de encabezado (` certificate ca 01`, ` certificate self-signed 01`) se conserva. Solo se reemplaza el cuerpo hexadecimal, línea por línea, así que `configs_sanitized` mantiene la alineación con la fuente.
- **C-18.** FW-01 de pfSense: sin mapa de zonas se usa el nombre de la interfaz en lugar de DESCONOCIDO. La confianza es «confirmado por salida» para toda regla de `pfctl -sr`, así que también cambia la del FW-01 de `lab-pf-01` en `samples`, que era «inferido»; la severidad no cambia.

### §5 HTML imprimible

- **C-19.** El cuerpo va dentro de `<table class="frame">`. Su `thead` y su `tfoot` llevan el encabezado y el pie: Chrome los repite en cada página sin montarlos sobre el texto. Se mantiene `@page{size:letter;margin:0.8in}`.
- **C-20.** Se quitó `section.device{break-before:page}`. Las tarjetas y las tablas cortas llevan `break-inside:avoid`, y los títulos de equipo `break-after:avoid`. Las tarjetas son más compactas: evidencia limitada a 3 referencias más «y N más (ver Ocurrencias)», y datos del equipo en 4 columnas.
- **C-21.** La columna ID de hallazgos va con `white-space:nowrap` y `min-width:5.2em`.
- **C-22.** La cobertura del cuerpo es un resumen por verificación (verificación, estado y conteo). El detalle queda en el XLSX (hoja de `checks_coverage`).
- Resultado con las capturas de la revisión, impresas con Chrome sin interfaz en carta: 29 páginas (la 1.2.0 daba 50), sin solapes y con encabezado y pie en cada página. Solo la última página tiene menos de un tercio de contenido.

### §6 XLSX

- **C-23.** Encabezados en español en todas las hojas de datos. La hoja nueva **Diccionario**, la última, da para cada columna su clave técnica (la de los CSV), su etiqueta, su descripción y las tablas donde aparece. Los CSV conservan las claves técnicas.
- **C-24.** Números como número en Resumen, Portada y todas las columnas: enteros siempre; decimales en las columnas de medida. Ninguna celda guarda un entero como texto.
- **C-25.** Las descripciones agrupadas terminan en «Detalle en Ocurrencias.» (antes citaban `finding_items.csv`). Resumen dice «Ocurrencias (hoja Ocurrencias = finding_items.csv)» y `00_LEEME_REVISION.md` tiene una sección nueva, «Cómo leer los hallazgos». Esa sección explica que Ocurrencias = `finding_items.csv`, la confianza «no concluyente», la hoja Diccionario y el formato de `comandos_faltantes.txt`. También se corrigió la línea del LÉAME sobre `configs_sanitized`, que todavía hablaba de un encabezado.

### Columnas nuevas (todas al final de su tabla)

- `neighbors.notification` (C-12)
- `pf_state_stats.ipv6` (C-14)
- `ospf_routers.stub_areas` (C-15)

Ninguna otra columna cambió.

### `expected_results.json`: cambios frente a la 1.2.0

Ningún valor de las 12 entradas originales cambió: todos los checks y severidades de la 1.2.0 siguen esperados y pasan. Los cambios son los de las 7 entradas nuevas:

| Clave | 1.2.0 | 1.2.1 |
|---|---|---|
| `run.input_files` | 12 | 19 |
| `run.files` | 12 entradas | +7 (13 a 19) |
| `run.devices_total` | 9 | 15 |
| `secrets.canary_lines_in_inputs` | 30 | 31 (una línea `CANARY` en la URL del archivo 13) |
| `secrets.canary_lines_by_file` | 6 archivos | +`13_v121_rancid_ios_lab-sw-21.txt`: 1 |
| `secrets.redacted_lines_without_canary_by_file` | (no existía) | `13_...`: 1 (el digest VTP, redactado y sin SEC-01) |
| `secrets.redactions_total` | 30 | 32 (`url_password` y `vtp_md5_digest` del archivo 13) |
| `secrets.certificate_blocks_removed` | 1 | 2 |
| `secrets.lines_that_must_survive_unchanged_in_configs_sanitized` | 5 equipos | +`lab-sw-21` (3 líneas, entre ellas ` certificate self-signed 01`) |
| `findings.total` (catálogo v1.0) | 47 | 50 (`lab-sw-21` MG-05 y MG-06, `lab-pf-25` FW-01) |
| `findings.by_device` | 9 equipos | +6 equipos |
| `findings.severity_checks` | 6 | 7 (`lab-pf-25` FW-01 alta) |
| `v121` | (no existía) | sección nueva, con 19 hallazgos presentes, 10 ausentes, 26 casos de la lista de bloqueo, 3 sugerencias de sintaxis, el contenido esperado de `comandos_faltantes.txt` y el log de bloqueo, 2 líneas de `configs_sanitized`, 8 filas de tablas, las 3 columnas nuevas, y el texto esperado en el LÉAME, el HTML y el XLSX |

El selftest evalúa la sección `v121` con `_assert_v121()` (121 aserciones): 466 aserciones en total (319 en la 1.2.0), 0 FAIL.

### Pruebas

- Suite: 129 pruebas (118 en la 1.2.0), 0 fallas, 1 omitida (`soffice` no instalado).
- Pruebas nuevas en `TestEndToEnd`:
  - lista de bloqueo (C-01 a C-03);
  - §2 (C-05 a C-09);
  - §3 (C-10 a C-13);
  - datos (C-14 a C-18);
  - HTML y XLSX (C-19 a C-25).
- Clase nueva `TestV121`:
  - tabla de la lista de bloqueo;
  - comandos con secretos nunca permitidos en ninguna plataforma;
  - todo el catálogo permitido;
  - prueba negativa de fuga: sin la regla `url_password`, el canario detiene el paquete con código 3 y no aparece en consola ni en archivos;
  - prueba positiva de canario con las muestras nuevas;
  - log de bloqueo único por corrida.

## 1.2.0 (2026-12-02)

Correcciones pedidas en «Prompt: corrección de netcap_parser 1.1.0 → 1.2.0». Todos los ejemplos de las pruebas son sintéticos (RFC 5737 y RFC 1918); ninguna fixture contiene datos de clientes.

### Seguridad (P0, sección 1)

- **Fugas corregidas.** La 1.1.0 dejaba en claro, en `configs_sanitized/`:
  - la clave `radius-common-pw` del ASA;
  - la contraseña dentro de URL `ftp://usuario:contraseña@host` (acciones EEM, `archive path`).

  Reglas nuevas:
  - `radius-common-pw` y `server-private ... key`;
  - contraseñas en URL de cualquier esquema (`ftp`, `sftp`, `scp`, `tftp`, `http`, `https`, `smb`), en cualquier contexto;
  - `ip ftp|tftp|scp|rcmd|http client ... password`;
  - `authentication-key` genérico;
  - `md5-key` de EdgeOS;
  - `authentication-key=` de RouterOS;
  - `<shared_key>` y `<ldap_bindpw>` de pfSense;
  - el digest `!VTP: MD5 digest` de RANCID.
- **Falsos positivos.** `private-key /ruta/archivo` ahora es `referencia_archivo` y `storage-key none` es `valor_fijo`. Ninguno se redacta ni cuenta como contraseña en `mgmt_plane`. La llave WireGuard se redacta solo si tiene forma de llave (base64 de 44 caracteres).
- **`redactions.csv`** suma la columna `clasificacion`, con valores `secreto`, `referencia_archivo`, `valor_fijo` y `bloque_publico` (certificados).
- **Autochequeo por valor**: reemplaza la verificación por patrones.
  - Guarda en memoria cada valor redactado y cada candidato amplio de la fuente cruda (el token que sigue a `key|password|secret|community|pw|psk|auth|priv|md5|sha|shared`, la contraseña de toda URL y los campos XML de secreto).
  - Busca esos valores, y sus formas con escape XML, HTML, CSV, JSON y Markdown, en **todas** las salidas: CSV, MD, JSON, DOT, HTML, el `.xlsx` (descomprimido en memoria) y `local_only/`.
  - Si encuentra alguno: borra `export/`, no genera el paquete, termina con **código 3** e imprime archivo, línea, tipo y longitud, nunca el valor.
  - Un valor que también aparece en la fuente fuera de una posición secreta (una palabra común) se cuenta como ambiguo y no detiene la corrida.
  - `manifest.json` → `secret_scan` trae `result`, `values_checked`, `files_scanned`, `types`, `values_ambiguous`, `values_too_short` y `patterns`.
- **SEC-01** (alta): «secretos en claro en la fuente entregada», una ocurrencia por equipo y tipo, con conteo y referencias, sin valores.

### Integridad de datos (sección 2)

- **`configs_sanitized/`:** la línea N del archivo es la línea N de la fuente. Ya no hay encabezado; los metadatos van a `<equipo>.meta.json` y a `manifest.json`. Los valores redactados se reemplazan en su lugar, cada línea de certificado omitida se sustituye por un marcador (`! <omitido: certificado>` o `# <omitido>`) y las líneas fuera de la configuración quedan vacías.
- **CSV:** ningún campo lleva salto de línea; se normaliza a una línea.
- **`show ubnt discover`:** se descarta al propio equipo.
- **`routes.csv`** suma las columnas `fuente` (`ejecucion` o `config`) y `artefacto`. Las rutas conectadas `0.0.0.0/len` con len distinto de 0 (WireGuard en EdgeOS) se marcan como artefacto y quedan fuera de la topología y de RT-01/02/03.
- **Plataforma por firma:** un equipo sin `show version` cuya salida tiene firma de IOS («Routing entry for», «Known via») o de ASA (`show failover history`, `show xlate count`) recibe `cisco_ios` o `cisco_asa` con `fuente_plataforma=firma` y `plataforma_validada=no`.
- **Hostname sin prompt:** se toma de la etiqueta del archivo o sección (`fuente_hostname=etiqueta`).
- **HA del ASA** en `units.csv`: `ha_role` y `ha_state` se derivan del sufijo del prompt (`/pri/act`), de `show failover` o `show failover history` y de `failover lan unit`. La columna `fuente_ha` indica de dónde sale cada valor.
- **VLAN** desde el encabezado `!VLAN:` de RANCID, `vlan N`/`name` y `switchport access|trunk allowed vlan`, con la columna `fuente`.
- **Port-channels** desde `interface Port-channelN` y `channel-group N mode ...`, con `status=desconocido` y `fuente=config`.
- **Rutas estáticas de la configuración:** `route` del ASA e `ip route [vrf]` de IOS, con `table=config_estatica` (o el nombre de la VRF) y `fuente=config`, sin mezclarse con la tabla en ejecución.
- **NAT del ASA desde la configuración** cuando no hay `show nat detail`: secciones manual, de objeto y `after-auto`, con los objetos resueltos.
- **`router.db` de RANCID** (antes `skipped_unsupported`): se lee en formato RANCID 3 (`;`) y RANCID 2 (`:`) y llena la tabla `rancid_inventory.csv`, cruzada con los equipos por hostname o IP (`cruce`: `capturado`, `sin_captura`, `fuera_del_inventario`).
- **Estados de comando:**
  - `error_en_fuente`: el equipo respondió con error (antes `error`);
  - `error_parser`: excepción del parser (antes `unparsed`);
  - `vacio_esperado`: `received-routes` vacío.

### Parsers nuevos (sección 3, validado=no)

| Plataforma | Comando | Tabla |
|---|---|---|
| ASA | `show failover history` | `failover_events` |
| ASA | `show route summary` | `route_summary` (cotejo con `routes.csv`) |
| ASA | `show xlate count` | `nat_stats` |
| IOS y EdgeOS | `show ip route <ip>[/len]` | `route_lookups` |
| IOS | `show interfaces transceiver` | `transceivers` |
| IOS | `show interfaces counters errors` | `interface_errors` |
| IOS | `show spanning-tree [vlan]` | `stp` |
| IOS | `show ip http server status` | `mgmt_plane` |
| EdgeOS e IOS | `show ip ospf interface` | `ospf_interfaces` |
| EdgeOS e IOS | `show ip ospf border-routers` | `ospf_border_routers` |
| EdgeOS e IOS | `show ip ospf database network\|summary` | `ospf_lsdb_network`, `ospf_lsdb_summary` |
| EdgeOS | `show ip bgp`, `show ip bgp <prefijo>` | `bgp_rib` |
| EdgeOS | `show ip bgp neighbors <ip> advertised-routes` | `bgp_advertised` |
| pfSense | `pfctl -s info` | `pf_state_stats` |

`show ip bgp neighbors` ahora también lee las conexiones caídas y el último reinicio (columnas `drops` y `last_reset` en `neighbors.csv`). Con las capturas reales de la revisión, ningún comando queda `unparsed` (antes eran 39).

### Verificaciones (sección 4)

- **Agrupación:** `findings.csv` tiene un hallazgo por (equipo, verificación), con las columnas `condicion`, `confianza` (confirmado por salida, por config o inferido) y `ocurrencias`. Cada ocurrencia va a `finding_items.csv`, con archivo, línea y objeto.
- **MG-02:** una interfaz es EXTERNAL si lo dice el mapa, si su IP es pública (fuera de RFC 1918, RFC 6598, enlace local y loopback) o si contiene el next-hop de la ruta por defecto. Ya no depende del nombre `outside`: un ASA con `nameif INET` y `http 203.0.113.7 255.255.255.255 INET` produce MG-02.
- **HA-02** reemplaza a ST-03 cuando la interfaz de pfsync (`pfsync: syncdev`) está sin portadora y CARP está en MASTER en todas las VIP.
- **Verificaciones nuevas:** SEC-01, MG-08, MG-09, MG-10, MG-11, FW-11, FW-12, ST-04, ST-05, ST-06, ST-07, HA-01, HA-02, RT-01, RT-02 y RT-03.
- **Choque de IDs.** El prompt de corrección asigna FW-04, FW-05 y MG-07 a verificaciones nuevas, pero esos IDs ya existían en el catálogo v1.0 y los usa `expected_results.json`. Las nuevas quedan así:

  | En el prompt | En la 1.2.0 | Verificación |
  |---|---|---|
  | FW-04 | **FW-11** | ACL sin uso |
  | FW-05 | **FW-12** | Interfaz del ASA sin ACL de entrada |
  | MG-07 | **MG-10** | Respaldo sin cifrar |

  MG-11 (reloj) es nueva, de la sección 6.4.

### Entregables (sección 5)

- **`netcap_<AAAAMMDD-HHMMSS>.xlsx`**, hecho con `zipfile` y SpreadsheetML escrito a mano.
  - Hojas: portada, resumen, hallazgos y ocurrencias, equipos, cobertura, comandos faltantes, redacciones y una hoja por tabla.
  - Formato: encabezado `#4D5359` en blanco, primera fila inmovilizada, autofiltro, anchos por contenido, números como número, severidad con relleno, filas alternas y bordes.
  - Hipervínculos de cada hallazgo a su equipo y de cada equipo a su evidencia.
  - Propiedades del documento. Las hojas se dividen si pasan de 1 048 575 filas.
  - Se valida al generarse: XML bien formado y filas por hoja iguales a las de la tabla. Abre sin reparación en Excel (comprobado con Excel 365).
- **`reporte.html`**: un solo archivo, sin recursos externos ni JavaScript.
  - Contenido: portada; control del documento; índice; resumen con gráficas SVG en línea por severidad y por equipo; hallazgos en tarjetas; una sección por equipo; cobertura; anexos (insumos con SHA-256, redacciones sin valores, comandos faltantes, glosario y el LÉAME).
  - Impresión: tamaño carta, encabezado y pie en cada página.
  - Opciones `--logo`, `--org-label` y `--project-label`.
  - Validación: se relee con `html.parser` para revisar la anidación y que no haya URL externas.
- **`diagrams/`:** no se escriben archivos vacíos. No se genera SVG con `dot` porque el script no ejecuta procesos externos (ver «Fuera de alcance»).

### Funcionalidad nueva (sección 6)

- `--diff EXPORT_ANTERIOR`: produce `cambios.csv` y una sección en el HTML. Acepta la carpeta `export/`, la carpeta de salida o `export.zip`, incluidas corridas 1.1.0.
- `comandos_faltantes.txt`, también como hoja y anexo: solo comandos de lectura, por equipo y plataforma, más la sintaxis correcta de los que fallaron en la fuente. Nunca propone `clear`, `debug`, `reload` ni comandos de configuración.
- `diagrams/ospf_graph.dot` y la tabla `ospf_routers.csv`: ABR y ASBR, externas agrupadas por router anunciante y decodificación de la etiqueta automática de BGP (`0xD0000000 + AS` → «BGP AS n»).
- **Reloj:** `show clock` y `date` se leen completos (columnas `clock` y `clock_offset_s` de `devices.csv`). MG-11 se dispara con `show clock` marcado `*` (hora no autoritativa) o con un desfase mayor que `--clock-skew` dentro de la ventana medible.
- `--lifecycle archivo.csv`: el usuario provee modelo o versión con sus fechas de fin de venta y de soporte, y se anotan en `devices.csv` y en el HTML. Sin fechas en el código ni consultas a Internet.
- Opciones nuevas: `--stale-days` (ST-05, 7 por defecto), `--bgp-drops` (ST-07, 10 por defecto) y `--clock-skew` (MG-11, 300 s por defecto).

### Pruebas (sección 7)

- `fixtures_v12/`: entradas sintéticas con su salida esperada en JSON. El ejecutor genérico es `run_fixture`.
- Cobertura de las pruebas:
  - prueba de fuga, con un valor falso único por tipo de secreto;
  - falsos positivos de la sección 1.2;
  - prueba negativa (valor inyectado: código 3 y sin paquete);
  - regla faltante detectada por el autochequeo;
  - alineación de `configs_sanitized`;
  - CSV en una línea y con BOM;
  - determinismo con hora de corrida fija;
  - validación del `.xlsx` y del `.html`;
  - `--diff`, comandos faltantes, reloj, ciclo de vida y grafo OSPF;
  - fixture positivo y negativo de cada verificación nueva.
- Resultado: 118 pruebas en verde (1 opcional omitida: conversión con `soffice`, que no está instalado) y `--selftest` 319/319.
- **Compatibilidad con la 1.1.0.** Los valores de `expected_results.json` no cambiaron. Como `findings.csv` ahora agrupa, la autoprueba compara esos valores contra `finding_items.csv`, filtrado al catálogo v1.0. Las pruebas 1.1.0 cuyo comportamiento cambió por pedido del prompt se ajustaron, con un comentario en cada una:
  - el código de salida 3 en una fuga;
  - `router.db` procesado;
  - `error_parser`;
  - el hostname tomado de la etiqueta.

### Rendimiento

Archivos sintéticos en este equipo:

| Entrada | Tiempo | Memoria pico |
|---|---|---|
| 302 MB y 1,5 millones de registros (900 000 rutas, 400 000 MAC y 200 000 ARP) | 88 s | 1,07 GB |
| 60 MB y 1,05 millones de registros | 54 s | 770 MB |

El libro y el autochequeo se leen en flujo, por bloques de líneas.

### Cambios incompatibles

- Código de salida **3** cuando el autochequeo encuentra un secreto (antes 1).
- `findings.csv` agrupa por equipo y verificación; las ocurrencias pasan a `finding_items.csv`.
- `configs_sanitized/*.txt` sin encabezado, alineado línea por línea con la fuente.
- Columnas nuevas en `devices`, `units`, `routes`, `nat_rules`, `vlans`, `port_channels`, `neighbors`, `findings` y `redactions`.
- Estados de comando `error_en_fuente`, `error_parser` y `vacio_esperado`.

### Fuera de alcance

- **SVG con Graphviz:** requiere ejecutar `dot`, un proceso externo que el script no puede lanzar (sin `subprocess`). Se entrega solo el `.dot`.
- **Conversión con LibreOffice:** es opcional y vive solo en las pruebas; se omite si `soffice` no está instalado.
- **Desfase de reloj en capturas antiguas:** la referencia es la hora de la corrida. Si la captura es de días antes, la diferencia es la antigüedad de la captura y no se reporta como hallazgo (ver SUPUESTOS).
- **Python 3.8 y 3.12:** pendiente correr la suite en esas versiones; aquí solo hay 3.13. La gramática de 3.8 se verifica por AST.

## 1.1.0

Fase 2: parsers de prioridad 2, `source_ref` en todas las tablas, respaldos RANCID y comandos sin prompt.

## 1.0.0

Fase 1: parsers de prioridad 1, redacción, verificaciones FW/FL/MG/ST, paquete `export/` y `--selftest`.
