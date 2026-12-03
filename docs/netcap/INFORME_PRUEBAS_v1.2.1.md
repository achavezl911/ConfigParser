# netcap_parser 1.2.1: informe de pruebas

Fecha: 2026-12-02. Entorno: Windows 11 (10.0.26300), Python 3.13.14, Google Chrome 158.0.8127.107 para la impresión.

Este informe no contiene datos de las capturas del cliente. Los casos de prueba son sintéticos (RFC 5737/1918, nombres `lab-*`). Sobre la corrida de `corrida_capturas` solo se dan conteos y resultados por criterio.

## 1. Resumen

| Prueba | Resultado |
|---|---|
| Suite `python -m unittest test_netcap_parser` | 129 pruebas: 128 OK, 1 omitida (`soffice` no instalado), 0 fallas |
| `--selftest --samples samples` | 466 aserciones, 466 PASS, 0 FAIL (la 1.2.0 tenía 319). De ellas, 121 son de la sección `v121` |
| Prueba negativa de fuga (canario) | OK: sin la regla `url_password`, la corrida termina con código 3, sin paquete y sin el canario en consola ni archivos |
| Lista de bloqueo de C-01 | OK: 26 casos de la tabla y 91 combinaciones prohibidas bloqueadas; todos los comandos del catálogo permitidos |
| Casos nuevos de §2 (C-05 a C-09) y §3 (C-10 a C-13) | OK: 15 aserciones de §2 y 15 de §3 |
| Criterios de aceptación sobre `corrida_capturas` (C-01 a C-18 y §8) | 45 de 45 OK |
| Impresión en Chrome sin interfaz (carta) | `corrida_capturas`: 29 páginas (1.2.0: 50), 0 solapes, encabezado y pie en las 29 |
| Determinismo | 2 corridas por entrada: solo cambian los campos de fecha y hora (sección 7) |
| Autoverificación de secretos | `ok` en las dos corridas finales; 0 apariciones de `CANARY` en 505 archivos y miembros leídos de `samples`, incluidos zip y xlsx anidados |

## 2. Suite de pruebas

`python -m unittest test_netcap_parser` corre 129 pruebas en unos 20 s. La única omitida es `test_xlsx_opens_with_soffice_if_present`: es opcional y necesita LibreOffice.

Pruebas nuevas en la 1.2.1:

| Prueba | Qué comprueba | Resultado |
|---|---|---|
| `TestEndToEnd.test_v121_blocklist_c01` | Aserciones `v121.C-01`, `C-02` y `C-03` del selftest | OK |
| `TestEndToEnd.test_v121_false_positives_s2` | Aserciones de C-05 a C-09 | OK |
| `TestEndToEnd.test_v121_false_negatives_s3` | Aserciones de C-10 a C-13 | OK |
| `TestEndToEnd.test_v121_data_s4` | C-14 a C-18 y columnas nuevas al final | OK |
| `TestEndToEnd.test_v121_html_xlsx` | C-19 a C-25 y la versión 1.2.1 en manifiesto, LÉAME, HTML y XLSX | OK |
| `TestV121.test_blocklist_table` | La tabla `v121.command_blocklist` de `expected_results.json` contra `command_blocked()` | OK |
| `TestV121.test_blocklist_never_lets_secret_commands_through` | 13 comandos que muestran secretos, en 7 plataformas: los 91 se bloquean | OK |
| `TestV121.test_catalog_commands_are_allowed` | Ningún comando del catálogo de `comandos_faltantes` queda bloqueado | OK, después de corregir el bloqueo de `ifconfig -a` en pfSense (abajo) |
| `TestV121.test_canary_negative_url_password_rule_missing` | Prueba negativa de fuga (sección 3) | OK |
| `TestV121.test_canary_positive_new_samples` | Las 7 entradas nuevas no dejan el canario en ninguna salida, incluidos los zip | OK |
| `TestV121.test_missing_rows_cached_once_per_run` | Cada comando bloqueado aparece una sola vez en el log | OK |

Pruebas existentes actualizadas por cambios de comportamiento pedidos:

- `test_certificate_blocks` (C-17);
- `test_missing_commands_are_read_only` (C-01 y C-03: notas en línea propia, sin tabuladores, lista de bloqueo);
- `test_suggestions_for_source_errors` (C-03: EdgeOS sin `longer-prefixes`);
- `test_version`;
- en las fixtures `fixtures_v12/expected/chk_all.json` y `p3_parsers.json`: los objetos de MG-09 en pfSense (C-11) y `rate`/`uptime` de `pfctl -s info` (C-14). Cada cambio lleva `_nota_v121`.

**Defecto encontrado por las pruebas nuevas y corregido.** `test_catalog_commands_are_allowed` falló al principio: la regla «configuración de EdgeOS, pfSense y RouterOS solo como export» buscaba `config` sin límite de palabra y bloqueaba `ifconfig -a`, así que la 1.2.1 en desarrollo dejaba de pedir las interfaces de pfSense. Ahora la regla exige palabra completa y el caso `pfsense / ifconfig -a / permitido` está en `expected_results.json`.

## 3. Prueba negativa de fuga (canario)

- **Entrada:** `samples/inputs/13_v121_rancid_ios_lab-sw-21.txt`. Trae una URL `ftp://usuario:<CANARY>@host` en `archive path` (la única línea con `CANARY` del archivo).
- **Procedimiento:** se quita la regla de redacción `url_password` solo durante la prueba y se corre el pipeline completo.
- **Resultado esperado y obtenido:**
  - el autochequeo por valor encuentra el candidato de la fuente cruda en las salidas;
  - la corrida termina con código 3;
  - no existe `export.zip`;
  - el canario no aparece en la consola ni en ningún archivo que quedó en `--output`, incluido `local_only/`.
- **Contraprueba con la regla puesta** (`test_canary_positive_new_samples`): las 7 entradas nuevas dan `secret_scan=ok` y 0 apariciones de `CANARY` en todas las salidas, leídas también dentro de `export.zip` y del `.xlsx`.
- **Pruebas de la 1.2.0 que siguen en verde:**
  - `test_injected_value_fails_with_code_3_and_no_package`;
  - `test_missing_rule_is_caught_by_value_check`;
  - `test_no_canary_anywhere_including_local_only`;
  - las aserciones `secrets.*` del selftest. Con el archivo 13, la cuenta es de 31 líneas `CANARY`, todas redactadas, y 0 apariciones en las salidas.
- **Corridas finales:**
  - `samples`: `secret_scan=ok` (39 valores en 146 archivos, 1 ambiguo) y 0 `CANARY` en 505 archivos y miembros leídos, 206 de ellos dentro de zip o xlsx;
  - `corrida_capturas`: `secret_scan=ok` (17 valores en 136 archivos, 3 ambiguos).

  Una búsqueda heurística aparte, con candidatos amplios de la fuente cruda, solo encontró coincidencias con palabras comunes, como «attribute» o «network». Son los mismos valores ambiguos que informa `manifest.json`.

## 4. Lista de bloqueo de C-01

`command_blocked(plataforma, comando)` devuelve el motivo del bloqueo o vacío. Casos de `expected_results.json` → `v121.command_blocklist`; todos dan el resultado esperado:

| Plataforma | Comando | Esperado | Obtenido |
|---|---|---|---|
| cisco_ios | `show tech-support` | bloqueado | bloqueado |
| cisco_ios | `show startup-config` | bloqueado | bloqueado |
| cisco_asa | `more system:running-config` | bloqueado | bloqueado |
| cisco_ios | `show snmp community` | bloqueado | bloqueado |
| cisco_ios | `show vtp password` | bloqueado | bloqueado |
| cisco_ios | `show running-config` | bloqueado | bloqueado |
| cisco_ios | `show running-config \| include hostname` | bloqueado | bloqueado |
| cisco_ios | `show crypto key mypubkey rsa` | bloqueado | bloqueado |
| cisco_ios | `show standby` | bloqueado | bloqueado |
| cisco_ios | `show standby brief` | permitido | permitido |
| cisco_ios | `debug ip packet` | bloqueado | bloqueado |
| cisco_ios | `how running-config` | bloqueado | bloqueado |
| edgeos | `show configuration` | bloqueado | bloqueado |
| edgeos | `show configuration commands` | bloqueado | bloqueado |
| edgeos | `sudo wg showconf wg0` | bloqueado | bloqueado |
| pfsense | `cat /conf/config.xml` | bloqueado | bloqueado |
| routeros | `/export` | bloqueado | bloqueado |
| routeros | `/export hide-sensitive` | bloqueado | bloqueado |
| cisco_ios | `show running-config \| exclude password\|passwd\|secret\|key\|community\|snmp-server\|authentication\|://` | permitido | permitido |
| cisco_nxos | `show running-config \| exclude password \| exclude passwd \| ... \| exclude ://` | permitido | permitido |
| cisco_ios | `show ip route 192.0.2.1` | permitido | permitido |
| edgeos | `show ip route 192.0.2.0/22` | permitido | permitido |
| pfsense | `pfctl -t RemoteMgmt -T show` | permitido | permitido |
| pfsense | `ifconfig -a` | permitido | permitido |
| cisco_asa | `show object-group id REMOTE_NETS` | permitido | permitido |
| routeros | `/routing ospf neighbor print` | permitido | permitido |

Además, en la corrida de `samples`:

- `lab-rt-27` falló en la fuente con `how running-config`. La sugerencia de sintaxis (`show running-config`) se bloquea y queda **una vez** en `local_only/run.log` («comando bloqueado (running-config sin el filtro exacto)»). El archivo pide en su lugar la forma filtrada.
- `comandos_faltantes.txt`:
  - no trae `show configuration`, `longer-prefixes`, `show running-config` sin filtro ni tablas de sistema de pfSense;
  - cada comando tiene su nota en la línea anterior y no hay tabuladores;
  - la sección «Exports» lista los equipos EdgeOS, pfSense y RouterOS sin configuración.

  Son 17 aserciones `v121.C-01.comandos.*` y 1 `v121.C-01.log_bloqueo`; con las 26 de la tabla, C-01 suma 44 aserciones.

## 5. Casos nuevos de §2 y §3

Cada caso está en `samples/inputs/` y su valor esperado, en `expected_results.json` → `v121`.

| Corrección | Entrada | Caso | Resultado |
|---|---|---|---|
| C-05 | 13 (RANCID IOS-XE) | `!VTP: MD5 digest` redactado sin SEC-01; SEC-01 alta solo por `url_password` | PASS (2) |
| C-06 | 13 | `snmp-ro` (estándar, sin referencia, export RANCID sin `snmp-server community`): FW-11 informativa, «no concluyente». `UNUSED-EXT` (extendida) sigue en FW-11 media | PASS (2) |
| C-07 | 14 (EdgeOS) | Ruta por `vti11` sin RT-01; ruta por `eth2` sin ARP con RT-01 | PASS (2) |
| C-08 | 16 y 17 (RANCID ASA y salida) | ST-06 solo para el par .61 del crypto map sin SA; .62 tiene SA; ST-08 baja para el tunnel-group .63 sin crypto map; .61 y .62 no son huérfanos | PASS (6) |
| C-09 | 14 | Par .30 ligado a `vti10 disable`: fuera de ST-06, en ST-09 informativa; par .31 (vti11 activa) en ST-06 | PASS (3) |
| C-10 | 14 | MG-09 `WAN_LOCAL rule 70` con `address-group` de 3 direcciones, `port-group` 443/2211, WAN eth0 y eth1 en una sola ocurrencia; `rule 90` con sus dos orígenes; `rule 5` (established) sin MG-09 | PASS (3) |
| C-11 | 18 (pfSense) | MG-09 en igb0 (IP pública) e igb1 (`reply-to` a gateway público), desde `<RemoteMgmt>`, 443 y 2211; nota «miembros de la tabla no capturados»; LAN sin MG-09; `pfctl -t RemoteMgmt -T show` pedido | PASS (4 + 1 en C-01) |
| C-12 | 14 | ST-07 con «Hold Timer Expired» (enviada) y «UPDATE Message Error / Attribute Length Error» (recibida); columna `neighbors.notification` | PASS (4) |
| C-13 | 13 | L2-01 media en Gi1/0/24 (acceso a VLAN 66) y baja en Port-channel5 y Te1/1/1 (60 y 66); Gi1/0/10 (VLAN 10 existe) sin L2-01 | PASS (4) |

Aserciones de §4 a §6 en el mismo selftest:

| Corrección | Caso | Resultado |
|---|---|---|
| C-14 | `pf_state_stats` de `lab-pf-25`: `status` con `rate` vacío, `uptime` propio, `rate` 12.5 numérico, IPv6 en `ipv6` | PASS (4) |
| C-15 | `ospf_routers` de `lab-er-23`: `areas=0.0.0.5`, `stub_areas=0.0.0.5` | PASS (1) |
| C-16 | `units` de `lab-fw-24`: serie del export RANCID, rol y estado del prompt `/sec/act`, con referencia por campo | PASS (1) |
| C-17 | `configs_sanitized/lab-sw-21.txt` línea 26 = ` certificate self-signed 01`; línea 27 sin el cuerpo hexadecimal | PASS (2) |
| C-18 | FW-01 de `lab-pf-25` «(interfaz openvpn -> EXTERNAL)», confianza «confirmado por salida», sin DESCONOCIDO | PASS (1) |
| C-19 a C-22 | HTML: `<table class="frame">` con `thead`/`tfoot`, `@page` carta 0.8in, columna ID `nowrap`, sin `section.device{break-before:page}` | PASS (7) |
| C-23 a C-25 | XLSX: hojas Portada, Resumen, Hallazgos, Ocurrencias y Diccionario (última); encabezados en español; ningún entero como texto; `987654` y `12.5` como número; descripciones agrupadas con «Detalle en Ocurrencias.»; LÉAME con Ocurrencias = `finding_items.csv` | PASS (12 + 5) |
| Versión | 1.2.1 en `manifest.json`, `00_LEEME_REVISION.md`, `reporte.html` y la Portada del XLSX | PASS (4) |
| Columnas nuevas | `notification`, `ipv6` y `stub_areas` al final de su tabla y de su CSV | PASS (3) |

Además, las 345 aserciones anteriores del selftest siguen en verde: todos los checks y severidades esperados de la 1.2.0 en `samples` (§8).

## 6. Criterios de aceptación sobre `corrida_capturas`

Se comprobaron con un verificador local que lee `salida/export/` y compara contra lo que pide cada criterio del documento de correcciones. El verificador no forma parte del entregable, porque contiene datos del cliente.

| Grupo | Criterios | OK |
|---|---|---|
| C-01 (configuración sin filtro, filtro exacto) | 3 | 3 |
| C-02 (solo funciones presentes; WireGuard condicional) | 4 | 4 |
| C-03 (sin texto tras el comando; EdgeOS sin `longer-prefixes`) | 3 | 3 |
| C-04 (tabla pf pedida) | 1 | 1 |
| C-05 (SEC-01) | 2 | 2 |
| C-06 (FW-11 no concluyente; FW-11 de los dos firewalls de §8 sin cambio: 17 y 3) | 4 | 4 |
| C-07 (RT-01 por VTI) | 1 | 1 |
| C-08 (ST-06 = 7; huérfanos = 5) | 2 | 2 |
| C-09 (túnel deshabilitado fuera de ST-06; ST-06 = 8; informativo) | 3 | 3 |
| C-10 (MG-09 EdgeOS con grupos, sin repetidos) | 4 | 4 |
| C-11 (MG-09 pfSense, 4 reglas) | 1 | 1 |
| C-12 (ST-07 con notificación) | 2 | 2 |
| C-13 (L2-01 en troncales y acceso; switch sin ocurrencias) | 4 | 4 |
| C-14 a C-18 | 7 | 7 |
| §8 (FW-03, RT-02, ST-07, `rancid_inventory` 67 + 4) | 4 | 4 |
| **Total** | **45** | **45** |

## 7. Determinismo

Se hicieron dos corridas por entrada con la misma línea de comandos (sin `--overwrite`, en carpetas nuevas), con unos segundos de diferencia. El SHA-256 de cada salida en ambas corridas está en dos archivos:

- `DETERMINISMO_samples_v1.2.1.md`: 94 salidas; 87 idénticas byte a byte y 7 distintas;
- `DETERMINISMO_capturas_v1.2.1.md`: 84 salidas; 77 idénticas y 7 distintas. Este archivo lista nombres de equipos del cliente y solo va en el zip de esa corrida.

En las dos entradas, las 7 salidas distintas son las mismas y solo cambian estos campos de fecha y hora:

| Campo | Dónde aparece |
|---|---|
| Fecha y hora de la corrida (UTC) | `manifest.json` → `run_utc`; `reporte.html` (portada y «Fecha de la corrida (UTC)»); XLSX: Portada (`sheet1.xml`) y `docProps/core.xml` (`dcterms:created`, `dcterms:modified`) |
| Nombre del libro `netcap_<AAAAMMDD-HHMMSS>.xlsx` | Nombre del archivo; `manifest.json` → `outputs[].path`; tabla «Contenido» de `00_LEEME_REVISION.md`; anexo de contenido de `reporte.html` |
| `clock_offset_s` (desfase del reloj del equipo contra la hora de la corrida) | `tables/devices.csv`; hoja Equipos del XLSX (`sheet5.xml`); «Reloj (desfase s)» en `reporte.html` |
| Derivados de los anteriores | `manifest.json` → `outputs[].sha256` y `size_bytes` de esos archivos; `export.zip` (los contiene) y `export.zip.sha256` |

Todo lo demás es idéntico byte a byte en las dos corridas: los 47 CSV salvo `devices.csv`, `configs_sanitized/`, `devices/*.md`, `reports/*.md`, `comandos_faltantes.txt`, los diagramas y `local_only/run.log`. Con la hora de corrida fija (`SELFTEST_RUN_TIME`), el selftest comprueba que `export/` sale idéntico salvo `manifest.json`: aserción `determinism.export_identical`, PASS.

## 8. Impresión del HTML (§5)

Impreso con Chrome sin interfaz (`--headless=new --print-to-pdf`, tamaño carta, márgenes de `@page`). Cada página se revisó con pdfplumber y se miraron como imagen la portada, la página 2, una sección de equipo, el anexo y la última página.

| Informe | Páginas | Solapes de texto | Encabezado y pie | Páginas con menos de un tercio de contenido |
|---|---|---|---|---|
| `corrida_capturas`, 1.2.0 | 50 | sí | fijos (`position:fixed`), montados sobre el texto | la última |
| `corrida_capturas`, 1.2.1 | 29 | 0 | en las 29 | solo la última (cierre del documento, 21 %) |
| `samples`, 1.2.1 | 32 | 0 | en las 32 | ninguna |

En la 1.2.1 la cobertura del cuerpo es un resumen por verificación y el detalle queda en el XLSX (C-22). Una medición intermedia, durante el desarrollo, dio 26 páginas. La versión final da 29, en buena parte por la sección nueva del LÉAME (C-25), que también se reproduce en el anexo.

## 9. Pendiente

- Python 3.8 y 3.12: la suite no se pudo correr en esas versiones en este equipo. La gramática de 3.8 se verifica por AST, como en la 1.2.0.
- C-09 está implementado para EdgeOS/VyOS; para otras plataformas falta una muestra con túnel deshabilitado (`SUPUESTOS.md`, W-06).
- La prueba opcional con LibreOffice (`soffice`) sigue omitida porque no está instalado.
