# netcap_parser: guía de uso para el operador

> **Nota (ConfigParser 1.0.0).** Este documento describe el motor Netcap tal como se entregaba por separado. En ConfigParser el cliente no usa banderas: copia sus archivos en `input\` y ejecuta `process.cmd` (ver `README.txt` y `README.md` en la raíz del repositorio). El motor está en `motor/netcap_parser.py` (versión 1.10.0 en ConfigParser 1.8.0) y su línea de comandos se conserva para desarrollo y pruebas. La huella SHA-256 vigente de cada archivo está en el `SHA256SUMS.txt` de cada entrega.


`netcap_parser.py` lee en **su propio equipo** las salidas de comandos de solo lectura de sus equipos de red y seguridad (Cisco IOS/IOS-XE, ASA, Firepower/FTD, EdgeOS, MikroTik RouterOS, pfSense, Hirschmann HiOS) y los exports CSV de eventos de conexión del FMC. Hace esto:

1. Quita contraseñas, llaves privadas y comunidades SNMP. Los certificados, que son públicos, se conservan.
2. Arma tablas, reportes y una lista de hallazgos.
3. Deja todo en una carpeta `export/` (y en `export.zip`) que **su área de seguridad revisa y aprueba** antes de enviarla al proveedor.

El script no se conecta a ningún equipo, no usa red ni DNS y nunca modifica, mueve ni borra sus archivos de entrada.

## 1. Requisitos

- Windows 10/11 de 64 bits. Desde ConfigParser 1.8.0 no se da soporte para correrlo en Linux.
- Python 3.8 a 3.13 (https://www.python.org; en Windows marque «Add python.exe to PATH» al instalar).
- No se necesita instalar nada más: el script solo usa la biblioteca estándar de Python.

Para comprobar la versión de Python:

```powershell
python --version
```

## 2. Preparar las entradas

Junte en una carpeta (por ejemplo `C:\capturas`) los archivos que quiere procesar:

| Archivo | Cómo lo trata el script |
|---|---|
| `.txt`, `.log` o sin extensión | Texto con las salidas de comandos, con sus prompts (`equipo#show version`), o respaldos de configuración: de RANCID (primera línea `!RANCID-CONTENT-TYPE`), `show running-config` o `show configuration commands` guardados sin prompt |
| `.docx` | Documento de Word con salidas pegadas. Desde la 1.8.0 también se lee lo pegado en tablas, cuadros de texto y controles de contenido. Las imágenes (capturas de pantalla), los archivos incrustados y los comandos en encabezados, notas o comentarios **no** se procesan: se avisan, con código 2 |
| RTF (`.rtf`, o `.doc` guardado como RTF) | Exporte de terminal (MobaXterm, SecureCRT) o documento de WordPad/Word. Se reconoce por su contenido; el número de línea es el del texto extraído |
| `.csv` | Export de eventos de conexión del FMC (Analysis > Connections > Events > exportar a CSV). Desde la 1.8.0, cualquier otro `.csv` se omite sin leerlo como texto (`skipped_unsupported`, mensaje fijo que no cita su contenido): una captura con prompts debe ir como `.txt` |
| `.pdf`, `.xlsx`, imágenes | Se omiten; el reporte indica qué export pedir en su lugar |

Recomendaciones:

- Capture cada equipo con `terminal length 0` (IOS), `terminal pager 0` (ASA/FTD) o equivalente, para evitar los paginadores. Si quedan, el script los limpia.
- La basura de la captura no hay que limpiarla a mano. El script ignora:
  - las anotaciones de la herramienta de captura (`#### HERRAMIENTA [fecha ISO] ...`);
  - los banners y avisos de los saltos `telnet`/`ssh` desde un console server;
  - las secuencias de control.

  También reúne con su prompt el comando que quedó en otra línea. En `files.csv` (columna `message`) se ve cuántas anotaciones ignoró y cuántos comandos reunió en cada archivo.
- Si un archivo está repetido (mismo contenido), se procesa una sola vez. Si el mismo equipo viene en varias capturas, se evalúa su configuración más reciente y no se repiten registros. `files.csv` dice qué configuración se reemplazó.
- Una captura de solo lectura no debería tener `wr`, `copy`, `reload`, `clear` ni comandos en modo configuración. Si los tiene, `files.csv` los lista con su línea, para que el revisor lo sepa.
- **`show tech-support` (1.6.0).** Se acepta la salida completa de un switch o router Cisco, un archivo por equipo, tal como sale, también si empieza con `sh tech` sin el prompt del equipo (el nombre sale de `show version`, de la configuración o del prompt final). Cada sección (`------------------ show vlan ------------------`) se procesa como un comando del mismo equipo; las secciones sin parser quedan `tech_section` y no son advertencias. Su `show running-config` cuenta como configuración completa.
- Para las verificaciones de «ausencia» (sin NTP, sin syslog remoto, administración sin restricción) se necesita la configuración **completa**: `show running-config` sin filtro `|` y hasta su línea final (`end` o `: end`), o `show configuration commands` en EdgeOS. Desde la 1.8.0 también sirve la configuración **filtrada** por exclusión (`| exclude`, `| except`, `| grep -v`, `| egrep -v`; por ejemplo, el filtro de secretos recomendado), con su línea final: se evalúa como la completa menos lo que quita el filtro. Las verificaciones cuyas líneas quita el filtro quedan «no evaluadas» con el motivo «línea excluida por el filtro de la captura» y `comandos_faltantes.txt` pide el comando operativo que las resuelve si existe (`show ntp associations`). `devices.csv` lista los patrones en `config_filter`. Un filtro `include`, `section` o `begin` deja la configuración parcial.
- Los archivos y carpetas ocultos, los enlaces a otra carpeta y las carpetas que no se dejan abrir no se leen; desde la 1.8.0 salen en `files.csv` como `skipped_unsupported`, con su motivo y código 2. Los temporales de Office (`~$...`) se ignoran.
- El `router.db` de RANCID (`equipo;tipo;estado`) se carga como inventario en `rancid_inventory.csv` y se cruza con los equipos capturados. Así se ven los equipos del inventario sin captura y las capturas que no están en el inventario.
- Si pega comandos sin prompt (por ejemplo, de pfSense: `ifconfig -a`, `pfctl -s rules`), el script los reconoce mientras el archivo no tenga ningún prompt. Si la captura no trae el hostname, el equipo toma el nombre del archivo (por ejemplo, `Captura fw-pf01.txt` → `fw-pf01`), marcado como INFERIDO.
- Sin `--zones` y `--networks`, las interfaces con nombres como `inside`, `IDMZ` o `INET` quedan en dominio `DESCONOCIDO`. Las verificaciones que dependen de dominios (FW-04, FW-06, FW-10, FL-01, RT-03 y la severidad crítica de FW-01/FW-07) no se pueden evaluar bien. Prepare los mapas antes de la corrida definitiva. MG-02 no depende del mapa: también trata como externa una interfaz con IP pública o la que contiene el next-hop de la ruta por defecto.
- El desfase de reloj (MG-11) se mide contra una referencia de hora con zona explícita de la captura, nunca contra la hora de la corrida: la anotación de la herramienta de captura tras `show clock`, un sello ISO 8601 con `Z` u offset en el prefijo de la línea (`[2026-12-04T10:43:03Z] `), en el encabezado del archivo (antes del primer prompt) o en su nombre con la hora UTC (`<equipo>_<AAAAMMDDTHHMM[SS]Z>.txt`, por ejemplo `lab-sw-01_20261204T1043Z.txt`). Un sello sin zona no sirve. `devices.csv` dice en `clock_ref` de dónde salió la referencia (`archivo:línea` o el nombre del archivo). Sin referencia, el desfase queda vacío y MG-11 no evaluada (la marca `*` o `.` de `show clock` se sigue reportando). El sello del encabezado o del nombre del archivo marca el inicio de la captura: el tiempo que pase hasta `show clock` cuenta como desfase, así que conviene capturar `show clock` al inicio o usar la anotación o el sello por línea.

### Si un documento de Word está protegido (Azure RMS / Purview)

El script lo marca como `skipped_protected` y no lo abre. Para incluirlo:

1. Ábralo en Word con la cuenta autorizada, **en este mismo equipo**.
2. Elija Archivo > Guardar como > tipo **Texto sin formato (.txt)**.
3. En la ventana de conversión, elija la codificación **Unicode (UTF-8)**.
4. Guarde el `.txt` en la carpeta de entradas y vuelva a correr el script.

## 3. Correr el script

Ejemplo mínimo (una carpeta de entrada y una de salida nueva):

```powershell
python netcap_parser.py --input C:\capturas --output C:\salida_netcap
```

Ejemplo completo, con mapas de dominios y seudonimización de IP:

```powershell
python netcap_parser.py --input C:\capturas C:\otras\fw01.txt --output C:\salida_netcap --zones zones_map.csv --networks networks_map.csv --pseudonymize
```

| Opción | Para qué sirve |
|---|---|
| `--input RUTA [RUTA ...]` | Archivos o carpetas (se recorren completas). |
| `--output DIR` | Carpeta de salida. Si existe y no está vacía, el script se detiene, salvo con `--overwrite`. |
| `--zones zones_map.csv` | Dominio de cada interfaz o zona: columnas `device,interface_or_zone,domain` (`*` = cualquier equipo). |
| `--networks networks_map.csv` | Dominio de cada red: columnas `cidr,domain` (gana el prefijo más largo). |
| `--pseudonymize` | Reemplaza cada IPv4 por un seudónimo `N<6 hex>.<último octeto>` en `export/`. |
| `--pseudo-key-file ARCHIVO` | Reutiliza la llave de una corrida anterior (`local_only/pseudonym_key.txt`) para obtener los mismos seudónimos. |
| `--no-raw` | No copia `export/raw_sanitized/`. Desde la 1.2.5 se copia **por defecto** el texto ya redactado de **todos** los comandos (con y sin parser). Úselo solo si no quiere enviar la salida cruda: lo que las tablas no guardan no quedará en el paquete. `--include-raw` se acepta por compatibilidad. |
| `--overwrite` | Permite reutilizar una carpeta de salida; solo reemplaza `export/`, `local_only/` y `export.zip`. |
| `--max-file-mb 500` | Tamaño máximo de un archivo de texto o Word (los CSV del FMC se leen en flujo, sin límite). |
| `--org-label TEXTO`, `--project-label TEXTO` | Organización y proyecto en la portada y el pie de `reporte.html` y del libro Excel. |
| `--logo logo.png` | Logo PNG que se incrusta en la portada de `reporte.html` (no se descarga nada). |
| `--diff C:\salida_anterior\export.zip` | Compara con una corrida previa (carpeta `export\`, carpeta de salida o `export.zip`) y produce `cambios.csv`. |
| `--lifecycle ciclo.csv` | Columnas `tipo,valor,fin_venta,fin_soporte,nota` (tipo = `modelo` o `version`). Anota cada equipo con sus fechas; usted provee las fechas. |
| `--stale-days 7`, `--bgp-drops 10`, `--clock-skew 300` | Umbrales: handshake WireGuard antiguo (ST-05), conexiones BGP caídas (ST-07) y desfase de reloj en segundos (MG-11). |

Dominios válidos: `IT`, `OT`, `OT-DMZ`, `MGMT`, `EXTERNAL`. Lo que no se resuelve con los mapas se clasifica por nombre (`fuente=INFERIDO`) o queda como `DESCONOCIDO`.

Códigos de salida:

| Código | Significado |
|---|---|
| `0` | Todo procesado |
| `2` | Terminó con advertencias: archivos omitidos, comandos sin parser, error de parser o bloques truncados |
| `1` | Error fatal: argumentos, permisos o `--output` inválido |
| `3` | El autochequeo encontró un valor secreto en las salidas: se borró `export/` y no hay paquete (ver la sección 5) |

La consola solo muestra conteos y nombres de archivo y termina con la ruta de `export.zip`, su SHA-256 y el recordatorio «Revise export/00_LEEME_REVISION.md antes de enviar».

## 4. Qué produce

```
C:\salida_netcap\
  export\                  <- lo único que se envía, después de aprobarlo
    00_LEEME_REVISION.md   guía y casillas de aprobación para el revisor
    reporte.html           informe imprimible (carta): ábralo en el navegador y use Imprimir > PDF
    netcap_<fecha>.xlsx    libro Excel: portada, resumen, hallazgos, ocurrencias, una hoja por tabla
                           (encabezados en español) y la hoja Diccionario (columna -> clave del CSV)
    comandos_faltantes.txt comandos de solo lectura que conviene capturar la próxima vez (nota en la línea
                           anterior; la configuración de EdgeOS, pfSense y RouterOS se pide en «Exports»)
    manifest.json          versión, huella del programa (fachada y paquete netcap/), SHA-256 de entradas y
                           salidas, conteos y autochequeo
    tables\                CSV (se abren en Excel)
    reports\               resumen, hallazgos, cobertura, segmentación, flujos
    devices\               documentación por equipo
    configs_sanitized\     configuraciones redactadas: la línea N es la línea N de la fuente (+ .meta.json)
    diagrams\              topología, flujos y grafo OSPF (Graphviz, solo si hay datos)
  local_only\              NUNCA se envía: bitácora y, si seudonimizó, el mapa y la llave
  export.zip               el paquete a enviar
  export.zip.sha256        su huella SHA-256
```

Tablas de `export\tables\`:

| Grupo | Tablas |
|---|---|
| Archivos y equipos | `files`, `commands`, `devices`, `units`, `inventory_components`, `rancid_inventory` |
| Interfaces y capa 2 | `interfaces`, `vrfs`, `vlans`, `port_channels`, `arp`, `mac_table`, `span_sessions`, `stp`, `transceivers`, `interface_errors` |
| Ruteo y vecinos | `routes` (columnas `fuente` y `artefacto`), `route_lookups`, `route_summary`, `neighbors`, `ospf_interfaces`, `ospf_border_routers`, `ospf_routers`, `ospf_lsdb_router`, `ospf_lsdb_network`, `ospf_lsdb_summary`, `ospf_lsdb_external`, `bgp_rib`, `bgp_advertised`, `topology_edges` |
| Seguridad | `acl_entries`, `policy_rules`, `nat_rules`, `nat_stats`, `objects`, `vpn_peers` (pares y estado, nunca llaves), `mgmt_plane`, `ntp_associations`, `failover_events`, `pf_state_stats` |
| Tráfico y resultados | `flows` (CSV del FMC), `segmentation_matrix`, `findings` (uno por equipo y verificación), `finding_items` (cada ocurrencia), `checks_coverage`, `redactions`, `cambios` (con `--diff`) |

Las tablas que vienen de una captura traen la columna `source_ref` (archivo y línea de origen). Las tablas vacías se escriben igual, solo con encabezados, y ningún campo lleva saltos de línea. En `commands.csv`:

- La columna `validated` indica si el parser se probó contra una muestra real (`si`) o solo contra la documentación del fabricante (`no`). Revise con más cuidado lo que venga de parsers con `validated=no`.
- `status` distingue estos casos:
  - `parsed`, `empty`, `truncated`: con parser (procesado, sin salida o cortado al final del archivo);
  - `unparsed`: sin parser (advertencia: la corrida termina con código 2 y el comando se lista en `cobertura.md`);
  - `control`: control de sesión (`terminal length 0`, `exit`, saltos `telnet`/`ssh`, lo tecleado en modo
    configuración) y, desde la 1.6.0, el contenedor `show tech-support`;
  - `tech_section` (1.6.0): sección de un `show tech-support` sin parser. No es advertencia; su salida solo va a
    `raw_sanitized/` si el comando está en la lista de permitidos (`TECH_RAW_SAFE_RES`);
  - `error_en_fuente`: el equipo respondió con error; la sintaxis correcta está en `comandos_faltantes.txt`;
  - `error_parser`: falló el script;
  - `vacio_esperado`: por ejemplo, `received-routes` sin soft-reconfiguration.

En `findings` (hoja Hallazgos) hay un renglón por equipo y verificación; si tiene varias ocurrencias, la descripción termina en «Detalle en Ocurrencias». **Ocurrencias** es la hoja del libro que corresponde a `finding_items.csv`. La confianza «no concluyente» marca un resultado que la fuente no permite cerrar, por ejemplo una ACL estándar sin referencia en un export RANCID que no trae líneas `snmp-server community`.

`comandos_faltantes.txt` solo trae comandos de lectura. Nunca pide `show running-config` sin el filtro de secretos, ni `show configuration`, `show tech-support` u otros comandos que muestren secretos; los que el script descarta quedan en `local_only\run.log`. Cada comando lleva su nota en la línea anterior, así que puede pegar el bloque de un equipo tal cual en la consola.

La lista completa de columnas y del catálogo de verificaciones está en `ESPECIFICACION_v1.2.5.md`.

## 5. Qué revisar antes de enviar

1. Abra `export\00_LEEME_REVISION.md`: explica cada archivo y trae las casillas de aprobación.
2. Abra el libro Excel (o los CSV de `export\tables\`) y busque `password`, `secret`, `key`, `community`, `$1$`, `$9$`, `BEGIN`. Solo deben aparecer seguidos de `<REDACTED:...>`.
3. Revise la hoja Redacciones (`redactions.csv`): lista cada valor quitado (archivo, línea, equipo, tipo y clasificación), nunca el valor. `referencia_archivo` y `valor_fijo` no son secretos y quedan sin redactar a propósito.
4. Revise el hallazgo **SEC-01**: indica qué tipos de secreto venían en claro en las capturas. Conviene corregir el filtro del repositorio de configuraciones (por ejemplo, RANCID) y rotar esas credenciales.
5. Revise `export\reports\resumen.md`: archivos omitidos y qué hacer para recuperarlos.
6. Si no quiere enviar IP reales, vuelva a correr con `--pseudonymize`. La carpeta `local_only\` **no se envía**.
7. Envíe `export.zip` junto con el valor de `export.zip.sha256`.

**Autochequeo por valor.** Al final de cada corrida, el script busca cada valor que redactó, y cada valor con aspecto de secreto que vio en las capturas, en **todo** lo que escribió: CSV, Markdown, JSON, el interior del libro Excel, el HTML y `local_only\`. Si encuentra alguno:

- borra `export/`;
- no genera el paquete;
- termina con código `3`;
- muestra solo el archivo, la línea, el tipo y la longitud del valor.

Desde la 1.2.4 se decide por posición: si el valor aparece en la misma línea donde estaba en la captura (en `configs_sanitized` o `raw_sanitized`), es una fuga aunque el mismo texto aparezca en otra parte. Un valor redactado que reaparece fuera de su lugar (una contraseña reusada en una descripción, un `| include <valor>`) se redacta también ahí antes de escribir. Solo se informa como «ambiguo», sin detener la corrida, un valor con forma de palabra común (`public`, `cisco`, `1234`) o uno que aparece en otra línea como texto común. Si un candidato con forma de palabra común queda en una posición donde podría ser un secreto, la corrida termina con código 2 y `local_only\run.log` dice el archivo y la línea: revíselo antes de enviar.

**Comandos tecleados durante la captura.** Lo que se tecleó en modo configuración (`equipo(config)#...`) se publica solo con su verbo (`snmp-server <comando de configuración omitido>`): IOS acepta abreviaturas y argumentos posicionales, y el resto del comando puede llevar un secreto. Los avisos de `files.csv` traen el número de comandos y sus líneas, no su texto.

**Salida cruda (`raw_sanitized/`).** Desde la 1.2.5 el paquete trae, ya redactada, la salida de cada comando, también de los que tienen parser, porque las tablas no guardan todas las columnas: `raw_sanitized/<equipo>/<archivo>_<línea>.txt`, con una primera línea que dice equipo, archivo, líneas y comando. La configuración va a `configs_sanitized/` y no se repite. Quedan fuera, con el encabezado y el motivo, los comandos que muestran secretos sin una palabra clave que permita redactarlos: `show snmp ...`, `show tech`, `show key chain`, `show crypto isakmp key`, `show standby` (salvo `brief`), `/ppp secret`, scripts, `wg showconf` y similares. Si junto a `password`, `secret`, `key`, `community`, `clave` o `contraseña` queda un valor que ninguna regla redactó, en la salida cruda aparece como `<REDACTED:candidato>`. Desde la 1.6.0, de un `show tech-support` se publica la salida de cada sección con parser (con las mismas reglas) y, de las secciones sin parser, solo las de una lista corta (`show interfaces switchport`, `show vtp status`, `show env all`, `show power inline`, `show sdm prefer`, `show spanning-tree summary`, `show version running`…); las demás dejan el encabezado y el motivo `sección de show tech-support sin parser`.

**Qué no se envía.** Los secretos; los bloques de la lista anterior; el texto antes del primer prompt (banner, inicio de sesión) y los archivos sin prompts, que `files.csv` informa (desde la 1.8.0, con aviso y código 2 si el texto es la salida de un equipo); y las imágenes de Word. Los certificados se envían completos (son públicos); las llaves privadas no. Si necesita alguno de estos datos, capture el comando correspondiente con el prompt del equipo.

**Seudonimización: lo que no se reemplaza.** `--pseudonymize` deja sin seudónimo, a propósito, `127.0.0.1`, `0.0.0.0` y toda dirección con forma de máscara o de wildcard contigua (`255.255.255.0`, `255.255.255.255`, `0.0.0.255`), porque en las configuraciones son máscaras, no equipos. Una dirección real con esa forma (por ejemplo, `192.0.0.0`) también queda sin seudónimo. Todas las demás IPv4 de la entrada se reemplazan.

## 6. Autoprueba

Para comprobar que el script funciona en su equipo (necesita la carpeta `samples\` incluida):

```powershell
python netcap_parser.py --selftest --samples samples
```

Debe terminar con `Resultado: ... 0 FAIL`. Las pruebas de desarrollo (incluidas las de `fixtures_v12\`) se corren con:

```powershell
python -m unittest test_netcap_parser.py
```
