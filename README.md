# ConfigParser

Producto que el cliente ejecuta en **su** equipo, con una sola instrucción y sin banderas, para convertir las salidas
de comandos de sus equipos de red y seguridad y el PDF de la Access Control Policy del FMC en un solo paquete
revisable (`export.zip`), sin secretos, con un inventario de IP y, por defecto, con las direcciones IP reales (con
`seudonimizar = si` en `config/opciones.ini`, todas las IPv4 del paquete van seudonimizadas).

```
python procesar.py
```

Antes, en el equipo nuevo: `comprobar.cmd` / `sh comprobar.sh` (`python comprobar.py`) verifica la copia, la escritura y el espacio y procesa una captura sintética; «LISTO» = puede procesar (1.6.0, D44).

La guía del cliente es [`LEEME.txt`](LEEME.txt). El diseño (contrato) está en [`docs/ARQUITECTURA.md`](docs/ARQUITECTURA.md). Un resumen para agentes de IA (qué hace la herramienta y cómo está construida) está en [`docs/CONTEXTO_IA.md`](docs/CONTEXTO_IA.md).

## Motores

| Motor | Archivo | Versión | Qué hace |
|---|---|---|---|
| Netcap | `motor/netcap_parser.py` (fachada) y `motor/netcap/` | 1.8.0 | Capturas de texto, Word, RTF, CSV de eventos del FMC y RANCID → redacción de secretos, tablas, hallazgos, Excel, HTML, `export.zip`, autochequeo de secretos; desde la 1.4.0 evalúa también las políticas del PDF de la ACP; desde la 1.5.0, inventario de IP; desde la 1.6.0, `show tech-support` por secciones; desde la 1.8.0, configuración filtrada, referencia de hora de la captura y LSDB de OSPF sin duplicados |
| ACP | `motor/fmc_acp.py` | 1.2.0 | PDF "Access Control Policy Report" del FMC → Excel de reglas, objetos, Variable Sets y configuración, con validación |

`motor/orquestador.py` arma la corrida sin banderas y `motor/manejador_acp.py` conecta los PDF con el punto de
extensión de Netcap: el Excel de cada ACP va en `export/acp/`, cubierto por la seudonimización, el autochequeo de
secretos, el manifiesto y `export.zip`.

Desde ConfigParser 1.1.0 (diseño: `docs/ARQUITECTURA.md` §13) las reglas del PDF también se evalúan:
`motor/acp_politica.py` convierte el reporte analizado en una política normalizada (zonas, redes y puertos
resueltos; lo no resuelto nunca es "any") y Netcap evalúa cada política una vez, en un equipo virtual
`acp-<política>` (plataforma `cisco_fmc_acp`), con FW-01, FW-03, FW-04, FW-05, FW-06, FW-09 y FW-10, FL-03 en los
equipos destino y la verificación nueva FL-05 (regla sin conexiones en los eventos exportados del FMC). Solo se
evalúa la versión más reciente de cada política y, si la CLI del FTD trae la misma política, gana la CLI. Las
reglas marcadas "(disable)" en su nombre se informan como hallazgos informativos.

Desde ConfigParser 1.2.0 (diseño: `docs/ARQUITECTURA.md` §14) el paquete lleva las IP reales por defecto (D20,
reemplaza D5; la consola, `00_LEEME_REVISION.md` y `reporte.html` lo avisan) y Netcap agrega la tabla
`inventario_ip` (hoja "Inventario IP" del Excel): cada IPv4 de las demás tablas (interfaces, gestión, ARP, vecinos,
rutas, VPN, NTP, plano de gestión, NAT, objetos —también los de la ACP— y flujos), una fila por dirección, equipo,
rol y contexto, con su red conectada y su dominio. No agrega parsers: solo lee las tablas ya construidas.

Desde ConfigParser 1.3.0 (diseño: `docs/ARQUITECTURA.md` §15) Netcap 1.6.0 acepta la salida completa de
`show tech-support` de Cisco (un archivo por equipo, tal como sale): cada encabezado de sección
(`------------------ show interfaces status ------------------`) se procesa como un comando del mismo equipo con los
parsers que ya existen (D22). Las secciones sin parser quedan en `commands.csv` con el estado `tech_section` (no es
advertencia) y su salida solo se copia a `raw_sanitized/` si el comando está en una lista corta de permitidos (D23).
Se acepta también la captura que empieza con `sh tech` sin prompt (D24): el nombre del equipo sale de
`show version`, de la configuración o del prompt final. La consola muestra, debajo de cada archivo omitido, el
motivo en texto fijo (D25).

Desde ConfigParser 1.4.0 (diseño: `docs/ARQUITECTURA.md` §16) el código de Netcap vive en el paquete `motor/netcap/`
(51 módulos ordenados por capas) y `motor/netcap_parser.py` es la fachada que lo carga y reexporta; el
comportamiento no cambia.

Desde ConfigParser 1.5.0 (diseño: `docs/ARQUITECTURA.md` §17), con Netcap 1.8.0:

- **Configuración filtrada (D26).** Un `show running-config` con un filtro que solo quita líneas (`| exclude`,
  `| except`, `| grep -v`; por ejemplo, el filtro de secretos recomendado) se evalúa como la configuración completa
  menos lo que quita el filtro: las verificaciones cuyas líneas no quita se evalúan y las demás quedan «no
  evaluadas» con el motivo «línea excluida por el filtro de la captura». `devices.config_filter` lista los patrones.
- **Referencia de hora (D27, cambio de comportamiento).** El desfase del reloj (MG-11, `clock_offset_s`) se mide
  contra una hora UTC que trae la captura, nunca contra la hora de la corrida: la anotación tras `show clock`, un
  sello ISO 8601 con `Z` u offset en el prefijo de la línea o en el encabezado del archivo, o el nombre del archivo
  `<equipo>_<AAAAMMDDTHHMM[SS]Z>.txt` (hora UTC). Sin referencia, el desfase queda vacío. `devices.clock_ref` dice
  de dónde salió.
- **CSV (D28, cambio de comportamiento).** Un `.csv` que no es un export de eventos de conexión del FMC se omite sin
  leerlo como texto; una captura con prompts debe ir como `.txt`.
- **LSDB de OSPF (D29).** Si varios equipos reportan la misma LSDB, cada LSA cuenta una vez; aristas `via = lsdb` en
  `topology_edges` y un `diagrams/ospf_area_<área>.dot` por área.
- **Comandos abreviados (D30).** `sh ip int b`, `sh span`, `sh ip os data ro` y demás abreviaturas válidas reciben
  el mismo parser que el comando completo; el verbo pide al menos dos letras (`sh`, no `s`).

## Estructura

```
procesar.py            punto de entrada (valida Python >= 3.8 y llama al orquestador)
motor/                 orquestador, manejador ACP, conversión ACP -> política (acp_politica.py) y los dos motores
motor/netcap/          paquete de Netcap (51 módulos por capas); motor/netcap_parser.py es su fachada
entrada/               el cliente deja aquí sus archivos (vacía en el repositorio)
config/                ajustes opcionales (ver config/LEEME.txt); solo se versionan opciones.ini y los ejemplos
salida/                una carpeta <AAAAMMDD_HHMMSS> por corrida y la llave de seudónimos (ignorada por git)
docs/                  arquitectura, cifrado, guía de campo y constancia; heredada de cada motor (netcap, acp)
tests/                 pruebas (netcap/, acp/, test_orquestador.py, test_inventario_ip.py, test_entrega.py, test_ci.py)
tools/armar_entrega.py arma dist/ConfigParser_v<versión>.zip y SHA256SUMS.txt
tools/armar_kit.py     arma el kit de campo (entrega + Python embebibles de tools/terceros.json); no se publica
tools/ci_local.py      comprobación local y de CI (suite, selftest, entrega reproducible, corrida desde la entrega)
.github/workflows/     flujo de CI (ci.yml): tools/ci_local.py en Linux y Windows con Python 3.8 y el actual; kit
```

## Requisitos

- Producto: Python 3.8 o posterior, **solo biblioteca estándar**. Sin red, sin procesos externos, sin imports
  dinámicos (ver garantías en `docs/ARQUITECTURA.md` §3).
- Pruebas: solo biblioteca estándar. `tests/acp/verificacion/` (verificadores independientes del motor ACP) usa
  pdfplumber y openpyxl; no forma parte de la suite.
- Regenerar los fixtures ACP sintéticos: `htmldoc` (`python tests/acp/fixture/generar_fixture.py` y
  `python tests/acp/fixture/generar_fixture_v2.py`).

## Pruebas

Desde la raíz del repositorio:

```
python -m unittest discover -s tests -t .
python motor/netcap_parser.py --selftest --samples tests/netcap/samples
```

- `tests/netcap/`: pruebas y autochequeo de Netcap (muestras y fixtures sintéticos de laboratorio).
- `tests/acp/`: motor ACP 1.2.0 y manejador, sobre PDF sintéticos generados con htmldoc (`tests/acp/fixture/`);
  `test_acp_politica.py` (conversión) y `test_fase2.py` (fixture v2: resultados esperados por verificación, versión
  más reciente, la CLI gana, "(disable)", FL-05, seudonimización y autochequeo).
- `tests/test_orquestador.py`: flujo completo (entrada, config, salida, IP reales por defecto y avisos, llave
  persistente con `seudonimizar = si`, códigos de salida, Ctrl+C, paquete único y autochequeo sobre `export/acp/`).
- `tests/test_inventario_ip.py`: tabla `inventario_ip` (extracción y exclusiones, resultados esperados sobre las
  muestras, una captura IOS sintética y el fixture v2 de la ACP).
- `tests/netcap/test_show_tech.py`: `show tech-support` por secciones sobre los fixtures sintéticos de
  `tests/netcap/fixtures_v130/` (IOS 12.2 sin prompt, IOS-XE 16.12 con prompt, `SH TECH` sin prompt final y dos
  negativos), con resultados esperados por muestra, y un show tech de ~70,000 líneas.
- `tests/netcap/test_estructura.py`: estructura del paquete `motor/netcap/` (las dos ramas de la fachada, alias
  `_m_<módulo>`, regla de capas, ningún parche sobre la fachada y las dos formas de carga con los mismos nombres).
- `tests/netcap/test_v150.py`: configuración filtrada (D26), referencia de hora (D27) y CSV no reconocido (D28);
  `tests/netcap/test_lsdb_ospf.py`: LSDB de OSPF (D29); `tests/netcap/test_abreviaturas.py`: comandos abreviados
  y coherencia del registro (D30).

## Comprobación local y CI

```
python tools/ci_local.py
```

Es el único guion de comprobación y usa el mismo intérprete para todo: (1) la suite, (2) el selftest, (3) arma la
entrega dos veces en carpetas temporales y exige zips idénticos, (4) la extrae en una ruta con espacios y acentos,
copia las muestras a `entrada/` y corre `procesar.py` (código 0 o 2 y `export.zip` con su `.sha256`); también corre
`comprobar.py` (D44) y una corrida con un destinatario age generado en el momento (D45: `export.zip.age` que empieza
con `age-encryption.org/v1`, con su `.sha256`). Imprime
«paso: OK/FALLA» por paso y devuelve 0 solo si todos pasan. El flujo `.github/workflows/ci.yml` lo corre en cada
`push` y `pull_request` (Ubuntu y Windows, Python 3.8 y el actual), sin secretos ni artefactos.

## Códigos de salida

| Código | Significado |
|---|---|
| 0 | Todo procesado |
| 2 | Terminó con advertencias (archivos omitidos, comandos sin parser, ACP con validación ERROR, etc.; las secciones `tech_section` de un show tech no cuentan) |
| 1 | Error: Python viejo, `entrada/` vacía, configuración inválida, error interno o interrupción |
| 3 | El autochequeo encontró un secreto: no hay paquete |
| 4 | Con `config/age_destinatarios.txt`: no se pudo cifrar o verificar `export.zip.age`; `export.zip` queda en claro y no hay `.age` (desde la 1.6.0, D45) |

## Entrega

```
python tools/armar_entrega.py
```

Genera `dist/ConfigParser_v<versión>.zip` (solo `procesar.py`, `motor/*.py`, `motor/netcap/**/*.py`, `entrada/`,
`config/` con LEEME, `opciones.ini` y ejemplos, `LEEME.txt`, `COMANDOS_CAPTURA.txt`, `GUIA_CAMPO.txt`,
`CONSTANCIA_CIFRADO.txt` y `SHA256SUMS.txt`) y `dist/SHA256SUMS.txt`. El zip es reproducible: dos ejecuciones sobre
el mismo árbol dan el mismo archivo.

## Kit de campo

```
python tools/armar_kit.py --python python-3.15.2-embed-amd64.zip --python38 python-3.8.10-embed-amd64.zip
```

El kit (D48) es lo que el consultor lleva al equipo del cliente para correr sin instalar nada: la entrega más los
Python embebibles de Windows en `python/` (3.15.2) y `python38/` (3.8.10, para Windows anteriores a 10), sus
licencias en `LICENCIAS/` y un único `SHA256SUMS.txt` de todo el kit, que la verificación previa comprueba. Deja
`dist/ConfigParser_kit_v<versión>.zip` y su `.sha256`; es reproducible con un mismo intérprete.

- `tools/armar_kit.py` no descarga nada: los zip se bajan a mano de las URL oficiales que da `tools/terceros.json`
  (nombre, versión, URL, SHA-256, licencia y carpeta) y se rechaza cualquier zip cuya huella no esté ahí, o con
  miembros de ruta absoluta o con `..`.
- En la entrega (y por tanto en el kit) van `COMANDOS_CAPTURA.txt` (los comandos de solo lectura por plataforma,
  generados del catálogo del producto), `GUIA_CAMPO.txt` (`docs/GUIA_CAMPO.md`) y `CONSTANCIA_CIFRADO.txt`
  (`docs/CONSTANCIA_CIFRADO.txt`, para imprimir y firmar con el cliente).
- El kit no lleva `tests/`, `tools/`, `docs/` ni `config/age_destinatarios.txt`: las llaves públicas se agregan al
  `config/` del kit extraído (ver `docs/CIFRADO.md` y `docs/GUIA_CAMPO.md`).
- **El kit no se publica** (ni en el repositorio ni como versión): lo arma quien prepara la visita. El flujo de CI lo
  arma y lo prueba en Windows (trabajo `kit`) sin guardarlo.

## Limitaciones conocidas

- **Truncado en el Excel de la ACP:** el aviso de celdas que superan el límite de Excel (32,767 caracteres) se mide
  antes de seudonimizar y redactar; si eso alarga una celda que estaba justo en el límite, se trunca sin figurar en
  la hoja Validación (la celda sí muestra la marca `[... TEXTO TRUNCADO ...]`).
- **PDF sin tope de descompresión:** el lector PDF no limita lo que descomprime (`zlib`); un PDF malicioso (zip
  bomb) podría agotar la memoria. `--max-file-mb` (500 MB) solo limita el tamaño del archivo.
- **Ctrl+C después de escrito el paquete:** si la interrupción llega tras verificar y escribir `export.zip` (al
  copiar la llave o imprimir el resumen), la corrida sale con código 1 aunque el paquete está completo y verificado.
- **Políticas del PDF:** el reporte no indica si una regla está habilitada (ver "(disable)" en `LEEME.txt`); FL-05
  depende de que el CSV de eventos cubra a todos los destinos y un periodo representativo; un objeto de sistema del
  FMC que no figura en "Referenced Objects" (p. ej. `any-ipv4`) queda sin resolver, así que una regla con él (sin
  `any` en el mismo campo) no se marca como any-any (FW-01).
- **Inventario de IP:** solo contiene lo que ya está en las tablas. Las IP que Netcap no guarda en una tabla (p. ej.
  un `standby 1 ip` de IOS sin `show standby brief`, o una IP en una descripción) no aparecen; un objeto de grupo
  nombrado exactamente como una IP se toma como esa IP.
- **`show tech-support`:** solo Cisco. Las secciones sin parser no aportan datos y, fuera de la lista de
  permitidos, su salida no se publica (cada una deja en `raw_sanitized/` un archivo con el encabezado y el motivo).
  Si el prompt final de una captura sin prompt inicial no coincide con el nombre de `show version`, ese prompt queda
  como salida de la última sección.
- **Desfase de reloj:** `clock_offset_s` y MG-11 se miden contra una referencia con zona explícita de la captura
  (anotación tras `show clock`, sello ISO 8601 en el prefijo de su línea, en el encabezado o en el nombre del archivo),
  nunca contra la hora de la corrida; sin referencia, el desfase queda vacío. El sello del encabezado o del nombre del archivo marca el inicio de la captura: el tiempo que pase hasta `show clock` cuenta como desfase, así que conviene capturar `show clock` al inicio o usar la anotación o el sello por línea.

## Repositorio público

Este repositorio es público: no contiene datos de clientes, nombres de clientes, PDF reales ni capturas reales. Las
muestras de Netcap y el fixture ACP son sintéticos (nombres `lab-*`, `example.com`, IPs de documentación o privadas).
`.gitignore` impide subir `entrada/`, `salida/`, `dist/` y la configuración real de `config/`.

Historial: [`CHANGELOG.md`](CHANGELOG.md).
