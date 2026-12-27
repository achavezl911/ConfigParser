# ConfigParser: contexto completo para un agente de IA

> Documento de contexto para que un agente de IA entienda **para qué sirve** ConfigParser y **cómo está
> construido**, antes de usarlo, analizar su salida o modificar su código. Estado al 28 de diciembre de 2026:
> versión **1.8.0** (Netcap 1.10.0, ACP 1.2.1), que se entrega como kit completo, se instala desde cero y reemplaza a la
> 1.6.0 del cliente: la 1.6.1 y la 1.7.0 no se entregaron. Solo Windows. Lo construido en la 1.8.0 está en
> `ARQUITECTURA.md` §21; lo de la 1.6.1, en §20 y sus decisiones en §19.
> Repositorio: `github.com/achavezl911/ConfigParser` (**público**). El diseño formal (contrato y decisiones) está en
> [`ARQUITECTURA.md`](ARQUITECTURA.md); este documento lo resume y lo conecta con el código.

---

## 1. Resumen en cinco líneas

1. ConfigParser es una herramienta de Python (solo biblioteca estándar, Python ≥ 3.8) que una consultora de
   ciberseguridad entrega a sus clientes.
2. Se ejecuta **en el equipo del cliente** (desde la 1.6.0, normalmente el consultor con el kit de campo) con una
   sola instrucción sin banderas: `process.cmd` o `python process.py` (solo Windows desde la 1.8.0); antes,
   `check` dice si ese equipo puede procesar, y `diagnose.cmd` junta lo necesario para entender una falla.
3. Procesa salidas de comandos de solo lectura de equipos de red y seguridad, los eventos de conexión del Cisco
   FMC (CSV) y el reporte PDF "Access Control Policy Report" del FMC.
4. Produce un paquete (`export.zip`) **sin secretos**, con inventario normalizado, un **inventario de IP**, 53
   verificaciones de seguridad con evidencia rastreable, un libro Excel, un informe HTML y la política del firewall
   convertida a Excel.
5. El cliente revisa el paquete; desde la 1.6.0 sale cifrado (`export.zip.age`, formato age, llave pública) si
   `config/` trae los destinatarios. La herramienta nunca usa la red. Desde la 1.6.1 todo lo visible está en inglés
   (también los nombres de archivos y carpetas) y cada error lleva un código de motivo dictable (`PRE-02`).

---

## 2. Problema que resuelve

Para evaluar la red de un cliente (segmentación IT/OT, reglas de firewall, plano de gestión, enrutamiento,
estado) y armar su inventario de direccionamiento, la consultora necesita su configuración y estado. Hay tres
obstáculos:

- **Confidencialidad.** El cliente no quiere entregar contraseñas, llaves ni comunidades SNMP. Su área de
  seguridad debe poder aprobar exactamente lo que sale.
- **Heterogeneidad.** Las capturas llegan en texto, Word o RTF, con basura de terminal, comandos abreviados y
  varias plataformas (Cisco IOS/ASA/FTD, MikroTik, EdgeOS, pfSense, Hirschmann…). La política del FTD a veces
  solo existe como PDF exportado del FMC.
- **Costo del análisis manual.** Revisar cientos de reglas y configuraciones a mano es lento y difícil de
  rastrear.

ConfigParser corre del lado del cliente, quita los secretos **antes** de que salgan, normaliza todo en tablas y
ejecuta un catálogo fijo de verificaciones. Cada hallazgo y cada fila del inventario citan `archivo:línea` (o
`archivo.pdf:p.N`) como evidencia.

---

## 3. Actores y flujo de uso

| Actor | Qué hace |
|---|---|
| Consultora | Pide al cliente los comandos de solo lectura (`CAPTURE_COMMANDS.txt`); prepara `config/` (mapas de dominios, equipos esperados, llaves públicas del cifrado); entrega `ConfigParser_vX.Y.Z.zip` o arma el kit de campo (entrega + Python embebible) |
| Operador (consultor en sitio o cliente) | Copia la carpeta a una ruta local corta (menos de ~190 caracteres) que no se sincronice con la nube (no Escritorio ni Documentos de OneDrive o similar), corre `check` («READY: this computer can process.» y «Encryption: export.zip.age (…)»; con «Encryption: no» se detiene), copia las capturas en `input\`, corre `process`, lee el cierre de sitio, recaptura lo que falte y vuelve a correr (guía: `docs/GUIA_CAMPO.md`). Si algo falla, dicta el código de motivo y corre `diagnose.cmd` (manda `diagnostic.zip.age`, nunca `local_only\`) |
| Consultora (versiones posteriores) | Arma un parche con `tools/armar_parche.py`; el operador corre `APPLY_PATCH.cmd`, que solo cambia el programa, ofrece `REPAIR` para una copia que no coincide del todo y deja `CONTINUE.cmd`/`REVERT.cmd` en `patch_history\` (D66–D76) |
| Área de seguridad del cliente | Revisa `export\` con la guía `00_README_REVIEW.md` y aprueba. Desde la 1.2.0 la guía y la portada del HTML avisan que el paquete lleva las IP reales |
| Cliente / consultor | Sin cifrado, el cliente envía `export.zip` y su `.sha256` por su canal; con cifrado se lleva solo `export.zip.age` y sus dos huellas, y `ENCRYPTION_RECORD.txt` firmada (qué llaves, ensayo, SHA-256) |
| Consultora | Verifica la huella, analiza hallazgos, tablas e inventario de IP, y pide lo que falte (`missing_commands.txt`) |

La herramienta **no se conecta** a equipos, no usa red ni DNS, no envía nada y no modifica las entradas.

---

## 4. Entradas soportadas (`input\`, con subcarpetas)

| Tipo | Detalle |
|---|---|
| Texto (`.txt`, `.log`, `.cfg`, sin extensión…) | Salidas de comandos con su prompt (`equipo#show version`). Tolera basura de terminal: ANSI, `--More--`, retrocesos, anotaciones de herramientas, mensajes de consola intercalados (`%XXX-n-YYY:`), saltos telnet/ssh. Reconoce comandos abreviados con una sola regla en todo el registro (`sh ip int b`, `sh ip os data ro`; el verbo pide dos letras, D30). La configuración capturada con un filtro de solo exclusión (`| exclude`, `| except`, `| grep -v`) se evalúa como completa menos lo que quita el filtro (D26) |
| `show tech-support` de Cisco (desde la 1.3.0) | La salida completa, un archivo por equipo, tal como sale. Cada sección (`------ show interfaces status ------`) se procesa como un comando del mismo equipo. Se acepta también la captura que empieza con `sh tech` sin prompt (D24); el nombre del equipo sale de `show version`, de la configuración o del prompt final |
| Word `.docx` | Párrafos, tablas y cuadros de texto. Las imágenes se cuentan pero no se procesan. Los documentos protegidos (RMS/Purview) se omiten con instrucciones; desde la 1.6.0 uno dañado queda `skipped_corrupted` con instrucción (D41) |
| RTF (también `.doc` guardado como RTF) | Exportes de MobaXterm, SecureCRT o Word. Cortado o con más de 1000 grupos anidados: `skipped_corrupted` (D41) |
| CSV del FMC | Eventos de conexión (Analysis > Connections > Events); se lee en flujo, sin límite de tamaño. Cualquier otro `.csv` se omite sin leerlo como texto, con un mensaje fijo (D28, 1.5.0) |
| PDF del FMC | Solo "Access Control Policy Report". Cualquier otro PDF (NAT Policy Report, documentos ajenos) se rechaza con un mensaje fijo que no cita su contenido |
| RANCID | Respaldos de configuración y `router.db` (inventario) |

**Plataformas validadas con muestras:** Cisco IOS/IOS-XE, ASA, Firepower/FTD, Ubiquiti EdgeOS/VyOS, MikroTik
RouterOS, pfSense y Hirschmann HiOS. **Básicas (sin validar con salida real):** NX-OS, Dell OS9/OS10, Catalyst
9800/AireOS y Cisco ISE.

Cada equipo se reconoce por su prompt y cada comando por su firma. Varias capturas del mismo equipo se unen; si hay
dos configuraciones completas o filtradas, se evalúa la más reciente.
Los archivos idénticos (mismo SHA-256) se procesan una sola vez.

**Referencia de hora (D27, 1.5.0).** El desfase del reloj (MG-11) se mide contra una hora UTC con zona explícita
que trae la captura, en este orden: anotación tras `show clock`, sello ISO 8601 en el prefijo de la línea
(`[2026-12-04T10:43:03Z] `), sello en el encabezado del archivo o nombre del archivo con hora UTC
(`<equipo>_<AAAAMMDDTHHMM[SS]Z>.<ext>`). Nunca la hora de la corrida.

---

## 5. Salidas

Cada corrida crea `output\<AAAAMMDD_HHMMSS>\` (nunca reutiliza una carpeta):

```
output\<fecha_hora>\
  export\                    <- lo único que se envía (dentro de export.zip)
    00_README_REVIEW.md      guía y casillas de aprobación para el revisor del cliente (con el aviso de IP)
    report.html              informe imprimible (carta); la portada lleva el aviso de IP reales o seudonimizadas
    netcap_<fecha>.xlsx      Cover, Summary, Findings, Occurrences, una hoja por tabla (incluida
                             "IP inventory"), Data dictionary
    acp\<pdf>.xlsx           un Excel por cada PDF de ACP (Summary, ACP rules, Rules (detail), Objects,
                             Group members, Variable Sets, Configuration, Validation)
    tables\*.csv             49 tablas normalizadas, entre ellas ip_inventory.csv
    reports\*.md             summary, findings, coverage, segmentation, flows
    devices\*.md             ficha por equipo (incluye los equipos virtuales acp-<política>)
    configs_sanitized\       configuración redactada; la línea N es la línea N de la fuente (+ .meta.json)
    raw_sanitized\           salida redactada de cada comando (de una sección de show tech sin parser, solo el
                             motivo, salvo la lista de permitidos)
    diagrams\*.dot           topología, flujos y OSPF (Graphviz; desde la 1.5.0, un ospf_area_<área>.dot por
                             área)
    missing_commands.txt     comandos de solo lectura que conviene pedir
    manifest.json            versiones, SHA-256 de entradas, salidas y archivos del producto, autochequeo,
                             ip_addresses: real | pseudonymized (1.6.1)
  export.zip, export.zip.sha256
  export.zip.age, .sha256    1.6.0 (D45): solo con config\age_recipients.txt; lo único que se lleva (con
                             export.zip.sha256); export\ y export.zip quedan en claro en el equipo
  local_only\                bitácora, console.txt (1.6.0: lo impreso) y, solo con seudonimización, mapa de
                             seudónimos: NUNCA se envía
output\pseudonym_key.txt     llave de seudónimos (solo si se activa la seudonimización): NUNCA se envía
output\check_<fh>\           1.6.0 (D44): corrida de check sobre una captura sintética (synthetic_input\,
                             result\); se puede borrar
output\last_error.txt        1.6.1 (D77b): código de motivo, versión, fecha y referencia del último error previo
                             a la carpeta de la corrida
output\IN_USE.txt            1.6.1: marca de corrida en curso (PRE-08); se borra al terminar
output\diagnose_<fh>\        1.6.1 (D80): diagnostic.txt y diagnostic.zip.age (o zip en claro con aviso);
                             local_only\file_map.txt con los nombres de input\ (no se envía)
```

**1.6.1:** todo el contenido está en inglés (consola, `files.csv`, `run.log`, reportes, Excel, HTML,
`00_README_REVIEW.md`, manifiesto), también los nombres de archivos y carpetas (`ARQUITECTURA.md` §20.9; un nombre
de la 1.6.0 se detiene con `CFG-11`). El libro de Netcap tiene las hojas Cover, Summary, Findings, Occurrences, Coverage, Missing commands, una
por tabla (entre ellas "IP inventory") y Data dictionary; el de la ACP, Summary, ACP rules, Rules (detail), Objects, Group members, Variable Sets,
Configuration y Validation. Los encabezados de los CSV son los nombres internos de las columnas, también en inglés: 28 de ellos, en 13 de
las 48 tablas, cambiaron de nombre en la 1.6.1 (tabla de nombres viejos y nuevos en `CHANGELOG.md`). El Excel y el HTML
muestran su etiqueta (`COLUMN_LABELS`). `local_only\` lleva además la traza técnica `trace.txt` (D77, siempre; pila
normalizada, nunca mensajes ni valores). Un error interno muestra una referencia `módulo:línea@versión` para dictar.

Desde la 1.6.0 un nombre de `export/` que sale de la entrada y pasa de 120 caracteres queda
`<primeros 30>~<8 hex>~<últimos 80>` (D39), y una salida derivada que no se pudo escribir figura en
`manifest.json` (`outputs_not_written`), en `files.csv` y en `00_README_REVIEW.md` (D40).

**Cómo se lee:** verificar la huella → Summary → Findings (una fila por equipo y verificación, con severidad y
confianza) → Occurrences (cada caso con su evidencia) → tablas → `ip_inventory.csv` / hoja "IP inventory" →
`checks_coverage.csv` (qué no se pudo evaluar y por qué) → `missing_commands.txt`.

- **Severidades:** `critical`, `high`, `medium`, `low`, `informational` (en español hasta la 1.6.0; `--diff` contra
  una exportación de la 1.6.0 traduce los valores viejos al leer).
- **Confianza:** `confirmed by config`, `confirmed by output`, `inferred`, `inconclusive`.

---

## 6. Arquitectura

### 6.1 Estructura del repositorio

```
ConfigParser/
├── process.py               punto de entrada: valida Python ≥ 3.8 y llama al orquestador
├── process.cmd, .sh         1.6.0 (D43): lanzadores (Windows ASCII + CRLF; los .sh, sin soporte desde la 1.8.0); buscan Python 3.8+;
│                            1.6.1: comprueban su guion (PRE-01) y avisan si CONFIGPARSER_PYTHON no sirve
├── check.py, .cmd, .sh      1.6.0 (D44): verificación previa y corrida sintética
├── diagnose.py, .cmd, .sh   1.6.1 (D79–D81): diagnóstico autónomo; diagnose_templates.py (validador)
├── motor/
│   ├── __init__.py          versión del producto
│   ├── orquestador.py       flujo sin banderas, cifrado, cierre de sitio, corrida cortada (≈590 líneas)
│   ├── previa.py            1.6.0 (D44): copia íntegra, escritura, espacio, destinatarios; 1.6.1: ruta larga
│   │                        (≈270 líneas)
│   ├── motivos.py           1.6.1: catálogo de los 50 códigos de motivo (PRE, CFG, COR, PAR)
│   ├── marca.py             1.6.1: output/IN_USE.txt (corrida en curso, PRE-08) y marca huérfana (PRE-12)
│   ├── ubicacion.py         1.6.1 (D85): aviso de carpeta sincronizada o de red (PRE-09)
│   ├── diario_parches.py    1.6.1 (D73): parche a medias (patch_history/IN_PROGRESS.json, PRE-07)
│   ├── traza.py             1.6.1 (D77, D77b, D78): traza técnica, last_error.txt y referencia
│   ├── consola.py           local_only/console.txt (D47; separado del orquestador en la 1.6.1)
│   ├── diagnostico_completo.py 1.6.1 (D80, D81): parte del diagnóstico que necesita la copia íntegra
│   ├── cifrado.py           1.6.0 (D45): formato age v1, autoprueba, verificación de ida y vuelta (≈350 líneas)
│   ├── cifrado_primitivas.py 1.6.0 (D45): X25519, HKDF, ChaCha20-Poly1305, bech32 en Python puro (≈370 líneas)
│   ├── manejador_acp.py     adaptador Netcap ↔ motor ACP (≈100 líneas)
│   ├── acp_politica.py      conversión ACP → política normalizada, funciones puras (≈510 líneas)
│   ├── fmc_acp.py           motor ACP: lector PDF propio + Excel (≈3,500 líneas)
│   ├── netcap_parser.py     Netcap: fachada que carga y reexporta el paquete netcap/ (≈180 líneas, sin lógica)
│   └── netcap/              motor Netcap: parseo, redacción, verificaciones, inventario, salidas (58 archivos .py
│                            por capas, ≈19,700 líneas; subpaquetes redaccion/, parsers/, politicas/,
│                            verificaciones/, salidas/; 1.6.1: perfil.py, capturas sin prompt; ver §6.13)
├── parche/                  1.6.1 (D66–D76): APPLY_PATCH.cmd, apply_patch.sh, PARCHE.plantilla.txt (PATCH.txt),
│                            compuerta.py, aplicador/ (applier/ en el zip: ap_*.py, aplicar.py) y bases/ (huellas
│                            de las versiones que acepta un parche); no va en la entrega, sí en el zip del parche
├── config/                  README.txt, options.ini y ejemplos (*.example.*: mapas, lifecycle, age_recipients,
│                            expected_devices); los reales no se versionan
├── input/                   vacía (.gitkeep)
├── tests/                   netcap/ (pruebas, estructura del paquete, muestras y fixtures sintéticos), acp/
│                            (fixtures htmldoc v1 y v2, verificadores), test_orquestador.py,
│                            test_inventario_ip.py, test_entrega.py y, desde la 1.6.0, una batería por decisión
│                            (§11)
├── tools/                   armar_entrega.py (entrega reproducible + SHA256SUMS.txt), armar_kit.py y
│                            terceros.json (kit de campo), ci_local.py (comprobación), llaves.py y descifrar.py
│                            (oficina); 1.6.1: armar_parche.py (zip del parche) y buscar_espanol.py (detector
│                            de español visible) con palabras_160.txt; nada de tools/ va en la entrega
├── docs/                    ARQUITECTURA.md (decisiones), CONTEXTO_IA.md (este documento), CIFRADO.md,
│                            GUIA_CAMPO.md (FIELD_GUIDE.txt), CONSTANCIA_CIFRADO.txt (ENCRYPTION_RECORD.txt), netcap/ (especificación, supuestos,
│                            changelog), acp/ (explicación para auditoría, cambios)
├── .github/workflows/ci.yml CI: tools/ci_local.py en Linux y Windows con Python 3.8 y el actual; kit
├── README.txt               guía del cliente (se entrega)
├── README.md, CHANGELOG.md
```

**La entrega al cliente contiene solo** `process.*`, `check.*`, `diagnose.*` (`.py`, `.cmd`, `.sh`),
`diagnose_templates.py`, `motor/*.py`, `motor/netcap/**/*.py`, `input/`, `config/` (README.txt, options.ini y
ejemplos), `README.txt`, `CAPTURE_COMMANDS.txt`, `FIELD_GUIDE.txt`, `ENCRYPTION_RECORD.txt` y `SHA256SUMS.txt`
(96 archivos en la 1.6.1; 84 en la 1.6.0). Ni pruebas, ni `tools/`, ni documentación de desarrollo. El **kit de campo** (D48, no se
publica) agrega `python/` (3.15.2) y `python38/` (3.8.10) embebibles de Windows, `LICENSES/` y un único
`SHA256SUMS.txt`.

### 6.2 Componentes y responsabilidades

| Componente | Responsabilidad | Depende de |
|---|---|---|
| `process.py` | Comprueba la versión de Python; desactiva el bytecode (`sys.dont_write_bytecode`) para no escribir `__pycache__` junto al producto; llama a `orquestador.main(raíz)` | orquestador |
| `orquestador.py` | Resuelve la raíz (carpeta del script, no la actual); valida `input/`; lee `config/`; corre la verificación previa; crea la carpeta de salida; gestiona la llave de seudónimos (solo si se activa); construye las opciones de Netcap con su propio `build_arg_parser()`; registra el manejador ACP; cifra `export.zip` (D45); imprime el resumen y el cierre de sitio (D47); guarda `local_only/console.txt`; hace la pausa final (solo con TTY). `comprobar()` corre la verificación y una captura sintética | netcap_parser, manejador_acp, fmc_acp, previa, cifrado |
| `previa.py` | Verificación previa (D44): copia íntegra contra `SHA256SUMS.txt`, escritura en `output/`, espacio; destinatarios del cifrado (autoprueba y llaves); captura sintética de `check` | cifrado |
| `cifrado.py`, `cifrado_primitivas.py` | Formato age v1 con destinatarios X25519 en Python puro (D45): leer llaves, autoprueba, cifrar por trozos y verificar de ida y vuelta | solo `base64`, `hashlib`, `hmac`, `os`, `struct` |
| `netcap_parser.py` + `netcap/` | Dueño del flujo de datos (el código en el paquete `netcap/`, la fachada `netcap_parser.py` lo reexporta; §6.13): descubrimiento, SHA-256, deduplicación, decodificación, segmentación, redacción, parsers, verificaciones, tablas (incluido el inventario de IP), reportes, Excel, HTML, seudonimización, autochequeo, manifiesto y zip | solo biblioteca estándar |
| `manejador_acp.py` | Implementa el contrato de manejador externo de Netcap para `.pdf` | fmc_acp, acp_politica |
| `fmc_acp.py` | Lee el PDF del FMC con un lector propio y lo convierte en un modelo (`ParsedReport`) y en Excel | solo biblioteca estándar |
| `acp_politica.py` | Convierte `ParsedReport` en una política normalizada (zonas, redes, puertos resueltos) para evaluarla | solo `collections`, `ipaddress`, `re` |
| `motivos.py` (1.6.1) | Catálogo cerrado de códigos de motivo; `AVISOS` (`PRE-09` a `PRE-12`), `CORRIDA` (`COR-nn`), `PARCHE` (`PAR-nn`) | — |
| `marca.py`, `ubicacion.py`, `diario_parches.py` (1.6.1) | Corrida en curso y marca huérfana; aviso de carpeta sincronizada o de red; parche a medias | previa |
| `traza.py` (1.6.1) | Traza técnica en `local_only/trace.txt`, `output/last_error.txt`, referencia legible; acepta la biblioteca estándar dentro de `pythonNN.zip` | — |
| `diagnose.py` + `diagnostico_completo.py` (1.6.1) | Diagnóstico autónomo: integridad primero, sin importar `motor/` si la copia no está íntegra o hay un parche a medias; cada línea validada contra `diagnose_templates.py` | hashlib, os; con copia íntegra, motor |
| `parche/aplicador/` (1.6.1) | Aplicador de parches: paso 1 sin cambiar nada, compuerta, verificación por huella, `REPAIR`, diario, `CONTINUE`/`REVERT`; no importa `motor/` | solo biblioteca estándar |

**Netcap no importa** `acp_politica` ni `fmc_acp`: sigue funcionando como script independiente (`python
motor/netcap_parser.py --input … --output …`, `--selftest`). El acoplamiento ocurre solo por el punto de
extensión (§6.6).

### 6.3 Flujo de ejecución

```
process.cmd / process.sh    → primer Python 3.8+ (CONFIGPARSER_PYTHON, python\ o python38\ del kit, sistema)
python process.py
  └─ orquestador.main(raíz)
       ├─ cabecera: versiones y "Python <versión> (<ruta>)"
       ├─ 1.6.1: nombres de la 1.6.0 (config/opciones.ini, entrada/, salida/…) → CFG-11, código 1 (tras el diario)
       ├─ input/ existe y no está vacía (ignora ocultos, ~$*, .gitkeep)  → si no: código 1
       ├─ config/: zones_map.csv, networks_map.csv, lifecycle.csv, logo.png, options.ini, expected_devices.txt
       │     → validados (código 1 si no)
       ├─ consola: "pseudonymization: no (the package has the real IP addresses)" o "yes (…pseudonymized)"
       ├─ verificación previa (1.6.0): copia íntegra, escritura, espacio; con age_recipients.txt, autoprueba
       │     del cifrado y llaves  → si algo falla: código 1, nada procesado («ERROR [PRE-nn]: …»;
       │     1.6.1: antes, el diario de parches, PRE-07; avisos PRE-09 a PRE-11)
       ├─ 1.6.1: marca output/IN_USE.txt (PRE-08 si está tomada); si es huérfana, corrida_cortada: borra el export/
       │     sin export.zip de la corrida más reciente y avisa (PRE-12)
       ├─ output/<AAAAMMDD_HHMMSS>/  (sufijo _2, _3… si existe)
       ├─ opciones Netcap = build_arg_parser().parse_args([...]) + external_handlers={'.pdf': ManejadorACP()}
       └─ netcap.run_guarded(opts)   ← captura Exception y BaseException (Ctrl+C) → limpieza de emergencia
            └─ run_pipeline(opts)
                 1. DomainResolver(zones, networks); llave de seudónimos (solo si se activa); ciclo de vida; diff
                 2. discover_inputs → prepare_output
                 3. por archivo: process_file
                      ├─ duplicado por SHA-256 → skipped_duplicate
                      ├─ extensión con manejador externo (.pdf) → process_external → handler.procesar()
                      ├─ RTF / OLE protegido / DOCX / CSV del FMC / texto
                      └─ FileProcessor: limpieza → sesiones (prompts) → bloques (comandos) → redacción → parsers
                 4. register_acp_policies   (equipos virtuales acp-<política>; D12 y D13)
                 5. finalize_device; ciclo de vida; desfase de reloj
                 6. flow_rows   (CSV del FMC → flujos con dominios)
                 7. evaluate_checks   (vistas de reglas por plataforma + CheckEngine: 53 verificaciones)
                 8. build_topology; build_segmentation; build_tables
                      └─ al final: inventario_ip_rows(run, tablas)  (solo lee las tablas ya construidas, §6.12)
                 9. write_outputs
                      ├─ Exporter: cada texto pasa por scrub_text (redacción de valores conocidos) → seudónimo
                      │     (solo si se activa)
                      ├─ salidas externas: handler.escribir(carga, transformar) → export/acp/*.xlsx
                      ├─ CSV, reportes, fichas, configs y raw redactados, diagramas, Excel
                      ├─ autochequeo por valor (SecretValueCheck) sobre export/ y local_only/
                      │     └─ si hay fuga: borra export/, sin zip, código 3
                      ├─ 00_README_REVIEW.md, report.html (con el aviso de IP), manifest.json (+ segundo autochequeo)
                      └─ export.zip + .sha256
  └─ resumen en consola (solo conteos y nombres, incluida la línea "IP inventory: …"; desde la 1.3.0, debajo
     de cada archivo omitido su motivo en texto fijo y "Details per file: export/tables/files.csv")
  └─ 1.6.0: con código 0 o 2 y destinatarios, cifrado de export.zip → export.zip.age (verificado; si falla,
     código 4); bloque "SITE WRAP-UP" si hay paquete; local_only/console.txt; pausa "Press Enter to close..." si hay
     consola interactiva
```

Durante la lectura de entradas, si pasaron 5 s desde la última línea, la consola dice «Processing file i of N»
(D47). Con código 3, la consola y `run.log` listan los archivos de entrada implicados y, si todas las coincidencias
se atribuyen a un archivo, «What to do» (D46).

**1.6.1:** en todo el flujo, la traza técnica anota cada etapa (en memoria hasta que existe la carpeta de la corrida);
un error después de la previa es `COR-01` (cifrado, código 4), `COR-02` (FatalError de Netcap) o `COR-03`
(excepción, con la referencia `módulo:línea@versión`); los previos a la carpeta van a `output/last_error.txt`.
Ante un archivo tomado por otro programa, la huella y el cifrado de `export.zip` reintentan 5 veces con 1 s de pausa.
Un `.txt` sin prompts recibe un perfil de estructura en `files.csv` y, con el veredicto `script_without_prompts`, se
lee en modo guion (cada comando conocido abre un comando; el nombre del equipo sale de la configuración, de
`show version` o del nombre del archivo; 161-H, 161-I).

### 6.4 Netcap por dentro

- **Lectura y limpieza.** Decodificación UTF-8, UTF-16, cp1252, RTF y DOCX; quita la basura de terminal sin
  alterar las líneas reales y conserva la numeración de la fuente.
- **Segmentación.** Sesiones por prompt de equipo (`equipo#`, `[admin@equipo] >`, etc.) y bloques por comando.
- **`show tech-support` (Netcap 1.6.0, D22–D24).** En la familia `cisco`, el `show tech` es un contenedor (estado
  `control`) y cada encabezado de sección (`TECH_SECTION_RE`: columna 0, seis guiones o más, un espacio y un
  comando `show`/`sh`/`dir`/`more`/`remote command`) abre un bloque del mismo equipo por el flujo de `_on_prompt`.
  Las secciones con parser se procesan como cualquier comando; las demás quedan `tech_section` (no es advertencia) y
  solo van a `raw_sanitized/` si su comando está en `TECH_RAW_SAFE_RES` (D23; si no, queda el motivo fijo). Dentro
  del modo solo el prompt real del mismo equipo lo termina (`Switch#  Role …` es salida). Una captura que empieza
  con `sh tech` sin prompt abre una sesión sin nombre (`_tech_without_prompt`); el nombre sale de `show version`
  (`set_hostname_if_unknown`), de la configuración o del prompt final. Diseño: `ARQUITECTURA.md` §15.
- **Estados de `commands.csv`.** `parsed`, `empty`, `truncated`, `unparsed` (sin parser: advertencia, código 2),
  `control` (control de sesión, contenedor de show tech), `tech_section` (sección de show tech sin parser, no es
  advertencia), `source_error`, `parser_error`, `expected_empty`. Desde la 1.8.0, también `no_end` (el archivo acaba
  sin prompt detrás) y `no_records` (su parser no reconoce el formato): ninguno es advertencia; los dos dejan parcial
  la verificación que los usa, igual que una salida de operación pedida con filtro. Un comando que el equipo no admite
  (`% Invalid input`) es `source_error`, pero no deja nada parcial (`ARQUITECTURA.md` §21.4 y §21.6).
- **Parsers.** Funciones registradas con un decorador `@register((familias), 'firma del comando')`, por ejemplo
  `@register(('clish',), 'show:2 access-control-config:2')`. Las familias son `cisco`, `clish` (FTD), `edgeos`,
  `routeros`, `pfsense` y `hios`; hay 46 parsers. Cada parser declara si está validado con salida real
  (`commands.csv`, columna `validated`). `palabra:n` acepta la palabra o un prefijo suyo de al menos `n` letras, sin
  distinguir mayúsculas; `comandos.casa_palabra` es la única comparación de palabras del comando (patrones y
  comparadores por función). El mínimo es el menor prefijo no ambiguo en la familia; el verbo pide dos (D30).
- **Modelo.** Un `Device` por equipo (registro `run.registry`) con interfaces, rutas, ACL, NAT, objetos, VPN,
  vecinos, etc. Un `Run` acumula archivos, secretos registrados, advertencias y tablas.
- **Vistas de reglas.** `build_rule_views` arma, por plataforma, una vista normalizada por regla: zonas, redes,
  servicios, dominios, acción, registro, IPS y contadores. Se usan en `build_ftd_views`, `build_asa_views`,
  `build_pf_views` y, desde la 1.1.0, `build_acp_views`. Las ACE normalizadas (`NAce`) permiten calcular la
  cobertura entre reglas (sombreado, `compute_shadowing`).
- **Dominios.** `DomainResolver` clasifica interfaces, zonas y redes en `IT`, `OT`, `OT-DMZ`, `MGMT`,
  `EXTERNAL` o `UNKNOWN`. Usa `zones_map.csv` (`device,interface_or_zone,domain`, `*` = cualquier equipo) y
  `networks_map.csv` (`cidr,domain`, gana el prefijo más largo); sin mapa, aplica una heurística por nombre
  (`INFERRED`).
- **Verificaciones.** `CheckEngine` agrega hallazgos (`add`) y cobertura (`cover`) por equipo y verificación. Una
  verificación que afirma una ausencia exige la configuración completa, o filtrada con un filtro que no quite las
  líneas que busca (D26): cada una las declara en `verificaciones.ayudas.LINEAS_EJEMPLO` y decide con
  `afirma_ausencia` / `excluida_por_filtro`. Si no puede afirmar, queda "no evaluada" con el motivo (con filtro:
  «line excluded by the capture filter»).
- **Reloj (D27).** `segmentacion` guarda las referencias de hora (anotación, prefijo, encabezado, nombre);
  `analisis.device_clock_utc` pasa la hora del equipo a UTC con `clock timezone`/`clock summer-time` y
  `clock_offsets` escribe `clock_offset_s` y `clock_ref`. Sin referencia no hay desfase.
- **LSDB de OSPF (D29).** `analisis.lsdb_unique` cuenta cada LSA una vez entre equipos: identidad sin secuencia
  (router y red: área, anunciante, LSA; externa: anunciante, prefijo, longitud) y gana la versión de mayor
  secuencia. De ahí salen `ospf_routers`, las aristas `via = lsdb` de `topology_edges` y los DOT por área.

### 6.5 Motor ACP (`fmc_acp.py`)

El FMC genera el "Access Control Policy Report" con **htmldoc**. Como no se pueden instalar librerías, el motor
trae su propio lector de PDF:

- `PdfDocument`: xref (incluye secciones incrementales y entradas libres), objetos, flujos `FlateDecode` (y
  ASCII85), árbol de páginas comparado con `/Count`.
- `extract_page` / `page_lines`: fragmentos de texto y rectángulos de color → líneas visuales con la "firma" de
  sombreado.
- `ReportLayout`: portada, índice, títulos y tablas. Une las filas partidas entre páginas usando la alternancia de
  sombreado de las filas.
- `_interpret_tables` → `ParsedReport`: reglas (`Rule`: número, nombre, categoría, campos), objetos (`ObjectRec`:
  tipo, nombre, valores), Variable Sets, configuración, equipos destino y acción por defecto.
- `_validate`: controles de integridad (índice contra cuerpo, páginas perdidas, superposición de exportaciones,
  generador distinto de htmldoc, diseño de filas…). El estado resultante es `OK`, `WARNING`
  (`ADVERTENCIA` dentro del motor) o `ERROR`.
- `XlsxBook`: escritor de .xlsx hecho a mano con `zipfile`. Acepta `transformar(texto)`, que se aplica a toda
  cadena, para redactar y, si se activa, seudonimizar.
- `NoEsACP(PdfError)`: la portada dice que es otro reporte (por ejemplo NAT).
- La comparación de dos reportes (`compare_reports`) existe pero **no** forma parte del flujo del cliente.

### 6.6 Punto de extensión Netcap ↔ manejadores

`Options.external_handlers = {'.pdf': manejador}`. Sin manejadores, Netcap se comporta como si no existiera el
PDF. Contrato del manejador:

| Método | Cuándo | Devuelve |
|---|---|---|
| `procesar(ruta, nombre)` | en `process_file`, tras la deduplicación | `{'status', 'message', 'advertencias', 'carga', 'kind'}`; nunca propaga excepciones ni copia contenido del PDF en el mensaje |
| `escribir(carga, transformar)` | en `write_outputs`, **antes** del autochequeo | `[(nombre, bytes)]` → `export/<kind>/` |
| `describir(carga)` | reportes y guía de revisión | pares (encabezado, valor) |
| `linea_consola(cargas)` | resumen de consola | una línea con conteos |
| `politicas(carga)` | antes de `finalize_device` | política normalizada para evaluarla como equipo virtual |

`transformar` aplica **primero** la redacción de secretos conocidos (`scrub_text`) y **después**, si se activa, el
seudónimo, con la misma instancia que usa Netcap. Así una IP tiene el mismo seudónimo en todo el paquete.

### 6.7 La ACP como equipo virtual (fase 2, versión 1.1.0)

- **D11.** Cada política se evalúa una vez, en un equipo virtual `acp-<política>` con plataforma
  `cisco_fmc_acp`; sus destinos son los FTD de `rep.devices`.
- **D12.** Varios PDF de la misma política (mismo nombre y dominio): solo se evalúa el de `Last Modified` más
  reciente. Los demás generan su Excel y se marcan "replaced by…".
- **D13.** Si un FTD capturado por CLI, con su `show access-control-config` de la misma política, es destino de la
  política, gana la CLI (tiene contadores reales) y el PDF no se evalúa.
- **D14.** El PDF **no indica si una regla está habilitada**. Las reglas con la marca "(disable)" en el nombre
  (convención de los administradores) se evalúan, pero sus hallazgos bajan a `informational` y no participan en el
  sombreado.
- **D15.** Lo no resuelto **nunca** es "any": FQDN, geolocalización, objeto desconocido, valor negado, IPv6 o
  ciclo real quedan como `unknown`. Si el campo contiene también el literal `any`, el campo es any (C7). Los rangos
  IPv4 se convierten en CIDR exactos. Los valores de un objeto simple son literales; solo los miembros de un grupo
  se buscan como nombres de objeto.
- **D16.** Confianza `confirmed by config`, salvo dominio desconocido o inferido.
- **D17.** FL-05 (nueva) señala las reglas con registro activo y sin conexiones en el CSV exportado. Es
  `inferred` y cita los eventos y el periodo cubierto.
- **D18.** Las reglas FW-01 de la política se asocian a sus FTD destino para FL-03.
- **D19.** FW-02 (cero aciertos) no se evalúa desde el PDF: no trae contadores.
- **Sombreado.** Expansión zona × zona × red × red × servicio (con tope). No pueden cubrir a otras las reglas con
  criterios de capa 7 o identidad (usuarios, URL, aplicaciones, VLAN, SGT, ISE, horario), las Monitor ni las
  marcadas "(disable)".
- La evidencia de una regla del PDF es `archivo.pdf:p.N`, donde N es la página.

### 6.8 Protección de secretos (el núcleo de la herramienta)

1. **Redacción en la fuente.** Línea por línea, con el contexto del comando. Primero las reglas con nombre (tipo y
   formato exactos). Después el **contexto** (`redaccion.contexto`, 1.6.1): lo que sigue a una palabra clave es secreto
   por su lugar, sin mirar su forma, salvo una lista cerrada de excepciones y los lugares donde esa palabra es el nombre
   de algo. Al final, un **segundo reconocedor** distinto (`redaccion.candidatos`) tapa lo que el primero no vio.
   También las formas sin palabra clave que se conocen, el texto libre junto a una palabra clave, la columna de
   contraseñas de una tabla pegada, lo que el terminal pasó a la línea siguiente y las secciones de `config.xml` que el
   programa no lee. Se reemplaza por `<REDACTED:tipo>`. Los certificados se conservan (son públicos). Lo tecleado en
   modo configuración se publica solo con su verbo. Los comandos cuyo resultado es un secreto (`show snmp`,
   `show key chain`, `wg showconf`, `ps`…) se excluyen de la salida cruda. Detalle y límites: §20.10 de la arquitectura.
2. **Depuración de reapariciones** (`scrub_text` con `SecretMatcher`). Todo valor registrado que reaparece fuera
   de su lugar (una contraseña reutilizada en una descripción) se redacta en **todas** las salidas. La frontera,
   desde Netcap 1.4.0:
   - valores con forma débil (`public`, `1234`): frontera clásica;
   - secretos de 4 a 7 caracteres: cuentan si no están pegados a un carácter alfanumérico (`.`, `-`, `_` ya no
     los ocultan);
   - secretos de 8 caracteres o más: cuentan como subcadena en cualquier posición.
3. **Autochequeo por valor** (`SecretValueCheck`). Al final busca cada valor redactado y cada candidato con forma
   de secreto en **todo** lo escrito (CSV, Markdown, JSON, HTML, interior de los Excel, `local_only`). Con
   seudonimización también busca la forma seudonimizada de cada valor. Decide por posición: si el valor está en la
   misma línea donde estaba en la fuente, es fuga. Ante una fuga borra `export/`, no genera zip, sale con
   **código 3** y la consola solo muestra archivo, línea, tipo y longitud. Un candidato dudoso ya no detiene la corrida:
   se tapa (`<REDACTED:candidate>`) y se cuenta; si no es seguro (`Torre2Norte`) y sigue a la vista en otra parte, hay aviso, código 2 y
   `Secret check by value: REVIEW`. El código 3 queda para un valor ya tapado que reaparece, un patrón de
   alta confianza o el desborde del registro. También se revisan los nombres de los archivos. Los candidatos salen de los
   dos reconocedores.
4. **Sin trazas.** Un error inesperado nunca imprime un traceback (podría citar la entrada): solo el tipo y el
   lugar, con limpieza de emergencia. Lo mismo ante Ctrl+C.

El inventario de IP solo lee valores ya redactados: una IPv4 que formaba parte de un secreto no aparece en él.

### 6.9 IP reales y seudonimización

- **Por defecto (D20, desde la 1.2.0) el paquete lleva las IP reales**, porque la consultora arma con ellas el
  inventario de IP del cliente. No se crea ni se usa `output\pseudonym_key.txt`; si existe de una corrida
  anterior, no se toca. La consola, `00_README_REVIEW.md` y la portada de `report.html` lo avisan, y el
  manifiesto dice `ip_addresses: real`.
- **Opcional:** con `pseudonymize = yes` en `config/options.ini` el comportamiento es el de la 1.1.0. Formato
  `N<6 hex>.<último octeto>`; los 6 hex son HMAC-SHA256 de la /24 con una llave secreta, así que las IP de la misma
  /24 comparten prefijo. Solo IPv4. Se exceptúan `0.0.0.0`, `127.0.0.1` y máscaras/wildcards contiguas.
- Con seudonimización se aplica a todo `export/`, también al Excel de la ACP, al inventario de IP y a los nombres
  de archivo. No toca hostnames, FQDN, descripciones ni nombres de objetos. La llave persiste (mismo seudónimo
  entre corridas); la llave y el mapa nunca se envían.
- **Las verificaciones y el inventario se calculan siempre con las IP reales**; el seudónimo se aplica al escribir.

### 6.10 Catálogo de verificaciones (53)

| Grupo | IDs | Tema |
|---|---|---|
| Política de firewall | FW-01 a FW-14 | any-any, cero aciertos, sombreado, protocolo inseguro entre dominios, permiso sin registro, sin IPS entre dominios, NAT que expone hacia EXTERNAL, NAT sin uso, acción por defecto permisiva, puerto industrial IT/EXTERNAL→OT, ACL sin uso, interfaz ASA sin ACL, acceso remoto permitido directo a OT (FW-13), salida directa desde OT (FW-14) |
| Flujos (CSV del FMC) | FL-01 a FL-07 | puerto industrial hacia OT, administración en claro, flujo por regla any-any, bloqueados con OT, regla sin conexiones (FL-05, PDF), acceso remoto permitido directo a OT (FL-06), salida desde OT (FL-07) |
| Plano de gestión | MG-01 a MG-13 | Telnet, administración desde cualquier origen, HTTP sin cifrar, SNMP v1/v2c, sin NTP, sin syslog, credenciales débiles, firewall local EdgeOS, administración desde orígenes públicos, respaldos sin cifrar, desfase de reloj, cambios sin guardar (MG-12), servidor de registro sin ruta (MG-13) |
| Estado | ST-01 a ST-09 | vecinos caídos, failover degradado, interfaces err-disabled, OSPF sin vecino, WireGuard, IPsec, BGP inestable, configuración IPsec huérfana o deshabilitada |
| Secretos | SEC-01 | secretos sin quitar en la fuente entregada (en claro o con hash) |
| Alta disponibilidad | HA-01, HA-02 | secundaria activa o failover manual, CARP inconsistente |
| Enrutamiento | RT-01 a RT-04 | next-hop sin ARP, prefijos traslapados, prefijo enrutado a dominios distintos, túnel sin cifrar con tráfico de OT (RT-04; necesita la configuración sin filtrar) |
| Capa 2 | L2-01 a L2-03 | VLAN referenciada inexistente, origen de un espejo ausente o caído, destino de un espejo con mucho menos tráfico que sus orígenes |

Una fila de `checks_coverage` con `partly evaluated: …` conserva los hallazgos encontrados y dice qué fuente faltó.
**No es un “no hay problema”.**

### 6.11 Tablas

Son 49 tablas desde la 1.8.0, que agrega `tunnels` (48 desde la 1.2.0: las 47 de la 1.1.0 más `ip_inventory`), por
ejemplo: `files`, `commands`, `devices`,
`units`, `interfaces`, `vrfs`, `routes`, `neighbors`, `acl_entries`, `policy_rules`, `nat_rules`, `objects`,
`vpn_peers`, `mgmt_plane`, `vlans`, `arp`, `mac_table`, `stp`, `ospf_*`, `bgp_*`, `flows`, `segmentation_matrix`,
`topology_edges`, `findings`, `finding_items`, `checks_coverage`, `redactions`, `rancid_inventory` e
`ip_inventory`. Las tablas que vienen de una captura llevan `source_ref`. Una tabla vacía se escribe igual, solo
con encabezados. Ningún campo lleva saltos de línea. Se declaran en `TABLE_COLUMNS` / `TABLE_DESCRIPTIONS`; la
hoja del Excel, en `XLSX_SHEETS`; los encabezados que muestran el Excel y el HTML, en `COLUMN_LABELS` (en inglés
desde la 1.6.1; el CSV lleva el nombre interno, también en inglés: `data_source`, `condition`, `confidence`,
`occurrences`…). Una palabra nueva en el nombre de una tabla o columna se aprueba en `tests/test_sin_espanol.py`. La especificación completa está
en `docs/netcap/ESPECIFICACION_*.md`.

Columnas nuevas de la 1.5.0 (al final de su tabla, con su entrada en el diccionario del libro): `devices.config_filter`
(patrones del filtro de exclusión, separados por `;`), `devices.clock_ref` (`archivo:línea` de la referencia de
hora o el nombre del archivo), `ospf_lsdb_router.process`, `.age`, `.seq` y `ospf_lsdb_external.tag_decoded`
(«BGP AS n»), `.seq`.

### 6.12 Inventario de IP (`ip_inventory`, Netcap 1.5.0)

Consolida **todas** las IPv4 que ya están en las demás tablas: una fila por (dirección, equipo, rol, contexto). No
agrega parsers ni cambia las otras 47 tablas; `inventario_ip_rows(run, tablas)` se llama al final de
`build_tables` y solo lee. Código en `motor/netcap/inventario_ip.py` (`inv_addresses`, `inventario_ip_rows`,
`inventario_resumen`, `inventario_linea`). Diseño: `ARQUITECTURA.md` §14.

**Columnas:** `ip`, `prefix_len`, `type` (`host` | `network`), `role`, `device_id`, `interface`, `vrf`, `mac`, `network`,
`domain`, `detail`, `source_table`, `source_ref`.

- `host`: `prefix_len` = 32; `network` = la red conectada más específica del mismo equipo que la contiene (de
  `interfaces`, principal y secundarias), o vacío.
- `network`: `ip` = dirección de red; `network` = el mismo CIDR.
- `domain`: el de la interfaz para las filas de `interfaces`; si no, por IP con `networks_map`; si no, el dominio
  conocido de la interfaz de la fila en el mismo equipo; si no, `UNKNOWN`.

Los nombres de las columnas y los valores de `type` y `role` están en inglés desde la 1.6.1.

| Tabla origen | Roles |
|---|---|
| `interfaces` | `interface`, `secondary`, `standby`, `vip` (host); `connected_network` (network) |
| `devices` | `management` |
| `arp` | `arp` (con MAC) |
| `neighbors` | `neighbor`; en HSRP/VRRP, `vip` (IP del grupo) y `standby` (router en espera) |
| `routes` | `next_hop` (host); `routed_network` (network, sin `0.0.0.0/0`; `detail` = protocolo) |
| `vpn_peers` | `vpn_peer`, `vpn_local` (host); `vpn_remote_network` (network) |
| `ntp_associations` | `ntp` |
| `mgmt_plane` | `management_service` (`detail` = elemento de gestión) |
| `nat_rules` | `nat_original`, `nat_translated` (`detail` = sección y línea) |
| `objects` | `object`; en los equipos virtuales `acp-*`, `acp_object` (`detail` = nombre del objeto) |
| `flows` | `flow_source`, `flow_destination` (una fila por equipo, rol e IP; `detail` = conexiones y flujos) |

**Reglas de extracción (`inv_addresses`):**

- Los tokens se separan por espacios y `; , ( ) [ ] { } < > " ' = |`. `.`, `-`, `_`, `:` y `/` no separan: un
  nombre como `10.1.1.1_srv` no es una IP.
- Cuenta un token que es exactamente una IPv4, un CIDR, un rango (`a-b` o `range a b`) o `ip:puerto[/proto]`. Un
  CIDR con bits de host es la dirección de ese host. Una IPv4 seguida de una máscara o wildcard forma una red.
- Fuera: `0.0.0.0` (también `/0`), `255.255.255.255`, `127.0.0.0/8`, IPv6 y las máscaras o wildcards que aparecen
  solas.
- Un rango se convierte en sus CIDR exactos (`ipaddress.summarize_address_range`).
- Sin duplicados: las filas iguales salvo `source_ref` se funden y juntan hasta 4 referencias.
- Orden determinista: `type` (`network` primero), `ip` numérica, `prefix_len`, `device_id`, `role`, `interface`,
  `detail`.

**Salidas:** `tables/ip_inventory.csv`, hoja "IP inventory" del Excel (después de Interfaces), Data dictionary,
manifiesto y autochequeo. `summary.md`, `report.html`, `00_README_REVIEW.md`, la hoja Summary y la consola dicen
`IP inventory: N unique hosts and M unique networks (K rows)` (hosts = direcciones distintas de tipo `host`; networks =
pares dirección/longitud distintos de tipo `network`). Con seudonimización, `ip`, `network` y cualquier IPv4 de `detail` salen
seudonimizadas.

### 6.13 Paquete `motor/netcap/` (Netcap 1.7.0): convenciones y dónde buscar

Netcap vive en el paquete `motor/netcap/` (83 módulos en la 1.8.0) y `motor/netcap_parser.py` es la **fachada**: carga cada
módulo y reexporta todos sus nombres (también los privados), así que `netcap_parser.<nombre>` sigue existiendo para
el orquestador, el manejador ACP y las pruebas, y la línea de comandos es la misma. Diseño completo y tabla de los
83 módulos: `ARQUITECTURA.md` §16 y §21.

- **Capas.** El orden del bloque de fachada es el orden de capas: un módulo importa (de forma relativa y con nombres
  explícitos, `from .util import fs_path`) solo módulos anteriores. Ese orden es también el orden en que se
  registran los parsers (`find_parser` toma el primero que coincide): **no se reordena**. El registro solo está
  completo después de cargar la fachada.
- **Fuentes y dependencias.** `fuentes.py` declara qué lee cada parser y qué mira cada verificación. Un parser o una
  verificación sin declarar hace fallar `test_fuentes.py` (`ARQUITECTURA.md` §16.6 y §21.6).
- **Copias.** De una configuración, y de cada salida de `fuentes.UNA_COPIA`, vale una sola captura por equipo si está
  entera; si ninguna lo está, su suma (`piezas.py`). La elige `copias.py` con todos los archivos leídos; hasta entonces, sus datos no están en el equipo (`ARQUITECTURA.md` §21.5).
- **Fachada.** Dos ramas (`if __package__:` con `from .netcap… import … as _m_…`, `else:` sin el punto) con los
  mismos módulos, en el mismo orden y con el alias `_m_` + módulo con `.` → `_` (`_m_parsers_cisco`), y una sola
  llamada `_reexportar(...)` con esos alias. Importaciones estáticas: nada de `importlib` (§7).
- **Parches en las pruebas.** Se parchea el módulo de `motor/netcap/` que **usa** el nombre
  (`mock.patch('motor.netcap.tablas.inventario_ip_rows', …)`), nunca la fachada: allí el parche no surte efecto y
  `tests/netcap/test_estructura.py` lo rechaza.
- **Registros diferidos.** `parse_vrf_other` y `parse_nxos_ip_brief` tienen el código en `parsers/cisco.py` (los
  llaman parsers de prioridad 1) y el registro en `parsers/sistema.py`, para conservar su lugar en el registro.
- **Huella del programa.** `script_sha256` del manifiesto es el SHA-256 de la lista `sha256sum` de la fachada y de
  todos los `.py` del paquete (`util.program_sha256`); `product_files_sha256` lista cada `.py` del producto.

| Para… | Buscar en `motor/netcap/` |
|---|---|
| Versión, catálogo de verificaciones, patrones y mensajes fijos | `constantes.py` |
| Columnas de las tablas | `esquema.py` (`TABLE_COLUMNS`); descripciones en `salidas/reportes.py`, etiquetas en `salidas/xlsx.py` |
| Leer y decodificar entradas (texto, DOCX, RTF) | `entradas.py` |
| Reconocer equipos, prompts, comandos y `show tech-support` | `segmentacion.py` |
| Perfil de estructura de un texto sin prompts (161-H): conteos y veredicto; modo script de una captura sin prompts (161-I) | `perfil.py` |
| Comparar palabras abreviadas del comando (D30) y leer el filtro de una configuración (D26) | `comandos.py` (`casa_palabra`, `resto_tras`, `exclusiones`) |
| Redacción de secretos y autochequeo | `redaccion/` (`reglas`, `redactor`, `candidatos`, `crudo`, `depuracion`, `autochequeo`) |
| Un parser | `parsers/` (registro en `registro.py`; un módulo por familia: `cisco`, `clish`, `edgeos`, `routeros`, `pfsense`, `hios`; prioridad 2 por tema; `fmc_csv` para el CSV del FMC) |
| Modelo por equipo y estado de la corrida | `modelo.py`, `corrida.py` |
| Vistas de reglas y políticas de la ACP | `politicas/vistas.py`, `politicas/acp.py` |
| Verificaciones | `verificaciones/motor.py` (`CheckEngine`), `verificaciones/motor_v12.py`, `verificaciones/ayudas.py` |
| Topología, segmentación, reloj (D27), LSDB de OSPF (D29), ciclo de vida | `analisis.py` |
| Tablas e inventario de IP | `tablas.py` (`build_tables`), `inventario_ip.py` |
| Excel, HTML, Markdown y zip | `salidas/xlsx.py`, `salidas/html.py`, `salidas/reportes.py`, `salidas/exportador.py` |
| Flujo completo, `Options` y manifiesto | `pipeline.py` |
| Línea de comandos y resumen de consola; autoprueba | `cli.py`; `selftest.py` |

---

## 7. Garantías e invariantes (no romper nunca)

1. Sin red ni DNS. Sin `subprocess`, `os.system`, `eval`, `exec`, `pickle`, `ctypes`, `__import__` ni imports
   dinámicos en el producto (`process.py`, `check.py`, `diagnose.py`, `diagnose_templates.py` y `motor/`)
   ni en `parche/` (aplicador y compuerta). `tools/` y `tests/` pueden usar `subprocess`.
2. Solo biblioteca estándar; sintaxis compatible con Python 3.8.
3. No modifica, mueve ni borra nada de `input/`; escribe solo en `output/` (y crea `input/` si no existe).
   No escribe `__pycache__` junto al producto.
4. Ningún secreto en consola, bitácora, mensajes ni salidas, tampoco en los **nombres** de archivo del paquete. Un
   valor es secreto por su lugar (lo que sigue a una palabra clave), no por su forma: lo dudoso se tapa y la corrida
   sigue. Dos reconocedores distintos tapan y comprueban: lo que uno no conoce lo puede ver el otro (§20.10 de la
   arquitectura). Una clave sola, sin palabra que la anuncie, no se reconoce, y la guía lo dice. El autochequeo por
   valor corre sobre todo `export/`, incluidos `export/acp/` y los Excel; si un valor ya tapado reaparece, borra
   `export/`, no genera paquete y sale con código 3. Ante la duda, falla cerrado.
   El paquete de diagnóstico no pasa por el autochequeo: lo cubre el validador de
   plantillas (cada línea casa con una plantilla de huecos tipados; lo que no casa sale como «línea omitida»).
5. Nunca una traza (traceback) en consola: puede citar contenido de la entrada. Vale también para la compuerta, el
   aplicador de parches y `diagnose.py`. Ante un error inesperado o una interrupción (Ctrl+C), no queda nada sin
   verificar en `export/` ni en `export.zip`.
6. Determinismo: dos corridas sobre la misma entrada dan el mismo paquete, salvo fechas.
7. Las salidas citan nombres de archivo, nunca rutas absolutas del equipo del cliente.
8. Lo no resuelto nunca se interpreta como "any".
9. Un PDF que no es una ACP no aporta ningún contenido al paquete.
10. Las tablas existentes no cambian entre versiones salvo decisión explícita: una versión nueva solo agrega
    tablas o columnas al final (regresión contra las muestras y contra la versión anterior). Decisión explícita de la
    1.6.1: 28 columnas de 13 tablas pasan a tener su nombre en inglés, en la misma posición y con el mismo contenido.
11. El paquete dice siempre, de forma visible, si lleva las IP reales o seudónimos.
12. Un parche solo se aplica sobre una copia reconocida, o reparada con confirmación escrita (`REPAIR`). Nunca
    escribe en `output/` ni en `input/` ni en la configuración del cliente. Deja el estado previo para revertir.
    Ningún estado intermedio ejecuta código mezclado ni muestra el mensaje de copia dañada.
13. Una ausencia, o un «evaluated», solo se afirma con la fuente completa y legible. Lo que no se pudo evaluar se
    cuenta y se nombra en la cobertura («partly evaluated: …»); los hallazgos encontrados se conservan.

La lista es la misma que la de `docs/ARQUITECTURA.md` §3, con la misma numeración (una prueba compara las dos). La
1.6.0 no la cambió: agregó que la salida puede salir cifrada (D45) y que lo que puede fallar se comprueba antes de
procesar (D44); una falla de escritura nunca deja nada sin verificar (D40). La 1.6.1 agrega la 12 y precisa la 1
(`parche/`), la 4 (el paquete de diagnóstico) y la 5 (compuerta, aplicador y `diagnose.py`). La 3 habla de la
corrida: el aplicador de parches escribe en la carpeta del kit (el programa e `patch_history/`) y se rige
por la 12. La 1.8.0 agrega la 13.

---

## 8. Configuración opcional (`config/`)

Se detecta por nombre exacto; si un archivo no existe, se ignora. Los `*.example.*` nunca se usan. Desde la 1.6.1 los
nombres de la 1.6.0 (`opciones.ini`, `age_destinatarios.txt`, `equipos_esperados.txt`, `ciclo.csv`) detienen la
corrida con `CFG-11`, que nombra el nombre nuevo (`ARQUITECTURA.md` §20.9).

| Archivo | Efecto |
|---|---|
| `zones_map.csv` | dominio por equipo e interfaz o zona (`device,interface_or_zone,domain`) |
| `networks_map.csv` | dominio por red (`cidr,domain`); también da el `domain` del inventario de IP |
| `lifecycle.csv` | fechas de fin de venta y soporte por modelo o versión; columnas `type,value,end_of_sale,end_of_support,note` (1.6.1; las de la 1.6.0 se siguen leyendo) |
| `logo.png` | logo en la portada del HTML |
| `options.ini` | `[general]`: `organization`, `project`, `pseudonymize = yes|no` (por defecto `no`: IP reales). Una clave desconocida detiene la corrida (`CFG-03`); una de la 1.6.0 (`organizacion`, `proyecto`, `seudonimizar`) también, y el texto nombra la nueva. Un parche nunca toca `options.ini` (D69) |
| `age_recipients.txt` | 1.6.0 (D45): una o dos llaves públicas `age1…` (consultor responsable siempre; cliente si la acepta; máximo 20). Si existe, la salida se cifra. Línea inválida, llave de prueba o post-cuántica, llave privada pegada o nombre casi igual: código 1 antes de procesar |
| `expected_devices.txt` | 1.6.0 (D47): un equipo por línea; el cierre de sitio dice cuáles no tienen captura y cuáles sobran. No va a Netcap ni a `export/` |

Sin mapas de dominios, la segmentación IT/OT se infiere por nombre o queda `UNKNOWN` (1.6.1) y las severidades
bajan. Conviene preparar los mapas con el cliente.

## 9. Códigos de salida

| Código | Significado |
|---|---|
| 0 | Todo procesado |
| 2 | Advertencias: archivos omitidos, comandos sin parser, comandos cortados, ACP con validación ERROR, etc. (las secciones `tech_section` de un show tech no cuentan) |
| 1 | Error: Python antiguo, `input/` vacía, configuración inválida, verificación previa fallida (copia dañada, sin escritura, sin espacio, destinatarios), falla de escritura común o disco lleno, error interno o Ctrl+C |
| 3 | Un valor ya tapado reapareció o salió un patrón de alta confianza: no hay paquete; la consola lista los archivos de entrada implicados y qué hacer (D46) |
| 4 | 1.6.0 (D45): con `config/age_recipients.txt`, no se pudo cifrar o verificar `export.zip.age`; `export.zip` queda en claro, sin `.age` |

La 1.6.1 no cambia los códigos de salida. **Códigos de motivo** (1.6.1, `motor/motivos.py`, 50): cada error lleva uno
para dictar por teléfono (`ERROR [PRE-02]: …`). `PRE-01`…`PRE-12` verificación previa (copia, escritura, espacio,
cifrado, destinatarios, parche a medias, corrida en curso); `PRE-09` a `PRE-12` son **avisos** (`Warning [PRE-09]: …`,
no cambian el código: carpeta sincronizada o de red, sin `SHA256SUMS.txt`, un solo destinatario, corrida anterior
cortada). `CFG-01`…`CFG-11` configuración, `input/`, llave de seudónimos y nombres de la 1.6.0 (`CFG-11`). `COR-01`…`COR-03` fallas después de la
previa. `PAR-01`…`PAR-24` aplicador de parches. Un código nunca cambia de motivo; la tabla con qué hacer está en la
guía de campo §14.

---

## 10. Decisiones de diseño (resumen)

| # | Decisión |
|---|---|
| D1 | Un solo punto de entrada sin banderas ni diálogos |
| D2 | `input/` junto al script; `output/<fecha_hora>/`; nunca se sobrescribe |
| D3 | Paquete único: el Excel ACP dentro de `export/acp/`, cubierto por el autochequeo y el manifiesto |
| D4 | (Reemplazada en 1.1.0) Las reglas del ACP no alimentaban las verificaciones |
| D5 | (Reemplazada en 1.2.0 por D20) Seudonimización activa por defecto |
| D6 | Pausa final solo si stdin y stdout son TTY |
| D7 | Ajustes opcionales en `config/` por nombre exacto |
| D8 | Sin comparación automática de reportes ACP en el flujo del cliente |
| D9 | Repositorio público: nada de datos ni nombres de clientes, ni en el historial |
| D10 | Solo biblioteca estándar, Python ≥ 3.8 |
| D11–D19 | ACP como equipo virtual (§6.7) |
| D20 | (1.2.0) IP reales por defecto, con aviso visible; seudónimos solo con `pseudonymize = yes` (§6.9) |
| D21 | (1.2.0) Tabla `ip_inventory`: solo lee las tablas existentes, una fila por dirección, equipo, rol y contexto (§6.12) |
| D22 | (1.3.0) `show tech-support` se parte en secciones; las secciones sin parser quedan `tech_section` (§6.4) |
| D23 | (1.3.0) Crudo de las secciones sin parser solo con la lista de permitidos `TECH_RAW_SAFE_RES` |
| D24 | (1.3.0) Captura que empieza con `sh tech` sin prompt: sesión sin nombre, el nombre sale del contenido |
| D25 | (1.3.0) La consola muestra el motivo de cada archivo omitido (texto fijo); todo archivo omitido tiene mensaje |
| D26 | (1.5.0) Configuración filtrada por exclusión: completa menos lo que quita el filtro; ausencia solo si el filtro no pudo quitar la línea |
| D27 | (1.5.0) Desfase del reloj solo contra una referencia de hora con zona de la captura; nunca la hora de la corrida |
| D28 | (1.5.0) Un `.csv` no reconocido se omite sin pasar por el procesador de texto, con mensaje fijo |
| D29 | (1.5.0) LSDB de OSPF: cada LSA cuenta una vez entre equipos (identidad sin secuencia, gana la mayor) |
| D30 | (1.5.0) Una sola comparación de palabras abreviadas en todo el registro; el verbo pide dos letras |
| D31 | (Reformulada en 1.6.0 por D45) Cifrado con `age.exe` externo |
| D39 | (1.6.0) Nombres de `export/` de más de 120 caracteres acotados con huella |
| D40 | (1.6.0) Una falla de escritura de una salida derivada no tumba el paquete (código 2); una común es fatal con texto fijo |
| D41 | (1.6.0) `.docx`/RTF dañado: `skipped_corrupted` con instrucción; batería permanente de entradas dañadas |
| D42 | (1.6.0) `tools/ci_local.py`, único guion de comprobación, y CI en Linux y Windows con Python 3.8 y el actual |
| D43 | (1.6.0) Lanzadores `process.cmd`/`process.sh` y Python del kit; no se instala nada |
| D44 | (1.6.0) Verificación previa antes de procesar y `check` |
| D45 | (1.6.0) Salida cifrada en formato age en Python puro, verificada de ida y vuelta; código 4 |
| D46 | (1.6.0) El código 3 dice qué archivos de entrada apartar y qué hacer |
| D47 | (1.6.0) Cierre de sitio: avance, bloque «CIERRE DE SITIO» («SITE WRAP-UP» desde la 1.6.1), equipos esperados, `local_only/console.txt` |
| D48 | (1.6.0) Kit de campo: comandos de captura, guía, constancia de cifrado y Python embebibles verificados |
| D66–D76 | (1.6.1) Parches: versión destino completa, paso 1 sin cambiar nada, compuerta, reversión, diario y registro (`ARQUITECTURA.md` §19) |
| D77–D85 | (1.6.1) Traza técnica, `last_error.txt`, referencia legible, `diagnose.cmd`, validador de plantillas, aviso de carpeta sincronizada o de red (`ARQUITECTURA.md` §19) |
| D88–D107 | (1.8.0) Dominio `THIRD-PARTY`, filas `vrf:`, secretos por contexto, estado de cada fuente, qué copia vale y `partly evaluated` (`ARQUITECTURA.md` §20.10 y §21) |


Lo construido en la 1.6.1 (inglés, corrida cortada, Windows, capturas sin prompt, pruebas) está en
`ARQUITECTURA.md` §20; lo de la 1.8.0, en §21.

---

## 11. Pruebas y validación

- **Netcap:** pruebas unitarias y una autoprueba (`--selftest`) con 608 aserciones sobre 30 muestras sintéticas
  (`lab-*`, `example.com`, rangos de documentación), más los fixtures de regresión `fixtures_v12`.
- **ACP:** PDF sintéticos generados con htmldoc (el mismo generador del FMC): v1 (una política) y v2 (cuatro PDF:
  dos versiones de una política, una política con acción por defecto permisiva y una política que gana la CLI)
  con un CSV de eventos. Cada verificación tiene su resultado esperado explícito. Incluye regresión del Excel
  contra la versión 1.1.0 del motor.
- **Orquestador:** carpetas vacías, configuración inválida, llave persistente, códigos 0/1/2/3, Ctrl+C, secretos
  pegados a puntuación, PDF ajenos, IP reales por defecto (sin llave, con avisos) y, con `pseudonymize = yes`,
  ninguna IP real en ningún archivo del paquete, incluido el interior de los Excel.
- **Inventario de IP** (`tests/test_inventario_ip.py`): reglas de extracción y exclusiones; resultados esperados
  por rol sobre las muestras y una captura IOS sintética; objetos de la ACP (rangos a CIDR); las 47 tablas
  idénticas sin la tabla nueva.
- **`show tech-support`** (`tests/netcap/test_show_tech.py`, fixtures sintéticos en `tests/netcap/fixtures_v130/`):
  IOS 12.2 en stack sin prompt, IOS-XE 16.12 con prompt, `SH TECH` sin prompt final y dos negativos, con resultados
  esperados explícitos (secciones, filas, hallazgos, secretos, `raw_sanitized/`, consola) y un show tech de ~70,000
  líneas (unos 3 s).
- **Estructura del paquete** (`tests/netcap/test_estructura.py`): las dos ramas de la fachada, los alias
  `_m_<módulo>`, la regla de capas, módulos huérfanos, parches a la fachada en las pruebas y las dos formas de carga
  con los mismos nombres (§6.13).
- **1.5.0:** `tests/netcap/test_v150.py` (configuración filtrada, referencia de hora y determinismo con cualquier
  hora de corrida, CSV no reconocido), `tests/netcap/test_lsdb_ospf.py` (LSDB sin duplicados, aristas y DOT por
  área, ASA/FTD y NX-OS) y `tests/netcap/test_abreviaturas.py` (tabla de casos y coherencia del registro).
- **1.6.0** (`docs/ARQUITECTURA.md` §18.6): una batería por decisión — `tests/netcap/test_nombres.py`,
  `tests/test_escritura.py`, `tests/test_robustez.py` (33 entradas dañadas o raras en una corrida), `tests/test_ci.py`,
  `tests/test_lanzadores.py`, `tests/test_previa.py`, `tests/test_cifrado_primitivas.py` (vectores de los RFC),
  `tests/test_cifrado.py`, `tests/test_cifrado_salida.py`, `tests/test_oficina.py` (con `CONFIGPARSER_AGE`, prueba
  cruzada con `age` real en las dos direcciones), `tests/test_codigo3.py`, `tests/test_cierre.py` y
  `tests/test_kit.py`.
- **Comprobación:** `python tools/ci_local.py` (suite, selftest, entrega armada dos veces e idéntica, `check`,
  `process` y una corrida cifrada desde la entrega extraída en una ruta con espacios y acentos). El CI de GitHub lo
  corre en Linux y Windows con Python 3.8 y el actual y arma y prueba el kit en Windows.
- **1.6.1** (`docs/ARQUITECTURA.md` §20.8): `tests/test_motivos.py`, `tests/test_traza.py`,
  `tests/test_diagnostico*.py`, `tests/test_parche*.py`, `tests/test_armar_parche.py`, `tests/test_perfil.py`,
  `tests/test_modo_script.py`, `tests/test_previa_161.py`, `tests/test_marca.py`, `tests/test_windows_161.py` (los
  arreglos de Windows simulados en cualquier sistema), `tests/test_sin_espanol.py` (detector de español visible en 0, lista cerrada de palabras de los nombres y textos del código),
  `tests/test_columnas_ingles.py`, `tests/test_textos_ingles.py`,
  `tests/test_nombres_ingles.py` (nombres del kit, del parche, del historial y del diagnóstico)
  y `tests/test_documentos_161.py` (los textos citados en `README.txt` y la guía existen en el código; §7 igual a
  `ARQUITECTURA.md` §3).
- **Suite:** 1020 pruebas en la 1.6.1 (en Linux se omiten 12); la 1.8.0 agrega las de cada tarea y la corre completa GitHub:
  `python3 -m unittest discover -s tests -t .`. CI: la matriz Linux y Windows con Python 3.8 y 3.x corre
  `tools/ci_local.py`; el trabajo `kit` arma el kit en Windows y corre `check.cmd` y `process.cmd` con cifrado
  con `python\` y `python38\`, buscando «Encryption: export.zip.age».
- **Validación con datos reales:** solo en la máquina del arquitecto, con reportes de clientes que nunca suben al
  repositorio. Las copias se borran al terminar. En la 1.1.0 se confirmó de forma independiente que cada FW-01 es
  realmente any-any y que cada FW-03 está realmente cubierta. En la 1.2.0, con los mismos reportes: las 47 tablas
  y los Excel de la ACP salen idénticos a la 1.1.0 (salvo la cadena de versión); el inventario no tiene
  direcciones inválidas ni duplicados; con seudonimización no queda ninguna IPv4 real en el paquete.

## 12. Proceso de desarrollo

- **Arquitecto** (Claude, en la máquina del propietario): diseña (`docs/ARQUITECTURA.md`), escribe los encargos,
  audita código y pruebas, valida con datos reales locales y es el único que hace push a `main`.
- **Implementador** (Claude Code sin interfaz, en un contenedor de desarrollo aislado): trabaja en una rama
  `feat/*`, hace commits pequeños en español y entrega un informe. No tiene push (la URL de push está desactivada
  a propósito), ni `gh`, ni red.
- **Ramas:** una rama de trabajo por ronda. Tras integrarla en `main`, se borra; en GitHub solo existe `main`. Se
  purgan los temporales y las entregas reemplazadas.
- **Repositorio público:** antes de cada push se revisa `git log -p` completo buscando nombres de clientes, rutas
  personales, correos e IP públicas reales. Las pruebas solo usan rangos privados o de documentación
  (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`).

## 13. Cómo extender

- **Nuevo comando o plataforma:** un parser con `@register((familias), 'firma')` (o `@_p2` si no está validado)
  en el módulo de su familia en `motor/netcap/parsers/`, que llene el modelo del equipo.
  Si alimenta una tabla nueva, se declara en `TABLE_COLUMNS`/`TABLE_DESCRIPTIONS`. Requiere una muestra
  sintética y marcar `validated` solo si se probó con salida real.
- **Nueva fuente para el inventario de IP:** se agrega un bloque en `inventario_ip_rows` que lea la tabla (nunca
  el modelo ni la fuente) con un rol nuevo, su documentación en `COLUMN_LABELS['role']` y su prueba con resultado
  esperado.
- **Nueva verificación:** se agrega al catálogo (ID, texto, recomendación), al método correspondiente de
  `CheckEngine` (`add` y `cover`) y a la documentación. Toda verificación de ausencia exige la configuración
  completa.
- **Nuevo módulo de Netcap:** archivo en `motor/netcap/`, su lugar en el orden de capas, una línea en cada rama de
  la fachada con el alias `_m_<módulo>` y el alias en `_reexportar(...)` (paso a paso en `ARQUITECTURA.md` §16.6;
  `tests/netcap/test_estructura.py` lo verifica).
- **Nuevo tipo de archivo:** un manejador con el contrato de §6.6, registrado en `external_handlers` por el
  orquestador. Netcap no debe conocer el formato.
- **Siempre:** respetar §7; ningún dato real en pruebas ni documentos; regresión de tablas contra la versión
  anterior.

## 14. Limitaciones conocidas

- El PDF de la ACP no dice si una regla está habilitada; se depende de la marca "(disable)" en el nombre.
- FW-02 requiere los contadores de la CLI. FL-05 es inferido: depende de que el CSV cubra a todos los destinos y
  un periodo representativo, y cruza por nombre exacto de regla.
- FQDN, geolocalización, usuarios y objetos desconocidos quedan sin resolver. La regla se evalúa con lo demás y, si con
  ellos podría dar un hallazgo, la cobertura la nombra (`partly evaluated`).
- Un secreto de 4 a 7 caracteres pegado a letras o dígitos no se redacta (por diseño, para evitar falsos
  positivos).
- El lector PDF no tiene tope de descompresión. No hay OCR. El truncado de celdas del Excel ACP se mide antes de
  transformar.
- **Inventario de IP:** solo entra lo que ya está en una tabla. No aparecen el `standby ip` de IOS sin
  `show standby brief`, las IP en descripciones u otros textos libres, ni las de `acl_entries` y `policy_rules`
  (no son fuentes). Una dirección real con forma de máscara (`192.0.0.0`, `224.0.0.0`) se excluye cuando aparece
  sola. En `mgmt_plane`, una cadena con forma de IPv4 que no lo es contaría. La utilidad de los roles con
  capturas CLI reales aún no se valida (las primeras pruebas reales fueron solo con PDF de ACP).
- Con IP reales por defecto, el revisor del cliente debe leer el aviso antes de enviar; si no puede enviar las
  IP, vuelve a correr con `pseudonymize = yes` (1.6.1; `seudonimizar = si` en la 1.6.0).
- Seudonimización: solo IPv4. Prefijo de 24 bits (colisiones posibles con miles de /24). No oculta hostnames ni
  descripciones. El orden de las filas se calcula con las IP reales, así que deja ver su orden relativo.
- `clock_offset_s` solo se mide con una referencia de hora con zona explícita en la captura (D27); sin ella queda
  vacío. El sello del encabezado o del nombre del archivo marca el inicio de la captura: el tiempo que pase hasta `show clock` cuenta como desfase, así que conviene capturar `show clock` al inicio o usar la anotación o el sello por línea.
  Un Ctrl+C después de escrito el paquete sale con código 1.
- **`show tech-support`:** solo Cisco (`cisco`). Las secciones sin parser no aportan datos y su salida no se
  publica salvo la lista de permitidos; un secreto que una bitácora (`show logging`) muestre fuera del inicio de la
  línea no se redacta por regla; se tapa como candidato si sigue a una palabra clave. Si el prompt final de una captura sin
  prompt inicial no coincide con el nombre de `show version` (p. ej. un nombre recortado), ese prompt queda como
  salida de la última sección. Cada sección sin parser deja un archivo de dos líneas en `raw_sanitized/`.
- Probado con Python 3.8 (3.8.20 en Linux, 3.8.10 portátil en Windows), 3.13 y 3.15.2 portátil. El kit trae
  Python solo para Windows de 64 bits. Windows de 32 bits no se soporta y, desde la 1.8.0, correr en Linux tampoco: el CI lo
  sigue probando, pero nada de eso se promete al cliente.
- **Cifrado (1.6.0):** solo destinatarios X25519 (sin llaves post-cuánticas, frase de paso, llaves SSH ni
  complementos de age). Con una sola llave, si se pierde su llave privada nadie puede abrir la salida (la consola lo
  avisa). `export/` y `export.zip` quedan en claro en el equipo del cliente para su revisión. Cifrado en Python
  puro: unos 18 MB por segundo (medido el 2026-12-05, `docs/GUIA_CAMPO.md`); memoria pico 173 MB con 46 archivos
  (2026-12-06).
- **Windows (1.6.1, EN-L):** la carpeta del kit debe tener menos de 190 caracteres de ruta (si no, `PRE-01`,
  `PRE-02` y el diagnóstico piden moverla; los `.cmd` no dicen el largo); un archivo tomado por otro programa se
  reintenta 5 veces con 1 s; una corrida cortada con la X solo limpia el `export\` sin `export.zip` de la corrida más
  reciente (`PRE-12`), y en un sistema de archivos sin candados no se detecta. La suite pasó en Windows 11 con Python
  3.13, 3.15.2 y 3.8.10; no se probó en Windows 10, en carpetas de red reales ni con antivirus que bloqueen el kit.
  El aviso de carpeta sincronizada es una heurística por nombres y variables.
- **Secretos por contexto (1.6.1, §20.10 de la arquitectura):** no se reconoce una clave sola, sin palabra que la
  anuncie; una palabra que no está en la lista (`ppk`, `salt`, `acceso`, `frase`); una palabra común buscada con un
  filtro (`| include …`); un valor con forma de nombre donde se espera un nombre o tras una palabra compuesta como
  `CLAVE_WIFI`; ni un número donde va un número de llave. Tapa de más la palabra que sigue, en un comentario o en una
  salida, a un nombre escrito igual que una clave (`LLAVE`).
- **1.8.0:** lo que puede engañar a quien lee el reporte está en `docs/GUIA_CAMPO.md`, «Limits», ordenado por gravedad; el
  detalle interno y las muestras reales que faltan, en `docs/netcap/SUPUESTOS.md`; el resto, en `ARQUITECTURA.md` §21.19.
- **Código 3 (1.6.0):** una coincidencia en tablas, reportes, Excel, HTML, manifiesto o en un nombre de archivo no
  se atribuye a un archivo de entrada: entonces no hay «What to do» y la consola pide avisar al equipo del proyecto.

## 15. Estado y versiones

| Versión | Contenido | Estado |
|---|---|---|
| 1.0.0 | Unificación: orquestador, paquete único, PDF ACP → Excel | Retirada; tenía una fuga heredada de redacción |
| 1.1.0 | Netcap 1.4.0 + ACP 1.2.0: ACP evaluada como equipo virtual, FL-05, corrección de la frontera de redacción, objetos simples como literales | Reemplazada por la 1.2.0 |
| 1.2.0 | Netcap 1.5.0 + ACP 1.2.0: **IP reales por defecto** (D20) y tabla **`ip_inventory`** (D21) | Reemplazada por la 1.3.0 |
| 1.3.0 | Netcap 1.6.0 + ACP 1.2.0: **`show tech-support` por secciones** (D22–D24, estado `tech_section`) y motivo de cada archivo omitido en la consola (D25) | Reemplazada por la 1.4.0 |
| 1.4.0 | Netcap 1.7.0 + ACP 1.2.0: Netcap en el **paquete `motor/netcap/`** (51 módulos por capas; `netcap_parser.py` queda como fachada), sin cambios de comportamiento; huella del programa sobre fachada y paquete | Reemplazada por la 1.5.0 |
| 1.5.0 | Netcap 1.8.0 + ACP 1.2.0: **configuración filtrada** (D26), **referencia de hora de la captura** (D27), CSV no reconocido omitido (D28), **LSDB de OSPF sin duplicados** (D29), comandos abreviados (D30) | Reemplazada por la 1.6.0 |
| 1.6.0 | Netcap 1.9.0 + ACP 1.2.0, **listo para sitio**: nombres acotados (D39), fallas de escritura (D40), entradas dañadas (D41), CI (D42), **lanzadores y Python del kit** (D43), **verificación previa y `check`** (D44), **salida cifrada en formato age** y código 4 (D45), código 3 con qué hacer (D46), **cierre de sitio** (D47), **kit de campo** (D48) | Entregada al cliente; la reemplaza la 1.8.0, desde cero |
| 1.6.1 | Netcap 1.9.1 + ACP 1.2.0 (14-12-2026): **todo lo visible en inglés**, también los nombres de archivos y carpetas, mecanismo de parches (`parche/`, `tools/armar_parche.py`, garantía 12), **`diagnose.cmd`**, 50 códigos de motivo `PRE`, `CFG`, `COR` y `PAR`, traza técnica y `last_error.txt`, marca de corrida en curso y corrida cortada (`PRE-12`), aviso de carpeta sincronizada o de red, capturas sin prompt (161-H, 161-I), arreglos de Windows (EN-L) | Reemplazada por la 1.8.0; no se entregó al cliente |
| 1.8.0 | Netcap 1.10.0 + ACP 1.2.1 (28-12-2026), **kit completo que reemplaza a la 1.6.0 del cliente**: `partly evaluated` cuando la fuente no está entera, secretos por contexto, equipos con el mismo nombre por separado, 53 verificaciones (R-06 a R-12), tabla `tunnels`, dominio `THIRD-PARTY`, solo Windows | Actual |

## 16. Glosario

| Término | Significado |
|---|---|
| FMC | Cisco Firepower Management Center: administra los FTD |
| FTD | Cisco Firepower Threat Defense: firewall; su motor de ACL es LINA |
| ACP | Access Control Policy del FMC: reglas ordenadas con zonas, redes, puertos, aplicaciones, usuarios, IPS y registro |
| htmldoc | Generador de PDF que usa el FMC para sus reportes |
| Equipo virtual | `acp-<política>`: representa una política del PDF para evaluarla una vez |
| Sombreado | Una regla que nunca coincide porque otra anterior cubre todo su tráfico (FW-03); redundante si tienen la misma acción, conflicto si no |
| Dominio | Clasificación de una red: IT, OT, OT-DMZ, MGMT, EXTERNAL, UNKNOWN (`DESCONOCIDO` hasta la 1.6.0) |
| Redacción | Reemplazo de un secreto por `<REDACTED:tipo>` |
| Seudónimo | `N<6 hex>.<octeto>` en lugar de una IPv4 (opcional desde 1.2.0) |
| Inventario de IP | Tabla `ip_inventory`: cada IPv4 conocida por equipo, rol y contexto, con su evidencia |
| `source_ref` | Evidencia `archivo:línea` (o `archivo.pdf:p.N`) |
| Código de motivo | `PRE-nn`, `CFG-nn`, `COR-nn` o `PAR-nn`: dice por qué se detuvo o avisó una corrida o un parche (1.6.1) |
| Marca huérfana | `output/IN_USE.txt` de una corrida que no terminó (ventana cerrada con la X); la siguiente avisa con `PRE-12` |
| Compuerta | `parche/compuerta.py`: reemplaza los puntos de entrada mientras un parche se aplica o revierte |
| Modo guion | Lectura de un `.txt` sin prompts como si cada comando conocido tuviera prompt (`script_without_prompts`) |
