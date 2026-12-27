# ConfigParser: arquitectura unificada

Versión del documento: 1.8.0 (28 de diciembre de 2026; §13 para ConfigParser 1.1.0, §14 para la 1.2.0, §15 para la
1.3.0, §16 para la 1.4.0, §17 para la 1.5.0, §18 para la 1.6.0, §19 y §20 para la 1.6.1, §21 para
la 1.8.0). Autor: arquitecto del proyecto.
Este documento es el contrato de diseño. Cualquier desviación se consulta con el arquitecto antes de implementarla.

**Nombres.** §1 a §12 y §19 a §21 describen el producto actual, con sus nombres en inglés (§20.9). §13 a §18 cuentan cada
versión tal como salió y conservan los nombres que tenía entonces (`procesar.py`, `entrada/`, `salida/`, `opciones.ini`,
`resumen.md`…). La tabla de equivalencias de la 1.6.0 a la 1.6.1 está en `CHANGELOG.md`.

## 1. Objetivo

Unir dos herramientas independientes en un solo producto que el cliente ejecuta en **su** equipo con una sola
instrucción, sin banderas:

```
python process.py
```

(en Windows, doble clic en `process.cmd`). El producto procesa las salidas de comandos que pedimos al cliente y el PDF de la
Access Control Policy del FMC, y entrega un solo paquete revisable (`export.zip`).

Motores de origen:

| Motor | Versión de origen | Qué hace |
|---|---|---|
| `netcap_parser.py` | 1.2.5 | Capturas de texto, Word, RTF, CSV de eventos del FMC y RANCID → redacción de secretos, tablas, hallazgos, Excel, HTML, `export.zip`, autochequeo de secretos |
| `fmc_acp_pdf_a_excel.py` | 1.1.0 | PDF "Access Control Policy Report" del FMC → Excel de reglas, objetos, Variable Sets y configuración, con validación |

## 2. Decisiones (tomadas con el propietario)

| # | Decisión | Motivo |
|---|---|---|
| D1 | Un solo punto de entrada, `process.py`, sin banderas ni diálogos | Lo más sencillo para el cliente |
| D2 | Entradas en `input/` junto al script; resultado en `output/<AAAAMMDD_HHMMSS>/` | Predecible con doble clic o desde cualquier carpeta; cada corrida en su carpeta, nunca se sobrescribe |
| D3 | **Paquete único**: los PDF de ACP se convierten dentro de la misma corrida de Netcap y su Excel va en `export/acp/`, cubierto por el autochequeo de secretos, el manifiesto y `export.zip` | Un solo entregable y una sola garantía de no-fuga |
| D4 | ~~Las reglas del ACP **no** alimentan todavía las verificaciones FW de Netcap~~ — **reemplazada en la 1.1.0 por D11-D19 (§13)** | Fase 2 (ver §12 y §13) |
| D5 | ~~Seudonimización de IPv4 **activa por defecto**~~ — **reemplazada en la 1.2.0 por D20 (§14)**: por defecto el paquete lleva las IP reales; con `pseudonymize = yes` se seudonimiza todo el paquete, también el Excel de ACP, con el mismo seudónimo para la misma IP | Pedido del propietario (inventario de IP) |
| D6 | Pausa "Press Enter to close..." al terminar, solo si stdin y stdout son una consola interactiva | Con doble clic la ventana no se cierra sola; en automatización no bloquea |
| D7 | Ajustes opcionales en `config/`, detectados por nombre exacto; si un archivo no existe, se ignora | Sin banderas, pero configurable por nosotros antes de entregar |
| D8 | Sin comparación automática de reportes ACP en el flujo del cliente | El propietario no la eligió; el código de comparación se conserva en el motor |
| D9 | El repositorio es **público**: no contiene datos de clientes, nombres de clientes, PDFs reales ni capturas reales | Pedido del propietario: público con documentos limpios |
| D10 | Solo biblioteca estándar, Python 3.8 o posterior | Hereda la restricción más estricta (Netcap) |

## 3. Garantías que se conservan (no negociables)

Heredadas de Netcap y extendidas a todo el producto, incluido el orquestador y el motor ACP:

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

La lista es la misma que la de `docs/CONTEXTO_IA.md` §7, con la misma numeración (una prueba compara las dos).
La 1.6.0 (§18) no la cambió: agregó que **la salida puede salir cifrada** (D45). Con `config/age_recipients.txt`,
`export.zip` se cifra en formato age para una o dos llaves públicas, sin programa externo; `export/`, `export.zip`,
`local_only/` y la llave de seudónimos quedan en el equipo sin cifrar, y el determinismo (garantía 6) se mide sobre
`export.zip`. La verificación previa y `check` escriben solo dentro de `output/` (garantía 3). La 1.6.1 agrega la
12 y precisa la 1 (`parche/`), la 4 (el paquete de diagnóstico) y la 5 (compuerta, aplicador y `diagnose.py`). La
3 habla de la corrida: el aplicador de parches escribe en la carpeta del kit (el programa y `patch_history/`) y
se rige por la 12. La 1.6.1 precisa además la 4: el secreto se decide por contexto (§20.10). La 1.8.0 agrega la 13
(§21.4 y §21.6) y dice cómo se cumple la 8: cada regla se lee dos veces, con lo entendido y con lo desconocido como
cualquier cosa (§21.7).

## 4. Estructura del repositorio

```
ConfigParser/
├── process.py                  # punto de entrada (delgado: valida Python y llama al orquestador)
├── process.cmd, process.sh     # 1.6.0 (D43): lanzadores (los .sh, sin soporte desde la 1.8.0); buscan Python 3.8+
├── check.py, .cmd, .sh         # 1.6.0 (D44): verificación previa y corrida sintética
├── diagnose.py, .cmd, .sh      # 1.6.1 (D79-D81): diagnóstico autónomo
├── diagnose_templates.py       # 1.6.1 (D81): plantillas de huecos tipados del diagnóstico
├── motor/
│   ├── __init__.py             # versión del producto (__version__)
│   ├── orquestador.py          # flujo sin banderas (§6): config, verificación previa, cifrado, cierre de sitio
│   ├── previa.py               # 1.6.0 (D44, D45): copia, escritura, espacio, destinatarios, captura sintética
│   ├── motivos.py              # 1.6.1: catálogo de los 50 códigos de motivo (§20.3)
│   ├── marca.py                # 1.6.1: output/IN_USE.txt, corrida en curso (§20.4)
│   ├── ubicacion.py            # 1.6.1 (D85): aviso de carpeta sincronizada o de red
│   ├── diario_parches.py       # 1.6.1 (D73): parche a medias
│   ├── traza.py                # 1.6.1 (D77, D77b, D78): traza técnica y last_error.txt
│   ├── consola.py              # local_only/console.txt (D47)
│   ├── diagnostico_completo.py # 1.6.1 (D80, D81): parte del diagnóstico que necesita la copia íntegra
│   ├── cifrado.py              # 1.6.0 (D45): formato age v1 (X25519), autoprueba y verificación de ida y vuelta
│   ├── cifrado_primitivas.py   # 1.6.0 (D45): X25519, HKDF-SHA256, ChaCha20-Poly1305 y bech32 en Python puro
│   ├── manejador_acp.py        # adaptador entre Netcap y el motor ACP (§7, §13)
│   ├── acp_politica.py         # 1.1.0: reporte ACP -> política normalizada para las verificaciones (§13)
│   ├── netcap_parser.py        # Netcap: fachada que carga y reexporta el paquete netcap/ (§16)
│   ├── netcap/                 # paquete de Netcap (1.10.0): 83 módulos ordenados por capas (§16)
│   │   ├── __init__.py         # solo docstring (igual en cada subpaquete)
│   │   ├── constantes.py, esquema.py, util.py, …, pipeline.py, selftest.py, cli.py
│   │   ├── redaccion/          # reglas, redactor y autochequeo de secretos
│   │   ├── parsers/            # registro de parsers y un módulo por familia o grupo
│   │   ├── politicas/          # vistas de reglas y políticas de la ACP
│   │   ├── verificaciones/     # motor de verificaciones
│   │   └── salidas/            # exportador, reportes, Excel y HTML
│   └── fmc_acp.py              # motor ACP (de fmc_acp_pdf_a_excel.py 1.1.0 → 1.2.0)
├── parche/                     # 1.6.1 (D66-D76): no va en la entrega; va en el zip del parche
│   ├── APPLY_PATCH.cmd, apply_patch.sh
│   ├── PARCHE.plantilla.txt    # sale como PATCH.txt
│   ├── compuerta.py            # reemplaza los puntos de entrada mientras se aplica o revierte
│   ├── aplicador/              # sale como applier/
│   └── bases/                  # huellas de las versiones que acepta un parche
├── input/.gitkeep              # vacía; el cliente deja aquí sus archivos
├── config/
│   ├── README.txt              # qué archivo hace qué
│   ├── options.ini             # valores por defecto comentados
│   ├── zones_map.example.csv, networks_map.example.csv, lifecycle.example.csv
│   ├── age_recipients.example.txt     # 1.6.0 (D45): solo comentarios; el real no se versiona
│   └── expected_devices.example.txt   # 1.6.0 (D47)
├── README.txt                  # guía del cliente (se entrega)
├── README.md                   # guía del repositorio y del desarrollador
├── CHANGELOG.md                # historial del producto unificado
├── docs/
│   ├── ARQUITECTURA.md         # este documento
│   ├── CONTEXTO_IA.md          # resumen para agentes de IA
│   ├── CIFRADO.md              # 1.6.0: llaves, ensayo y descifrado (oficina)
│   ├── GUIA_CAMPO.md           # 1.6.0: guía de campo (va en la entrega como FIELD_GUIDE.txt)
│   ├── CONSTANCIA_CIFRADO.txt  # 1.6.0: constancia de cifrado (va en la entrega como ENCRYPTION_RECORD.txt)
│   ├── netcap/                 # especificación, supuestos, changelog e informes de Netcap (limpios)
│   └── acp/                    # explicación para auditoría y cambios del motor ACP (limpios)
├── tests/
│   ├── netcap/                 # test_netcap_parser.py, test_estructura.py (paquete, §16), test_nombres.py (D39),
│   │                           # samples/, fixtures, selftest_output.txt
│   ├── acp/                    # pruebas del motor ACP + fixture sintético + verificacion/ (indep*.py, tokens.py)
│   ├── test_orquestador.py     # pruebas del flujo completo
│   └── test_*.py               # inventario de IP, entrega y una batería por decisión (§18.6, §20.8)
├── tools/
│   ├── armar_entrega.py        # arma dist/ConfigParser_v<versión>.zip y SHA256SUMS.txt
│   ├── armar_kit.py            # 1.6.0 (D48): kit de campo = entrega + Python embebibles (no se publica)
│   ├── armar_parche.py         # 1.6.1 (D67, D68): zip del parche
│   ├── buscar_espanol.py       # 1.6.1: detector de español visible (§20.9)
│   ├── terceros.json           # 1.6.0 (D48): versión, URL, SHA-256 y licencia de cada Python embebible
│   ├── ci_local.py             # 1.6.0 (D42): único guion de comprobación (local y CI)
│   └── llaves.py, descifrar.py # 1.6.0 (D45): oficina; generar llaves y abrir export.zip.age (no van en la entrega)
├── .github/workflows/ci.yml    # 1.6.0 (D42): ci_local en Linux y Windows con 3.8 y el actual; trabajo kit (D48)
├── .gitattributes              # 1.6.0 (D43): CRLF en *.cmd y LF en *.sh
└── .gitignore                  # input/*, output/, dist/, config real del cliente, llaves, __pycache__
```

`.gitignore` debe impedir que se suban: todo `input/` salvo `.gitkeep`; `output/`; `dist/`; en `config/`, todo salvo
`README.txt`, `options.ini` y `*.example.*` (los mapas reales describen la red de un cliente; tampoco se suben
`age_recipients.txt` ni `expected_devices.txt`); las llaves privadas (`*identidad*`) y las salidas cifradas (`*.age`).

No se usa ningún módulo llamado `configparser.py`: taparía el módulo estándar del mismo nombre.

## 5. Experiencia del cliente

Desde la 1.6.0 quien corre el producto suele ser el consultor, en un equipo del cliente y con el kit de campo
(§18.1; guía: `docs/GUIA_CAMPO.md`, que va en la entrega como `FIELD_GUIDE.txt`). Desde la 1.6.1 todo lo que ve está en
inglés: consola, opciones, valores de las salidas y nombres de archivos y carpetas (§20.9).

1. Copia a un disco local que no se sincronice con la nube (no Escritorio ni Documentos de OneDrive o similar) la
   entrega extraída (`ConfigParser_v1.8.0.zip`) o el kit de campo, con `config\` ya preparado (destinatarios del
   cifrado, equipos esperados, mapas).
2. Ejecuta `check.cmd` (solo Windows desde la 1.8.0): verificación previa y una corrida con una captura
   sintética. Debe terminar en «READY: this computer can process.» (código 0), con «Encryption: export.zip.age (N
   recipient…)» antes; si dice «Encryption: no», falta `config\age_recipients.txt`: se detiene y avisa al
   consultor responsable.
3. Copia los archivos (txt, log, docx, rtf, csv del FMC, PDF de la ACP) en `input\`. Puede usar subcarpetas.
4. Ejecuta `process.cmd` (con Python 3.8 o posterior también vale `python process.py`).
5. Lee el bloque «SITE WRAP-UP», recaptura lo que falte y vuelve a ejecutar; cada corrida crea una carpeta nueva.
6. Revisa con el cliente `output\<fecha_hora>\export\00_README_REVIEW.md` y se lleva `export.zip.age`,
   `export.zip.age.sha256` y `export.zip.sha256` (sin cifrado, `export.zip` y su `.sha256`).

Si algo falla, dicta el código de motivo (`ERROR [PRE-02]: …`, §20.3) y ejecuta `diagnose.cmd` (§20.7).

Consola (solo conteos, nombres de archivo, id de equipo y textos fijos, en inglés); corrida de las muestras de
`tests/netcap/samples/inputs` con un destinatario:

```
ConfigParser 1.8.0 (Netcap 1.10.0, ACP 1.2.1)
Python 3.15.2 (C:\...\python\python.exe)
Input: C:\...\input (30 files)
Configuration: options.ini, age_recipients.txt; pseudonymization: no (the package has the real IP addresses)
Pre-check: passed (intact copy: N files; free space: X MB)
... resumen de Netcap (archivos omitidos con su motivo, equipos, hallazgos, inventario de IP, verificación de
    secretos; «Processing file i of N» cada 5 s si la lectura tarda) ...
Package: C:\...\output\20261221_144511\export.zip
SHA-256: ...
Read export/00_README_REVIEW.md before sending
Encryption: export.zip.age (1 recipient)
SHA-256 (export.zip.age): ...
Take only export.zip.age, export.zip.age.sha256 and export.zip.sha256. export/ and export.zip stay unencrypted …
Warning [PRE-11]: only one recipient: if its private key is lost, nobody can open the output.

SITE WRAP-UP
------------
Devices processed: 25
Missing read-only commands: 272 on 22 devices (export/missing_commands.txt)
  lab-acc-01: 19
  ... (una línea por equipo, hasta 30)
Checks not evaluated: 872 of 1075
Files skipped or with errors: 3
  - 10_protected_rms.docx
  ...
Before you leave: capture again what is missing, copy it to input\ and run again; each run creates a new folder.
Press Enter to close...
```

Lo impreso queda también en `output\<fecha_hora>\local_only\console.txt` (D47).

## 6. Orquestador (`motor/orquestador.py`)

`process.py` solo hace: comprobar Python ≥ 3.8 (si no, mensaje, pausa y código 1) y llamar a
`orquestador.main()`, devolviendo su código con `sys.exit`.

Flujo de `main()`:

1. **Raíz** = carpeta de `process.py` (no la carpeta actual). **Cabecera**: versiones y, desde la 1.6.0 (D43),
   «Python <versión> (<ruta>)». Desde la 1.6.1 siguen el aviso de carpeta sincronizada (`PRE-09`, D85), el parche a
   medias (`PRE-07`, D73) y los nombres de la 1.6.0 (`CFG-11`, §20.9); los dos últimos detienen con código 1.
2. **Entrada**: si `input/` no existe, la crea, explica qué poner y sale con 1. Si no tiene archivos utilizables
   (se ignoran ocultos, `~$*`, `.gitkeep`), lo explica y sale con 1.
3. **Configuración** (`config/`), cada archivo opcional:

   | Archivo | Se pasa a Netcap como |
   |---|---|
   | `zones_map.csv` | `--zones` |
   | `networks_map.csv` | `--networks` |
   | `lifecycle.csv` | `--lifecycle` |
   | `logo.png` | `--logo` |
   | `options.ini` | sección `[general]`: `organization` → `--org-label`, `project` → `--project-label`, `pseudonymize = yes|no` (por defecto `no` desde la 1.2.0, D20) |
   | `age_recipients.txt` | no va a Netcap: lo lee la verificación previa (1.6.0, D45) |
   | `expected_devices.txt` | no va a Netcap: lo usa el cierre de sitio; se valida al leer `config/` (1.6.0, D47) |

   Un `options.ini` con una clave desconocida (`CFG-03`; si es de la 1.6.0, el texto nombra la nueva) o un valor
   inválido es error de configuración: mensaje claro y código 1. Los archivos `*.example.*` nunca se usan.
   **Verificación previa** (1.6.0, D44 y D45; §18.5): antes de crear la carpeta de la corrida, `previa.verificar` y
   `previa.destinatarios`. Si algo falla: texto fijo con la acción, código 1 y nada procesado; si no, «Pre-check:
   passed (intact copy: N files; free space: X MB)». Después se toma la marca de corrida en curso
   (`output/IN_USE.txt`, `PRE-08`, §20.4).
4. **Salida**: `output/<AAAAMMDD_HHMMSS>/` (si existe, sufijo `_2`, `_3`…). Nunca se reutiliza una carpeta.
5. **Llave de seudónimos persistente**: si la seudonimización está activa y existe `output/pseudonym_key.txt`,
   se pasa como `--pseudo-key-file`; si no existe, al terminar la corrida se copia ahí la llave generada
   (`local_only/pseudonym_key.txt`). Así la misma IP recibe el mismo seudónimo entre corridas. Esta llave **nunca** va
   en `export/` ni en `export.zip` (con ella se pueden revertir los seudónimos) y `README.txt` lo advierte. Sin
   seudonimización (el valor por defecto desde la 1.2.0) la llave no se crea, no se lee ni se valida; si existe de
   una corrida anterior, queda intacta.
6. **Ejecución**: construye las opciones de Netcap con su propio `build_arg_parser()` (para heredar valores por
   defecto y validaciones) y llama a la función de corrida de Netcap pasando el manejador ACP (§7). No se
   reimplementa nada de Netcap.
7. **Interrupción**: `KeyboardInterrupt` (y cualquier `BaseException` que no sea `SystemExit`) durante la corrida
   ejecuta la limpieza de emergencia de Netcap (`export/`, `export.zip`, `.sha256`) y sale con 1. Durante el cifrado
   hace lo mismo `orquestador._quitar_paquete`: el paquete en claro tampoco queda (1.8.0). Si la ventana se cierra o el equipo se
   apaga, no hay limpieza: la hace la corrida siguiente (§20.4).
8. **Resumen**: imprime el resumen (§5).
9. **Cifrado** (1.6.0, D45): con destinatarios y código 0 o 2, `export.zip` → `export.zip.age.tmp`, verificación de
   ida y vuelta y `export.zip.age` con su `.sha256`; si falla, se borra lo cifrado y el código pasa a 4. Sin
   destinatarios: «Encryption: no (there is no config/age_recipients.txt)».
10. **Cierre de sitio** (1.6.0, D47): con paquete (códigos 0, 2 y 4), el bloque «SITE WRAP-UP» al final; todo lo
    impreso desde la cabecera queda en `local_only/console.txt` si la carpeta de la corrida existe.
11. **Pausa**: si `sys.stdin` y `sys.stdout` son TTY, espera Enter (tolerando `EOFError` y `KeyboardInterrupt`).

`comprobar()` (`check.py`, D44) hace lo mismo sin `input/`: cabecera, `config/`, verificación previa y una corrida con
la `config/` real sobre una captura sintética (`lab-sw-01`) en `output/check_<fecha_hora>/` (`synthetic_input/` y
`result/`), con cifrado si hay destinatarios y sin cierre de sitio; con código 0 termina en «READY: this computer can
process.».

Códigos de salida del producto (0 a 3 son los de Netcap, sin cambios de significado; 4 es del producto desde la
1.6.0):

| Código | Significado |
|---|---|
| 0 | Todo procesado |
| 2 | Terminó con advertencias (archivos omitidos, comandos sin parser, ACP con validación ERROR, salidas derivadas no escritas —D40—, un error interno al procesar un equipo —§21.17—, etc.) |
| 1 | Error: Python viejo, `input/` vacía, configuración inválida (también `age_recipients.txt` y `expected_devices.txt`), nombres de la 1.6.0 (`CFG-11`), verificación previa fallida, falla de escritura común o disco lleno (D40), error interno fuera de los pasos de §21.17 o interrupción (también durante el cifrado) |
| 3 | El autochequeo encontró un secreto: no hay paquete; la consola lista los archivos de entrada implicados y qué hacer (D46) |
| 4 | Con `config/age_recipients.txt`: no se pudo cifrar o verificar `export.zip.age`; `export.zip` queda en claro y no hay `.age` (D45) |

## 7. Integración Netcap ↔ ACP

### 7.1 Punto de extensión en Netcap (`netcap_parser.py` 1.3.0)

Netcap sigue siendo dueño del descubrimiento de archivos, el SHA-256, la deduplicación, `files.csv`, el manifiesto,
la seudonimización, el autochequeo y el paquete. Se agrega un **punto de extensión por extensión de archivo**:

- `Options` acepta `external_handlers` (dict extensión → manejador; por defecto vacío). Sin manejadores, Netcap se
  comporta exactamente como 1.2.5 (un `.pdf` sigue siendo `skipped_unsupported`).
- En `process_file`, después del control de duplicados y antes del tratamiento de extensiones no soportadas, si la
  extensión tiene manejador: aplica `--max-file-mb`, llama `manejador.procesar(ruta, nombre)` y toma de la respuesta
  `status` (`parsed`, `skipped_unsupported`, `skipped_corrupted`, `error`), `message`, advertencias y una carga útil
  opaca que guarda en el `Run`. `info.kind` = `acp`.
- En `write_outputs`, **antes** del autochequeo: para cada carga útil, `manejador.escribir(carga, transformar)`
  devuelve `[(ruta_relativa, bytes)]`, y Netcap escribe cada una con `ex.binary('acp/<ruta>', datos)`.
  `transformar(texto)` aplica la misma seudonimización y el mismo `scrub_text` que Netcap aplica a su propio Excel
  (mismo orden, misma instancia de `Pseudonymizer`), para que una IP tenga el mismo seudónimo en todo el paquete y
  un secreto conocido que reaparezca en el PDF quede redactado.
- `_output_desc`, `summary.md`, `report.html`, `00_README_REVIEW.md`, el manifiesto y el resumen de consola
  incluyen los Excel de `acp/`: archivo PDF, política, reglas, objetos, variables y estado de validación.
- Validación ACP `ERROR` → `run.warn(...)` (código 2). `WARNING` (en el motor, `ADVERTENCIA`) → solo en el mensaje de `files.csv` y en el
  resumen. Excepción del motor ACP → el manejador la convierte en `skipped_corrupted`/`error` con mensaje sin
  contenido del PDF; nunca se propaga.
- El manifiesto agrega: `product` (`ConfigParser`), `product_version`, versiones de ambos motores y el SHA-256 de
  cada archivo `.py` del producto. `script_sha256` se conserva por compatibilidad (desde la 1.4.0 es la huella del
  programa: fachada y paquete, §16.8).
- `__version__` de Netcap pasa a `1.3.0`. Su línea de comandos (`--selftest`, `--input`, etc.) sigue funcionando
  para desarrollo y pruebas.

### 7.2 Motor ACP (`fmc_acp.py` 1.2.1)

Cambios mínimos; **no se toca** el lector PDF, la reconstrucción del diseño, la interpretación ni la validación:

- `XlsxBook` recibe un `transformar` opcional que se aplica a **toda** cadena antes de entrar a la tabla de cadenas
  compartidas (`_sid`), antes del control de truncado. Sin `transformar`, el resultado es idéntico byte a byte al
  de 1.1.0.
- `XlsxBook.to_bytes()` produce el .xlsx en memoria; `save()` lo usa y conserva la escritura atómica.
- `build_workbook(rep, out_path=None, transformar=None)` o una función hermana `build_workbook_bytes(...)` que
  devuelva los bytes sin tocar disco.
- La comparación (`--comparar`), la línea de comandos y el modo gráfico se conservan para desarrollo; el flujo
  del cliente no los usa.
- `__version__` pasa a `1.2.0`.
- **1.2.1 (1.8.0).** Una celda partida entre dos páginas puede continuar antes del encabezado repetido. El encabezado
  se compara con la página del encabezado anterior, no con la última fila, y se reconoce por su posición: está más
  arriba que todas las líneas de la tabla en esa página. Uno por debajo de ellas es de otra tabla con el mismo título.
  Los PDF que ya se leían bien dan lo mismo.

### 7.3 Manejador (`motor/manejador_acp.py`)

- `procesar(ruta, nombre)`: `parse_report` + `analyze`. Si la portada dice que no es un Access Control Policy
  Report (por ejemplo un NAT Policy Report), devuelve `skipped_unsupported` con el mensaje del motor ACP.
- `escribir(carga, transformar)`: un `.xlsx` por PDF, nombre `acp/<safe_name(nombre sin extensión)>.xlsx`;
  si dos PDF dan el mismo nombre, sufijo `_2`, `_3` determinista (por orden de nombre de archivo).
- Después de `analyze`, `_Tapador` pasa los textos por el lector de textos libres de las capturas; `claves(carga)` da a Netcap
  los valores tapados, solo en memoria. Los nombres se tapan igual en todos lados, porque las salidas se unen por ellos; el valor
  de un objeto que no es el nombre de otro, y un campo de regla que no se conoce, se leen como texto libre.
- Los nombres de archivo de salida también pasan por la seudonimización (un PDF llamado con una IP no la filtra).

## 8. Seudonimización

- Desactivada por defecto desde la 1.2.0 (D20, que reemplaza a D5): el paquete lleva las IP reales y lo avisa. En
  `options.ini`, `pseudonymize = yes` la activa con el comportamiento de la 1.1.0 (llave persistente, mapa local).
- Reglas de Netcap sin cambio: formato `N<6 hex>.<último octeto>`; no se reemplazan `127.0.0.1`, `0.0.0.0` ni
  máscaras/wildcards contiguas.
- El Excel de ACP usa la misma instancia: misma IP → mismo seudónimo en tablas, HTML, configuraciones y ACP.
- Rangos (`10.0.0.1-10.0.0.10`) y CIDR (`10.1.2.0/24`) del ACP se seudonimizan dirección por dirección; se debe
  probar que la notación queda legible.
- `local_only/pseudonym_map.csv` y la llave quedan fuera del paquete, como hoy.

## 9. Distribución

`tools/armar_entrega.py` (biblioteca estándar) genera, de forma reproducible:

- `dist/ConfigParser_v<versión>.zip` con **solo**: `process.*`, `check.*` y `diagnose.*` (`.py`, `.cmd`, `.sh`; D43, D44,
  D79), `diagnose_templates.py`, `motor/*.py`, `motor/netcap/**/*.py` (el paquete de Netcap, desde la 1.4.0), `input/`
  (vacía), `config/` (`README.txt`, `options.ini` y ejemplos), `README.txt`, `SHA256SUMS.txt`, `CAPTURE_COMMANDS.txt`
  (generado de `COMMAND_CATALOG`), `FIELD_GUIDE.txt` (`docs/GUIA_CAMPO.md`) y `ENCRYPTION_RECORD.txt`
  (`docs/CONSTANCIA_CIFRADO.txt`) (D48): 96 archivos en la 1.6.1 (84 en la 1.6.0).
- `SHA256SUMS.txt` con el SHA-256 de cada archivo, verificable con `Get-FileHash` en PowerShell; desde la 1.6.0 la
  verificación previa lo comprueba sola (salvo `config/`).
- No se entregan pruebas, muestras, documentación de desarrollo, `tools/`, `parche/`, `.github/`, `__pycache__` ni
  `config/age_recipients.txt`.
- Reproducible con un mismo intérprete: orden y fecha fijos (la del cierre de la versión), cada entrada marcada como
  de sistema Unix y `*.sh` con modo 755 aunque se arme en Windows. La compresión puede cambiar entre versiones de
  Python (3.15 comprime distinto que 3.8 y 3.13).

Kit de campo (1.6.0, D48): `tools/armar_kit.py --python <zip> [--python38 <zip>]` arma
`dist/ConfigParser_kit_v<versión>.zip` = entrega + `python/` (Python 3.15.2 embebible de Windows) + `python38/`
(3.8.10, para Windows anteriores a 10) + `LICENSES/` + un único `SHA256SUMS.txt` de todo el kit. No descarga nada:
acepta solo zip cuya huella esté en `tools/terceros.json` y rechaza el de la otra carpeta, uno sin `python.exe` o
`LICENSE.txt` y miembros de ruta absoluta, con unidad o con `..` (código 1, sin kit). El kit no se publica; las
llaves públicas se agregan al `config/` del kit extraído (`docs/CIFRADO.md`).

## 10. Repositorio público: limpieza

Antes del primer push se eliminan de **todo** el repositorio (código, documentos, pruebas, mensajes de commit):

- Nombres de clientes o de empresas reales (por ejemplo, el que aparece en la documentación de ACP 1.1.0), nombres
  de políticas, números de serie, nombres de archivo y conteos que identifiquen reportes reales. Se describen como
  "reportes reales de clientes (no incluidos en el repositorio)".
- Rutas personales (perfiles de usuario de Windows y sus carpetas), correos, IPs públicas reales.
- Las huellas SHA-256 publicadas de los scripts 1.1.0 / 1.2.5 dejan de ser vigentes: los documentos remiten a
  `SHA256SUMS.txt` de cada entrega.
- Las muestras de Netcap ya son sintéticas (`lab-*`, `example.com`, rangos de documentación): se conservan.

## 11. Pruebas y criterios de aceptación

1. **Regresión de Netcap**: `test_netcap_parser.py` y `--selftest` sobre `tests/netcap/samples` pasan sin fallas,
   igual que en 1.2.5 (solo cambian textos de versión). Sin manejadores, las tablas de las muestras son idénticas a
   las de 1.2.5.
2. **Regresión de ACP**: sin `transformar`, `to_bytes()` produce el mismo contenido que `save()` de 1.1.0.
3. **Fixture ACP sintético**: un PDF de Access Control Policy generado con htmldoc (el mismo generador que usa el
   FMC) a partir de datos inventados, con IPs de rangos de documentación, que el motor lea con validación `OK`.
   Si no se logra en un esfuerzo razonable, se informa y se cubre con pruebas sobre `ParsedReport` construido a mano.
4. **Orquestador**: `input/` inexistente o vacía; detección de cada archivo de `config/`; `options.ini` inválido;
   carpeta de salida nueva por corrida; llave persistente reutilizada (mismo seudónimo entre dos corridas); pausa
   desactivada sin TTY; códigos 0/1/2/3; Ctrl+C simulado deja `export/` y `export.zip` vacíos.
5. **Paquete único**: con PDF ACP + capturas, `export/acp/*.xlsx` existe, está en el manifiesto y en `export.zip`;
   una IP presente en capturas y en el ACP tiene el mismo seudónimo en ambos; un PDF NAT queda
   `skipped_unsupported`; un secreto conocido de las capturas inyectado en una celda ACP hace fallar el autochequeo
   (código 3, sin paquete).
6. **Garantías**: búsqueda estática en `process.py`, `check.py`, `diagnose.py`, `diagnose_templates.py`, `motor/` y
   `parche/` sin `subprocess`, `socket`, `urllib`, `eval(`, `exec(`, `pickle`, `ctypes`, `__import__`, `os.system`.
7. **Compatibilidad**: sintaxis válida para Python 3.8 (`ast.parse(..., feature_version=(3, 8))`); desde la 1.6.0 la
   suite completa corre también con 3.8 (`tools/ci_local.py` y CI).
8. **Windows**: el arquitecto corre la entrega en Windows 11 antes de aprobar; desde la 1.6.0, `tools/ci_local.py`
   con 3.13 y con los Python portátiles 3.8.10 y 3.15.2, y el kit real extraído en una ruta con espacios y acentos.
9. **1.6.0** (§18.6): una batería por decisión (nombres, escritura, robustez, CI, lanzadores, verificación previa,
   cifrado, oficina, código 3, cierre de sitio, kit) y `tools/ci_local.py` como único guion de comprobación: suite,
   selftest, entrega armada dos veces (zips idénticos), `check` y `process` desde la entrega extraída en una
   ruta con espacios y acentos, y una corrida cifrada que `tools/descifrar.py` abre. El flujo
   `.github/workflows/ci.yml` lo corre en Linux y Windows con 3.8 y el actual, y arma y prueba el kit en Windows.
   El trabajo «kit» corre los lanzadores con un destinatario de prueba, descifra el `export.zip.age` y lo compara
   con el `export.zip`, dos veces: con `python\` y con `python38\` (`CONFIGPARSER_PYTHON`).

## 12. Fase 2 (fuera de la 1.0.0)

- Reglas del ACP → `policy_rules` de Netcap para que FW-01..FW-12 evalúen el FTD. **Hecho en la 1.1.0 (§13).**
- Cruce de eventos de conexión del FMC con las reglas del ACP (reglas sin uso, reglas sombra). **Hecho en la 1.1.0
  (FL-03 con el PDF y FL-05, §13).**
- Comparación automática de reportes ACP de la misma política y `--diff` automático contra la corrida anterior.
  Sigue fuera de alcance.

## 13. Fase 2: la ACP del FMC dentro de las verificaciones (ConfigParser 1.1.0)

Diseño del arquitecto del 3 de diciembre de 2026. Reemplaza la decisión D4. Netcap pasa a 1.4.0; el motor ACP
(`fmc_acp.py` 1.2.0) no cambia. Las notas de implementación están en §13.7.

### 13.1. Objetivo

1. Las reglas del PDF "Access Control Policy Report" se evalúan con las mismas verificaciones de firewall que hoy
   se aplican a `show access-control-config` del FTD: FW-01, FW-03, FW-04, FW-05, FW-06, FW-09 y FW-10.
2. Se cruzan con los eventos de conexión del FMC (CSV): FL-03 reconoce las reglas any-any del PDF y una
   verificación nueva, **FL-05**, señala las reglas sin conexiones en los eventos exportados.

Fuera de alcance: comparación automática de reportes ACP y `--diff` automático.

### 13.2. Hechos medidos en reportes reales (reportes de clientes no incluidos en el repositorio; solo estructura)

- El encabezado de cada regla es `N: <nombre>`. **El reporte no indica si la regla está habilitada.** Una parte importante de las reglas
  lleva "(disable)" en el nombre (convención de los administradores; coincide con `fmc_acp._DISABLE_MARK`).
- Redes: 85 % son referencias a objetos (`Network`, `Object Groups`); los objetos contienen IP, CIDR, rangos
  `a.b.c.d-e.f.g.h`, FQDN y, en grupos, nombres de otros objetos (algunos nombres empiezan con una IP, p. ej.
  `10.1.1.1_srv`: un nombre se busca primero como objeto y solo después se interpreta como literal, con
  coincidencia exacta). Hay geolocalizaciones.
- Puertos: objetos `TCP (6)/443`, `TCP (6)/1-65535`, `ICMP (1)`; literales en la regla `TCP (6):443` y `TCP (6)`.
  Hay grupos de puertos y reglas con `Source Ports`.
- Zonas: nombres literales y grupos (`Object Groups`).
- Acciones: Allow, Block, Trust, Monitor (y las variantes Block with reset / Interactive Block del FMC).
- Registro: `Log at Beginning of Connection`, `Log at End of Connection`, `Send Events to Defense Center` con
  Yes/No; en muchas reglas los campos de registro no aparecen.
- Acción por defecto en `rep.config` (`Default Action`), p. ej. `Access Control: Block All Traffic`.
- Cada reporte trae los equipos destino (`rep.devices`).
- Varios reportes son versiones de la **misma política** en fechas distintas.

El implementador debe confirmar con el código del motor ACP cómo queda un campo ausente después de `analyze`
(clave ausente, `'-'` o `'any'`) y tratar los tres como "cualquiera".

### 13.3. Decisiones

| # | Decisión |
|---|---|
| D11 | **Una evaluación por política.** Cada política se evalúa una vez, en un equipo virtual `acp-<política>` (plataforma `cisco_fmc_acp`, `manager` = FMC, `hostname` = nombre de la política, destinos = `rep.devices`). Los hallazgos llevan ese `device_id`. |
| D12 | **Versión más reciente.** Si llegan varios PDF de la misma política (mismo `Name` y `Domain`), solo se evalúa el de `Last Modified` más reciente (si no se puede leer la fecha: fecha de creación del PDF; empate: nombre de archivo). Los demás generan su Excel pero no se evalúan; `files.csv` y el resumen dicen "reemplazada por <archivo>". |
| D13 | **La CLI gana.** Si un FTD capturado (plataforma `cisco_ftd`) cuyo hostname coincide (sin mayúsculas, nombre corto) con un destino de la política trae `show access-control-config` de la misma política, el PDF no se evalúa (se anota en cobertura y resumen). |
| D14 | **Reglas marcadas "(disable)"** (decisión del propietario): se evalúan, pero cada hallazgo de esas reglas baja a severidad **informativa** con la nota "regla marcada como deshabilitada en su nombre"; no participan en el sombreado (ni como cubridoras ni como cubiertas). La cobertura del equipo virtual dice cuántas hay y que el PDF no trae el estado habilitado. |
| D15 | **Lo no resuelto nunca es "any".** Solo un campo ausente o el literal `any` significan cualquiera. FQDN, geolocalización, objeto desconocido, valor negado (`!`), IPv6 o profundidad de grupos excedida → `unknown` (dominio DESCONOCIDO; nunca dispara FW-01; nunca cubre ni es cubierto). Los rangos IPv4 se convierten en CIDR exactos (`ipaddress.summarize_address_range`). Fase 2b (C7): si el campo trae además el literal `any`, el campo es any (any absorbe a lo no resuelto); lo no resuelto solo sigue sin ser any. |
| D16 | **Confianza:** hallazgos del PDF = `confirmado por config`, salvo que el dominio sea DESCONOCIDO o INFERIDO (`inferido`, como hoy). FL-05 siempre `inferido`. |
| D17 | **FL-05 (nueva):** "Regla sin conexiones en los eventos exportados del FMC" — recomendación "confirmar el uso y retirar la regla si no se necesita"; severidad baja (informativa si D14). Se evalúa solo para políticas evaluadas desde el PDF y solo si el CSV trae eventos de al menos un equipo destino. Solo reglas con registro activo (`Log at Beginning` o `Log at End` = Yes **y** `Send Events to Defense Center` = Yes); las demás no son evaluables (la cobertura las cuenta). La descripción incluye el número de eventos de los destinos y el periodo (mínimo `first_seen` – máximo `last_seen`). Con CLI hay contadores reales (FW-02): FL-05 no aplica. |
| D18 | **FL-03 con el PDF:** los nombres de las reglas FW-01 de una política se agregan a los de cada equipo destino (`host_key(destino)`), para que un flujo del CSV permitido por esa regla dispare FL-03. |
| D19 | **FW-02** no es evaluable desde el PDF (no trae contadores); la cobertura remite a FL-05. |

### 13.4. Diseño

#### 13.4.1 Conversión ACP → Netcap (`motor/acp_politica.py`, sin dependencias; toma de `netcap_parser` las listas compartidas)

Funciones puras sobre un `ParsedReport` ya analizado; sin E/S. Produce la política normalizada:

- `politica`, `dominio`, `ultima_modificacion`, `destinos`, `accion_por_defecto` (sin el prefijo
  `Access Control: `), referencias `(archivo, página)`.
- Por regla: número, nombre, sección/categoría, acción, marca "(disable)", zonas origen/destino (grupos
  expandidos), redes origen/destino (conjuntos de `IPv4Network` + `any` + `unknown`), puertos origen/destino
  (`(proto, lo, hi)` + `any` + `unknown`), registro `{dc, begin, end}` (ausente = No), política de intrusión,
  criterios de capa 7/identidad presentes (Applications, Application Filters, Users, URLs, VLAN Tags, ISE,
  Security Group Tag, Time Range, Source Tunnels), valores originales para mostrar y página.
- Expansión recursiva de objetos con tope de profundidad (8) y detección de ciclos; nombres primero, literales
  después (coincidencia exacta). Fase 2b (C6): los valores de un objeto simple (red, host, rango, puerto) son
  siempre literales; solo los miembros de un grupo se buscan primero como nombre de objeto, y un miembro que ya está
  en la pila de expansión se toma como literal si lo es (zonas: si hay una zona con ese nombre); si no, es ciclo.
  Desde la 1.8.0, `grupo(nombre, campo)` mira de qué tipo son los miembros: un grupo del mismo nombre pero de otro tipo
  no cuenta. Un objeto simple del tipo del campo manda sobre un grupo, y una zona declarada también (salvo un grupo de
  zonas que la contiene). Si hay varios grupos distintos con ese nombre y no hay uno solo que sea con seguridad del tipo,
  el valor queda `unknown` (`ambiguous object name (X)`): tampoco se elige por descarte, porque al reporte le puede faltar
  una definición. Una zona sin declarar con un grupo de tipo dudoso queda igual; si los miembros no dicen nada, el grupo
  se expande, porque los reportes no siempre declaran las zonas.
- Objetos para `objects.csv` (`kind`, `name`, `members`).

#### 13.4.2 Netcap 1.4.0

- **Punto de extensión:** el manejador puede exponer `politicas(carga)`. Después de procesar todos los archivos y
  antes de `finalize_device`, Netcap aplica D12 y D13 y registra un equipo virtual por política evaluada.
- **`build_rule_views`:** nueva rama `cisco_fmc_acp` → `build_acp_views(run, dev)`, que arma las vistas
  reutilizando `_new_view`, `NAce` y la resolución de dominios existente:
  - dominios por zona (`iface_domain`, buscando el mapa por equipo virtual, por cada destino y por `*`) y, si la
    zona no resuelve, por red (`networks_map`);
  - `services` desde los puertos; `any_any_ip` solo si acción de permiso, origen y destino `any`, puertos `any` y
    sin criterios de capa 7/identidad (las zonas no lo impiden, igual que con la CLI);
  - permiso = Allow o Trust; Monitor no es permiso ni termina la evaluación;
  - ACE para el sombreado: zona origen × zona destino × red origen × red destino × servicio, con `src_if`/`dst_if`
    = zona; tope `ACE_EXPANSION_CAP` (si se excede, la regla queda fuera de FW-03 y la cobertura lo cuenta);
    `conditional = True` (no puede cubrir) si la regla tiene criterios de capa 7/identidad o es Monitor; las
    marcadas "(disable)" no generan ACE.
- **Compuertas de las verificaciones:** `cisco_fmc_acp` entra en `FIREWALL_PLATFORMS` y en las compuertas de
  FW-03, FW-05, FW-06 y FW-09; FW-03 se evalúa con las ACE del PDF; `vconf` devuelve `confirmado por config` para
  vistas del PDF. Las verificaciones de plataforma (MG, ST, RT…) quedan "no aplica".
- **D14:** la rebaja a informativa y la nota se aplican en un solo lugar (no en cada verificación).
- **FL-05 y D18** en `evaluate_checks` / `CheckEngine.flows`. El catálogo pasa a 44 verificaciones.
- **Tablas:** `policy_rules` (valores originales unidos con `; `, `hits_*` vacíos, `source_ref` = `archivo.pdf:p.N`),
  `objects` y `devices` (fila del equipo virtual con `fuente_plataforma` = PDF ACP). Para filas del PDF, la
  "línea" de las referencias es la página; se documenta.
- **Seudonimización:** ningún nombre de archivo ni texto de `export/` puede llevar una IPv4 real (el `device_id`
  virtual se deriva del nombre de la política ya seudonimizado si hace falta).

#### 13.4.3 Manejador ACP

`politicas(carga)` devuelve la política normalizada de §13.4.1 (solo para reportes con validación distinta de ERROR;
un reporte con ERROR genera su Excel pero no se evalúa, y el resumen lo dice).

### 13.5. Pruebas y aceptación

1. Todo lo de la 1.0.0 sigue verde; sin PDF, las tablas de las muestras son idénticas a las de la 1.0.0.
2. Unitarias de `acp_politica.py`: grupos anidados, ciclo, profundidad, rango → CIDR, FQDN, geolocalización,
   negado, nombre que empieza con IP, objeto desconocido, IPv6, cada forma de puerto, zonas en grupo, campo
   ausente.
3. Fixture sintético v2 (htmldoc), con nombres genéricos e IPs de documentación o privadas, y un CSV de eventos
   sintético con los nombres de los destinos. Debe ejercitar, con resultados esperados explícitos por verificación:
   any-any IT→OT (FW-01 crítica) y any-any con Users/URL (no FW-01); objeto FQDN en destino (no FW-01); Telnet entre
   dominios (FW-04); Modbus IT→OT (FW-10); permiso sin registro (FW-05); permiso entre dominios sin IPS (FW-06);
   regla sombreada redundante y en conflicto (FW-03), una no sombreada por diferencia de zona y una no sombreada
   porque la anterior tiene capa 7; Monitor; Trust; regla "(disable)" con hallazgo informativo y fuera del sombreado;
   acción por defecto permisiva en una segunda política (FW-09); dos versiones de la misma política (solo la más
   reciente evaluada); regla con eventos y regla con registro sin eventos (FL-05) y una sin registro (no evaluable);
   flujo por la regla any-any (FL-03).
4. D13: FTD de muestra con `show access-control-config` de la misma política → el PDF no se evalúa.
5. Seudonimización y autochequeo cubren las tablas, reportes y Excel nuevos.
6. El arquitecto valida localmente con los reportes reales: tiempo, conteos por verificación y muestreo de
   hallazgos.

### 13.6. Versiones

ConfigParser 1.1.0; Netcap 1.4.0; motor ACP sin cambios de lógica (si hace falta tocarlo, 1.2.1).

### 13.7. Notas de implementación (1.1.0)

- **Campo ausente.** Después de `fmc_acp.analyze`, un campo de regla que no figura en el PDF es una **clave ausente**
  en `Rule.fields`; uno que figura sin valor es una lista vacía; `any` llega como el texto literal `any`. Los tres se
  tratan como "cualquiera" (`acp_politica.resolver_*`). El motor no produce `'-'` para los campos de regla.
- **Sin import de `acp_politica` en Netcap.** La política normalizada trae su propia clave de versión
  (`clave_version`, `base_version`) para D12; Netcap solo consume el diccionario que devuelve
  `manejador.politicas(carga)`.
- **Empate en D12.** Con la misma fecha, gana el último nombre de archivo en orden alfabético.
- **Dominio de una zona con varios destinos.** Si los destinos mapean la misma zona a dominios distintos, la regla
  lleva todos (conjunto de dominios, como en la CLI).
- **Cobertura del equipo virtual.** Una fila por verificación del catálogo (44): las de firewall con el motivo
  "evaluada desde el PDF (...)" (cuántas reglas y cuántas "(disable)"); FW-02 no evaluable (D19); FW-07 y FW-08 no
  aplican (sin NAT en el PDF); el resto "no aplica". Los equipos reales no reciben fila FL-05 (no aplica con CLI,
  D17), así que sus tablas no cambian.
- **Estado de cada PDF.** `files.csv` (mensaje), `resumen.md`, `reporte.html` y `00_LEEME_REVISION.md` (columna
  Evaluación de "Reportes ACP") y la consola ("Políticas ACP evaluadas: ...") dicen si cada política se evaluó, se
  reemplazó por una versión más reciente (D12), la evaluó la CLI (D13) o no se evaluó por validación ERROR.
- **Descripciones.** Los nombres de reglas van entre comillas. Hasta la 1.3.0 de Netcap era necesario (la frontera
  de la redacción trataba el punto como parte de un valor); desde la 1.4.0 la redacción reconoce un secreto seguido
  de cualquier signo, y las comillas quedan solo por legibilidad.

## 14. IP reales por defecto e inventario de IP (ConfigParser 1.2.0)

### 14.1. Objetivo

El propietario necesita armar un inventario de IP con lo que entrega el cliente. Para eso el paquete lleva las
direcciones reales, salvo que el cliente pida lo contrario, y una tabla nueva consolida todas las IPv4 que ya están
en las demás tablas.

### 14.2. Decisiones

| # | Decisión |
|---|---|
| D20 | **IP reales por defecto** (reemplaza D5). `seudonimizar` vale `no` por defecto (`config/opciones.ini` lo documenta). Con `seudonimizar = si` el comportamiento es exactamente el de la 1.1.0 (llave persistente `salida/llave_seudonimos.txt`, mapa en `local_only/`). Sin seudonimización la llave no se crea ni se usa; si existe, no se toca. La consola dice `seudonimización: no (el paquete lleva las direcciones IP reales)`; `00_LEEME_REVISION.md` y `reporte.html` (portada) llevan un aviso visible para el revisor del cliente (con seudonimización, el aviso dice lo contrario); el manifiesto ya decía `ip_addresses: reales\|seudonimizadas`. |
| D21 | **Tabla `inventario_ip`** (Netcap 1.5.0). Solo lee las tablas ya construidas (no agrega parsers ni cambia las otras 47). Una fila por (dirección, equipo, rol, contexto). Con seudonimización sale seudonimizada como las demás. |

### 14.3. La tabla `inventario_ip`

Columnas, en este orden: `ip`, `prefix_len`, `tipo` (`host` \| `red`), `rol`, `device_id`, `interfaz`, `vrf`, `mac`,
`red`, `dominio`, `detalle`, `tabla_origen`, `source_ref`.

- `host`: `ip` = la dirección, `prefix_len` = 32, `red` = la red conectada del mismo equipo que la contiene (de
  `interfaces`, dirección principal y secundarias con prefijo; la más específica, a igualdad la de la misma VRF), o
  vacío.
- `red`: `ip` = dirección de red, `prefix_len` = longitud, `red` = el mismo CIDR.
- `dominio`: el de la interfaz para las filas de `interfaces`; si no, por IP con `networks_map`; si no, el dominio
  conocido de la interfaz de la fila en el mismo equipo; si no, `DESCONOCIDO`. Desde la 1.8.0 gana la red más específica entre
  `networks_map` y las redes conectadas, primero las de la fila, luego las de su VRF, las del equipo y las de otros (§21.12).

| Tabla origen | Rol | Columnas |
|---|---|---|
| `interfaces` | `interfaz`, `secundaria`, `standby`, `vip` (host); `red_conectada` (red, también de cada secundaria con prefijo) | `ipv4`/`prefix_len`, `secondary_ips`, `standby_ip`, `vip`, `interface`, `vrf`, `domain` |
| `devices` | `gestion` | `management_ip` |
| `arp` | `arp` | `ip`, `mac`, `interface`, `vrf` |
| `neighbors` | `vecino`; HSRP/VRRP: `vip` (IP del grupo) y `standby` (`standby=<ip>` de `show standby brief`) | `neighbor_ip`, `local_interface`; `detalle` = protocolo y `remote_name` |
| `routes` | `next_hop` (host); `red_enrutada` (red, sin `0.0.0.0/0`) | `next_hop`, `prefix`/`prefix_len`, `interface`, `table` (en `vrf`); `detalle` = protocolo de la ruta |
| `vpn_peers` | `vpn_par`, `vpn_local`; `red_remota_vpn` | `peer`, `local_address`, `remote_networks`, `interface`; `detalle` = tipo |
| `ntp_associations` | `ntp` | `server` |
| `mgmt_plane` | `servicio_gestion` | IPv4 en `value_sanitized`; `detalle` = `item`; `source_ref` = `evidence` |
| `nat_rules` | `nat_original`, `nat_traducida` | `original`/`translated`; `detalle` = `sección <s>, línea <n>` |
| `objects` | `objeto`; en equipos `cisco_fmc_acp` (`acp-*`), `objeto_acp` | `members` (rango → CIDR exactos); `detalle` = nombre del objeto |
| `flows` | `flujo_origen`, `flujo_destino` | `src_ip`, `dst_ip`, `device`; una fila por (equipo, rol, IP) con `detalle` = `N conexiones en M flujos` |

Reglas de extracción (`inv_addresses`):

- Un valor de celda se separa en tokens por espacios y `; , ( ) [ ] { } < > " ' = |`. `.`, `-`, `_`, `:` y `/` no
  separan, así que un nombre como `10.1.1.1_srv` o `10.1.1.1-srv` no es una IP.
- Cuenta un token que es exactamente una IPv4, un CIDR (`a.b.c.d/n`), un rango (`a-b`, o `range a b` del ASA) o
  `ip:puerto[/proto]` (NAT de pfSense). Un CIDR con bits de host (`10.1.1.5/24`, `203.0.113.2/29`) es la dirección
  de ese host.
- Una IPv4 seguida de una máscara o wildcard forma una red (`10.70.50.0 255.255.255.0` → `/24`;
  `10.1.0.0 0.0.255.255` → `/16`); `0.0.0.0` después de una dirección es la wildcard de host.
- Fuera: `0.0.0.0` (también `0.0.0.0/0`), `255.255.255.255`, `127.0.0.0/8`, IPv6 y los valores con forma de máscara o
  wildcard que aparecen solos.
- Un rango se convierte en sus CIDR exactos (`ipaddress.summarize_address_range`, tope 64 bloques).
- Sin duplicados: filas con los mismos valores en todas las columnas menos `source_ref` se funden y juntan sus
  referencias (hasta 4).
- Orden: `tipo` (red primero), `ip` numérica, `prefix_len`, `device_id`, `rol`, `interfaz`, `detalle` (y el resto
  de las columnas para desempatar).

Integración: `TABLE_COLUMNS` / `TABLE_DESCRIPTIONS` → `tables/inventario_ip.csv`; hoja **"Inventario IP"** del Excel
(después de Interfaces) con encabezados en español y entradas en el Diccionario; manifiesto y autochequeo
automáticos. `resumen.md`, `reporte.html` (resumen ejecutivo), `00_LEEME_REVISION.md`, la hoja Resumen del Excel y
la consola: `Inventario de IP: N hosts y M redes únicos (K filas)` (hosts = direcciones distintas de tipo host;
redes = pares dirección/longitud distintos de tipo red).

### 14.4. Notas de implementación (1.2.0)

- **IOS y HSRP.** Netcap llena `standby_ip` solo en ASA/FTD (configuración y failover); en IOS el HSRP queda en
  `neighbors` (`show standby brief`). Para no cambiar el parseo, las filas HSRP/VRRP de `neighbors` dan `vip` (la IP
  del grupo) y `standby` (el router en espera); `activo=<ip>` da `vecino`.
- **Rutas /32.** Una ruta a un /32 (p. ej. `local`) es `red_enrutada` con `tipo` = red y `prefix_len` = 32: el rol
  viene de la tabla de rutas.
- **Equipo de los flujos.** `device_id` = la columna `device` del CSV del FMC (puede ser un equipo no capturado).
- **Secretos.** La tabla solo lee valores ya redactados; una IPv4 dentro de un secreto redactado no aparece.

### 14.5. Pruebas y versiones

- `tests/test_inventario_ip.py`: reglas de extracción y exclusiones; resultados esperados sobre las muestras y una
  captura IOS sintética (interfaz, secundaria, HSRP, NTP, gestión, rutas); ASA/FTD (NAT, objetos), ARP, vecinos,
  VPN y flujos; las 47 tablas idénticas sin la tabla nueva; objetos de la ACP del fixture v2 (`objeto_acp`, rangos a
  CIDR).
- `tests/test_orquestador.py`: IP reales por defecto (sin llave, avisos, manifiesto `reales`), llave previa intacta
  y, con `seudonimizar = si`, ninguna IP real en el paquete (incluido el interior de los `.xlsx`).
- ConfigParser 1.2.0; Netcap 1.5.0; motor ACP sin cambios (1.2.0).

## 15. `show tech-support` y diagnóstico de archivos omitidos (ConfigParser 1.3.0)

### 15.1. Objetivo

Un cliente entregó 16 capturas de switches Catalyst (IOS 12.2/15.x e IOS-XE 16.x), cada una con la salida completa
de `show tech-support`. Con la 1.2.0, 14 quedaron `skipped_unsupported` (la captura no trae prompt inicial: empieza
con `sh tech`) y 2 "procesadas" sin aporte (`show tech-support` estaba bloqueado completo y sin parser). La consola
no decía por qué. Un prototipo del arquitecto (cada encabezado de sección convertido en `equipo#comando`) confirmó
que los parsers existentes bastan: faltaba reconocer el contenedor.

### 15.2. Decisiones

| # | Decisión |
|---|---|
| D22 | **`show tech-support` se parte en secciones** (Netcap 1.6.0, familia `cisco`, cualquier abreviatura o caja que ya resuelve Netcap: `sh tech`, `SH TECH`, `show tech-support`). Dentro de su salida, cada encabezado de sección abre un bloque del mismo equipo por el mismo flujo de `_on_prompt` (redactor con el contexto del comando, `find_parser`, `commands.csv`, `source_ref` con la línea real). El show tech queda como contenedor (`control`). Las secciones sin parser quedan con el estado nuevo **`tech_section`**: no es advertencia (no cuenta para el código 2 ni para las listas "Sin parser") y se cuenta en la consola y en `commands.csv`. El modo termina con el siguiente prompt real del equipo. |
| D23 | **Crudo de las secciones sin parser: lista de permitidos.** Una sección sin parser no se copia a `raw_sanitized/` salvo que su comando esté en `TECH_RAW_SAFE_RES` (constante editable). Si no, el archivo de `raw_sanitized/` lleva solo el encabezado y el motivo fijo `<bloque omitido: sección de show tech-support sin parser>`, igual que los motivos de `raw_block_secret_reason`. La redacción línea por línea y el registro de secretos corren sobre todas las secciones. Las secciones con parser siguen las reglas actuales (`RAW_BLOCKED_RES`, `RAW_SECRET_CMD_RE`); `show running-config` dentro de un show tech es una configuración completa. |
| D24 | **Captura que empieza sin prompt.** Si la primera línea con contenido de un texto (o RTF/DOCX), antes de cualquier prompt, es un `show tech…` suelto (antes solo se permiten líneas sueltas de control como `term len 0`, también con basura de terminal), se abre una sesión `cisco` sin nombre y el contenedor de D22. El nombre se fija con lo primero que aparezca: `show version` (`<equipo> uptime is …`), `hostname` de la configuración o el prompt final. Todo el archivo queda en un solo equipo. Sin nombre, se aplica lo de siempre (nombre del archivo o `unknown-…`). Un texto sin prompt que no empieza con show tech sigue como antes. |
| D25 | **La consola dice por qué se omitió un archivo.** Cada archivo no procesado muestra su motivo (texto fijo del programa) debajo de su estado y, al final de la lista, `Detalle por archivo: export/tables/files.csv`. Todo archivo no procesado tiene siempre un mensaje. `LEEME.txt` documenta `show tech-support` como entrada y los motivos de omisión. |

### 15.3. Diseño (Netcap 1.6.0)

- **Encabezado de sección** (`TECH_SECTION_RE`): columna 0, seis guiones o más, un espacio, el comando y,
  opcionalmente, espacios y guiones hasta el final (pueden venir recortados o faltar). El comando empieza por
  `show `, `sh `, `dir `, `more ` o `remote command `. No son encabezados las reglas de tablas
  (`------ ----- -----`, `---- --- ----`), los guiones seguidos de un tabulador ni los guiones sin un comando con
  esos verbos. Fuera de un show tech, una línea así es salida normal.
- **Contenedor.** `_on_prompt` marca el bloque del show tech como `control` (sin buffer) y activa el modo
  (`FileProcessor.tech`). Cada encabezado llama a `_on_prompt(familia, None, comando, línea, tech_section=True)`:
  cierra el bloque anterior y abre el nuevo con el mismo equipo. Las líneas entre `show tech` y el primer
  encabezado pertenecen al contenedor.
- **Fin del modo y prompts falsos.** Dentro del modo, `_accept` solo acepta el prompt del mismo equipo
  (misma familia y mismo nombre). Si el nombre aún no se conoce (D24), solo un prompt sin comando o con un verbo
  conocido (`lab-sw-01#`, `lab-sw-01#exit`). Así, `Switch#  Role   Mac Address …`, `Switch#<TAB><TAB>UDI` o una
  línea `otro-equipo#show …` de una bitácora son salida de la sección. Dentro del modo no se reúnen comandos
  sueltos con un prompt (`_detached_command`).
- **Secciones sin parser.** `TECH_NO_PARSER_RE`: `remote command …` nunca usa parser (es la salida de cada miembro
  del stack, una tras otra). Las secciones que casan por prefijo con un parser de otra salida
  (`show interfaces history`, `show mac-address-table count`, `show cdp neighbor`, `show lldp neighbors`) se
  probaron con salidas realistas: su parser no genera filas basura, así que se procesan (`parsed`, a veces con 0
  registros). Una sección sin parser y fuera de la lista de permitidos ni siquiera guarda sus líneas en memoria.
- **Lista de permitidos** (`TECH_RAW_SAFE_RES`): `show interfaces switchport`, `show interfaces status err-disabled`,
  `show vtp status`, `show env all`, `show environment all`, `show power inline`, `show sdm prefer`,
  `show spanning-tree summary`, `show lacp neighbor detail`, `show lacp counters`,
  `show switch stack-ring speed`, `show version installed`, `show version running` (comando completo, cualquier
  caja y espaciado).
- **D24.** `FileProcessor._tech_without_prompt`: mientras no haya prompt, una línea `term…` de control
  (`TECH_PRELUDE_RE`: `term` o `terminal` y hasta tres palabras, también lo que queda de `term le0` con retrocesos y
  campanas, p. ej. `term l 0`) o un comando de control no cierra la posibilidad; la primera línea con otro contenido
  sí. El nombre desde `show version` usa `ParseContext.set_hostname_if_unknown`, que solo actúa si la sesión aún no
  tiene nombre (con prompt no registra nada nuevo).
- **D25.** `FILE_STATUS_REASONS` da el motivo fijo por estado cuando un archivo no procesado no trae mensaje;
  `TEXT_WITHOUT_PROMPTS_MESSAGE` es el del texto sin prompts. `console_file_reason` muestra el mensaje del archivo
  (todos los de archivos no procesados son textos fijos con nombres de archivo y conteos); la única nota que cita la
  entrada (comandos con eco incompleto reconstruidos) marca `FileInfo.message_cites_input` y entonces la consola
  muestra el motivo fijo del estado (S-07).

### 15.4. Notas de implementación (1.3.0)

- **`show interfaces history`** se deja con su parser (`parse_interface_detail`): con salida realista no crea
  interfaces ni filas (prueba en `tests/netcap/test_show_tech.py`).
- **Nombre desde `show version`.** Netcap no tomaba el hostname de `<equipo> uptime is` en IOS; se agregó solo para
  sesiones sin nombre (D24). Las 48 tablas de las muestras no cambian.
- **`raw_sanitized/`.** Una sección sin parser fuera de la lista deja un archivo de dos líneas (encabezado y motivo).
  En un show tech real son cientos de archivos pequeños por equipo; nada de su salida se publica.
- **Un secreto en `show logging`** (comando de configuración registrado) no se redacta por regla (no está al inicio
  de la línea), pero queda como candidato del autochequeo por valor: si apareciera en cualquier salida, la corrida
  falla cerrada (código 3). La salida de la sección no se publica.
- **Rendimiento.** Un show tech sintético de 70,058 líneas (1,720 secciones) se procesa en unos 2.6 s; la 1.2.0 con
  el mismo contenido convertido a prompts tarda unos 3.0 s.

### 15.5. Pruebas y versiones

- `tests/netcap/fixtures_v130/inputs`: (a) IOS 12.2 en stack sin prompt inicial (CRLF, prompt solo al final),
  (b) IOS-XE 16.12 con `term le 0` con basura y `lab-sw-62#sh tech` … `exit`, (c) `SH TECH` sin prompt final
  (nombre desde la configuración), (d) texto sin prompt que no es un show tech, (e) salida normal con líneas con
  forma de encabezado.
- `tests/netcap/test_show_tech.py`: secciones y estado de cada una, equipo, plataforma y versión, filas de
  interfaces, VLAN, vecinos, MAC, port-channel, STP y stack, hallazgos exactos, `<removed>` frente a
  `enable secret 4` (SEC-01), secreto de `show logging` en ningún archivo, `raw_sanitized/` según la lista, trampas
  de prompt y de prefijo, DOCX y RTF, fin del modo, consola (D25) y un show tech de ~70,000 líneas.
- `tests/test_orquestador.py`: (a)(b)(c) en subcarpetas (una con espacio) y sin extensión → código 0 y 3 equipos;
  con (d) → código 2 y el motivo en la consola.
- Las 48 tablas y `raw_sanitized/` de `tests/netcap/samples/inputs` son idénticos a los de la 1.2.0.
- ConfigParser 1.3.0; Netcap 1.6.0; motor ACP sin cambios (1.2.0).

**NX-OS (1.8.0, D-66) [supuesto].** `TECH_SECTION_RE` conoce dos títulos de sección: el de guiones y el de NX-OS, el comando entre
acentos graves. Si de un `show tech-support` se leen menos de dos secciones, `run.log` avisa, el código es 2 y el motivo de lo que no
se evaluó termina con `; captured but not read: show tech-support`.

## 16. Paquete `motor/netcap/` (ConfigParser 1.4.0)

### 16.1. Objetivo

Desde Netcap 1.7.0 el código de Netcap vive en el paquete `motor/netcap/`, en 56 módulos ordenados por capas, y
`motor/netcap_parser.py` es la fachada que los carga y reexporta. El comportamiento no cambia: con las mismas
entradas, las tablas, los reportes, los hallazgos y el código de salida son los de la 1.3.0. Quien usa Netcap
(orquestador, manejador ACP, pruebas, línea de comandos) no cambia: `netcap_parser.<nombre>` sigue existiendo para
cada nombre.

### 16.2. Módulos

Un módulo con punto vive en un subpaquete: `parsers.cisco` es `motor/netcap/parsers/cisco.py`. La tabla sigue el
orden de capas (§16.4). Los `__init__.py` (el del paquete y los de `redaccion/`, `parsers/`, `politicas/`,
`verificaciones/` y `salidas/`) solo llevan un docstring.

| Módulo | Qué contiene |
|---|---|
| `constantes` | Datos fijos editables: puertos, dominios, catálogo de verificaciones, patrones de control, mensajes, `FatalError` y `__version__` |
| `esquema` | `TABLE_COLUMNS`: columnas de cada tabla de salida |
| `util` | Funciones de apoyo sin estado (rutas, hashes, huella del programa, texto, nombres seguros, celdas) |
| `ipv4` | Direcciones, máscaras y redes IPv4 |
| `fabricantes` | Fabricante de una MAC con la lista del usuario (R-12): formato `manuf` de Wireshark |
| `comandos` | Comparación de comandos con abreviaturas (`desabreviar`: palabras completas y argumentos) y filtros (`exclusiones`, `filtro_normal`) |
| `firmas` | Qué equipo es, por lo que escribe. `es_config_asa` reconoce un ASA o FTD por su sintaxis; `plataforma_config`, la plataforma de cualquier configuración; `Huella` y `agrupar`, qué capturas con el mismo nombre son de un equipo (§21.8) |
| `entradas` | Descubrir, clasificar, decodificar y limpiar los archivos de entrada (texto, docx, rtf); quita la marca del paginador con los espacios que son suyos (`quita_paginador`, `ancho_paginador`) y el `q` o `^C` con que se sale de él, dice si la salida siguió después de la marca (`pager_mark`), y reconoce los mensajes de consola intercalados (`SYSLOG_LINE_RE`). El sello de hora de cada línea se quita antes de mirar la marca; ante la duda, los espacios son sangría; dice qué parte de un Word o RTF no se leyó y qué quedó fuera (§21.9) |
| `seudonimizacion` | `Pseudonymizer` (seudónimos deterministas, solo con `seudonimizar = si`) |
| `redaccion.contexto` | Qué es secreto por su lugar: palabras clave (también como parte de otra, `es_clave`), lugares donde esa palabra es un nombre propio (`sin_nombres`), calificadores, sintaxis que termina un valor, excepciones cerradas y formas sin palabra clave. Es el primer reconocedor (`valores`, `tapar`). No importa nada del paquete (§20.10) |
| `redaccion.reglas` | Reglas con nombre: tipo y formato exactos de cada secreto conocido; alimentan MG-07, MG-08 y SEC-01. `storage_type`: con `password 5` manda el prefijo del hash; con otro tipo, el número |
| `redaccion.candidatos` | Segundo reconocedor, independiente del contexto: clave y valor juntos o separados por un signo (`secret_candidates`, `separados`). Tapa y alimenta el autochequeo por valor. De `contexto` solo usa las excepciones, los lugares de nombre y qué palabra está escrita como sintaxis. `FREE_TEXT_PARSERS` |
| `redaccion.redactor` | Clase `Redactor`: aplica las reglas, el contexto y el segundo reconocedor, línea por línea; valor en la línea siguiente; abreviaturas de los comandos de configuración; secciones de `config.xml` que no se publican (`XML_PUBLICAS`) |
| `redaccion.crudo` | Qué comandos pueden guardarse en crudo, cuáles se bloquean por su contenido, y la columna de contraseñas de una tabla pegada |
| `redaccion.depuracion` | Búsqueda de secretos en las salidas y depuración de textos (scrubber) |
| `redaccion.autochequeo` | `SecretValueCheck`: comprobación final de que ningún secreto sale |
| `fuentes` | 1.8.0: qué estados son incompletos y su texto, cuándo una configuración está cerrada, qué escribe cada equipo cuando no hay registros (`VACIO`), familias de parsers y de qué familias depende cada verificación. No importa nada del paquete (§21.4 y §21.6) |
| `modelo` | Estructuras por equipo: `DeviceData`, `Record`, `Block` y auxiliares. `unir_iface`: lo que no depende de qué archivo se leyó antes al unir una interfaz |
| `dominios` | Dominios de red: heurística, `DomainResolver`, dominios por interfaz y por VRF, y `domains_of`: todos los dominios que toca una red (§21.7). `connected_nets`: las redes conectadas de una interfaz. `map_notices`: las filas de los mapas que no se usaron (§21.12) |
| `parsers.registro` | `PARSER_REGISTRY`, `@register`, `_p2`, `find_parser` e `identidad`: qué comando es, sin importar cómo se tecleó (§21.5) |
| `parsers.comunes` | Auxiliares compartidos por varias familias (reloj, vecinos, líneas de configuración). `IFACE_NAME_RE` y `nombre_iface`: un nombre de interfaz, con o sin espacio (`TenGigabitEthernet 1/5`). `norm_oper` reúne las formas de `err-disabled` y `anotar_oper` decide qué salida de la sesión lo cambia |
| `parsers.acl_cisco` | Lector de una ACE de ASA, FTD e IOS: `leer_ace` (cualquier clase), `parse_ace_body`, `_take_addr`, `_take_port`, `port_number`, `clase_acl`; alias de `names`: `tabla_names` y `sin_alias`. El registro (`@register`) está en `parsers.cisco` |
| `parsers.nat_cisco` | NAT del ASA y de IOS: `leer_nat_detail` (`show nat detail`), `config_nat` y `config_static` (`nat` y `static` de la configuración), `marcas` (regla apagada o de un solo sentido) y `reunir_nat` (el NAT del show y el de la configuración). `config_nat_ios`: `ip nat inside source` de IOS. El registro (`@register`) está en `parsers.cisco` |
| `parsers.asa_estado` | Estado del ASA: `leer_failover` (también por grupos), `anotar_failover` y `unidades_degradadas` y `leer_modulos` (`show module` por columnas). El registro (`@register`, `_p2`) está en `parsers.cisco` y `parsers.sistema` |
| `parsers.reglas_ftd` | Lector de `show access-control-config` (FTD): `leer_acc`. Título `[ Rule: … ]` con guiones opcionales, listas por columna, regla sin título y regla cortada (`acc['cut_rule']`). El registro (`@register`) está en `parsers.clish` |
| `parsers.pf_lectura` | pfSense: formas de `pfctl` (`es_pfctl`, `es_tabla`, `reglas_enteras`), reglas, NAT, contadores y tablas (`leer_reglas`, `leer_nat`, `leer_tabla`) y `config.xml` (`modelo_xml`, `servicios_xml`; `grupos_y_salidas`: grupos de interfaces y WAN). El registro (`@register`) está en `parsers.pfsense` |
| `parsers.nat_edgeos` | NAT de EdgeOS y VyOS: `es_nat` y `reglas_nat` (`port-forward`, `service nat`, `nat source`, `nat destination`, `nat static` y reglas apagadas). Lo llama `parsers.edgeos` |
| `parsers.config_cisco` | Configuración de Cisco: lo que comparten ASA e IOS (filas de ACL y comentarios) |
| `parsers.config_asa` | Configuración de ASA y FTD: `_aplicar_acl` (`access-group`), `_ruta` (`route`) y `_apagados` (lo escrito que está apagado) |
| `parsers.config_ios` | Configuración de IOS, IOS-XE, NX-OS y Dell, y encabezado de RANCID. `config_syslog_server` y `snmp_host_v12`: qué es un servidor de syslog y uno de SNMP v1/v2c |
| `parsers.clish` | FTD en CLISH |
| `parsers.cisco` | Cisco IOS / IOS-XE / ASA / FTD diagnostic CLI y variantes NX-OS y Dell. Las ACE se leen en `parsers.acl_cisco`; las configuraciones, en `parsers.config_asa` y `parsers.config_ios` |
| `parsers.edgeos` | Ubiquiti EdgeOS / VyOS. Guarda el último nodo a la vista (`visto`), del que depende qué ausencias se pueden afirmar (§21.4) |
| `parsers.routeros` | MikroTik RouterOS: todos sus `print` de identidad, interfaces, VLAN, direcciones, rutas, OSPF y SNMP, y `/export`. `cierra_ros` junta lo que dos comandos dicen de lo mismo |
| `parsers.pfsense` | pfSense |
| `parsers.hios` | Hirschmann HiOS (prioridad 1) |
| `parsers.conmutacion` | Prioridad 2, capa 2: VLAN, troncales, interfaces, port-channel, MAC, ARP, SPAN |
| `parsers.redundancia_vecinos` | Prioridad 2: HSRP, VRRP, EIGRP, vPC, VLT y descubrimiento de vecinos |
| `parsers.enrutamiento` | Prioridad 2: OSPF, protocolos IP y BGP |
| `parsers.vpn` | Prioridad 2: VPN (crypto, swanctl, WireGuard, IPsec) |
| `parsers.sistema` | Prioridad 2: NTP, hostname, módulos, pila, redundancia, AireOS, ISE, VRF; los dos registros diferidos (§16.5) |
| `parsers.variantes` | Prioridad 2: FTD rutas estáticas, uptime, HiOS; vecinos y BGP de RouterOS. También `show running-configuration` de Dell OS10 e ISE, que no escribe `end`: no por eso está cortada, pero un corte ya visto se conserva (§21.4) |
| `parsers.complementarios` | Parsers añadidos en Netcap 1.2.0: failover, rutas, transceptores, errores, STP, OSPF y BGP ampliados, pf. La forma breve de OSPF conserva el estado `DOWN` y deja `passive` vacío, porque no lo dice |
| `parsers.fmc_csv` | Eventos de conexión del FMC (CSV): alias de columnas, puertos, protocolos y `filas_csv`, que lee el CSV fila por fila |
| `piezas` | 1.8.0: qué enseña cada salida de `UNA_COPIA`, qué enseña de más que otra (`de_mas`) y cómo se suman las incompletas (`sumar`, §21.5) |
| `resguardo` | 1.8.0: llama a cada paso de un equipo (`por_equipo`, `revisar`) o entre equipos (`entre_equipos`) sin que su falla detenga la corrida, y tiene la tabla de pasos con las verificaciones que dependen de cada uno (§21.17) |
| `copias` | 1.8.0: qué captura vale cuando el mismo comando de un equipo aparece varias veces. `abrir_copia` la lee aparte y `elegir_copias` pasa al equipo la que vale o la suma de las incompletas (§21.5) |
| `segmentacion` | Reconocer equipos, prompts y comandos dentro de un archivo (`FileProcessor`), incluido `show tech-support`; decide cuándo un prompt sin nombre (CLISH de FTD, AireOS) es de otro equipo (`_other_device`, `_told_name`). `_close_block` es el único lugar que asigna el estado de una salida (§21.4); separa las salidas y los equipos de un archivo sin prompts (`_plan`, §21.9) |
| `corrida` | Clase `Run`: estado de una corrida completa. `elegir_copias` se llama con todos los archivos leídos y antes de evaluar, y empieza por `formar_equipos` (§21.8); `avisar_reemplazo` y `avisar_copias` nombran las capturas que se contradicen (§21.5). De un CSV con una comilla sin cerrar solo se pierde la fila mala, y se cuenta (`fmc_lost_rows`) |
| `politicas.pf_redes` | Extremos y puertos de una regla de pf (`Extremos`, `redes`, `puertos`, `PF_SERVICES`), `combinaciones` con tope y `tablas_que_faltan` |
| `politicas.acc` | Campos de una regla de `show access-control-config`: `redes`, `servicios`, `condicion` y `filas` (las filas de ACE de la regla). Funciones puras: no usa `NAce` ni el equipo |
| `politicas.vistas` | Vistas de reglas (FTD, ASA, pfSense), objetos, dominios de cada regla y cobertura de ACE. Lo que no se resuelve queda `unknown`; `widest` da la lectura máxima (§21.7) |
| `politicas.acp` | Políticas ACP del FMC (PDF) dentro de las verificaciones. Cada miembro que no se resuelve queda `unknown` y los demás cuentan (§21.7) |
| `consolidacion` | Integridad y consolidación por equipo (`finalize_device`). `_plataforma_por_firma`: la plataforma que ninguna salida dice. `_unir_pila`: `show switch` y `show version` en archivos distintos. `_avisar_nat`: las reglas que solo enseñó un `show nat detail` incompleto (§21.5) |
| `verificaciones.edgeos_modelo` | EdgeOS: qué interfaz es WAN, qué puertos abre una regla, si su origen es público y qué falta para afirmarlo (`wan_sin_ver`) |
| `verificaciones.ayudas` | Auxiliares de las verificaciones (redes públicas, bordes, ACL) |
| `verificaciones.usos_acl` | `nombres_y_usos`: dónde se usa una ACL (FW-11); `sin_acl_de_entrada`: qué interfaz de datos del ASA no tiene ninguna (FW-12) |
| `verificaciones.nat` | Clase `Nat`, base de `CheckEngine`: publicaciones y NAT sin uso (FW-07 y FW-08). `Lados`: direcciones y dominios de los lados de una regla. `lado_externo`: si un lado de la regla da a la red externa |
| `verificaciones.eventos` | Eventos de conexión del FMC (FL-01 a FL-05): `flow_rows`, `flow_action`, `ReglasConocidas` y la clase `Eventos`, base de `CheckEngine` |
| `verificaciones.acceso_ot` | Acceso remoto a OT y salida desde OT (FW-13, FW-14, FL-06 y FL-07): clase `AccesoOT`, base de `CheckEngine` |
| `verificaciones.tuneles` | Tabla `tunnels` y clase `Tuneles`, base de `CheckEngine`: túneles sin cifrar (RT-04, §21.11) |
| `verificaciones.administracion` | Plano de administración: MG-01 a MG-07, MG-10, MG-12 y MG-13 (§21.10). `capturados_sin_lector`: qué comandos traen el dato de una verificación y nadie leyó (§21.16) |
| `verificaciones.cortafuegos` | Reglas del cortafuegos: FW-01 a FW-06, FW-09 y FW-10. `RULE_FIRES`: cuándo da su hallazgo una regla |
| `verificaciones.estado` | Estado operativo: ST-01 a ST-04 y HA |
| `verificaciones.borde` | Firewall local y administración expuesta: MG-08 y MG-09 |
| `verificaciones.vpn` | Túneles y vecinos caídos: ST-05, ST-06 y ST-07. `_config_ipsec` lee los pares configurados; `_estado_pares`, cuáles están arriba, caídos o sin ver; `pide_parte`, si la salida se pidió solo de unos túneles; `_Nombrados`, de qué par sin IPv4 fija es cada SA |
| `verificaciones.capa2` | VLAN, también la de voz, y puertos espejo: L2-01, L2-02 y L2-03 |
| `verificaciones.rutas` | Rutas: RT-01, RT-02 y RT-03; qué interfaces están apagadas, en qué VRF y cuáles no tienen ARP |
| `verificaciones.motor_v12` | `CheckEngineV12`: verificaciones añadidas en Netcap 1.2.0. Las que afirman que algo no está piden una fuente entera (§21.6) |
| `verificaciones.motor` | `CheckEngine`, `evaluate_checks` y `group_findings`; `cover_rules` cuenta y nombra las reglas no evaluadas (§21.7), y `settle` aplica las dependencias declaradas (§21.6). Al final, en este orden: `say_saved`, `settle` y `say_unread` (§21.16) |
| `analisis` | Topología, matriz de segmentación, desfase de reloj, ciclo de vida y grafo OSPF |
| `comandos_faltantes` | Catálogo de comandos y lista de comandos de solo lectura que faltan |
| `perfil` | 161-H: perfil de estructura de un texto sin prompts (conteos y veredicto, nunca texto del archivo); lo aplica `pipeline`. 161-I: con el veredicto `script_without_prompts` y un nombre de equipo, relee el archivo en modo script (`ScriptProcessor`) |
| `comparacion` | Comparación con una exportación anterior (diff): qué cambió y qué no se puede comparar (§21.15) |
| `inventario_ip` | Tabla `inventario_ip` (solo lee las tablas ya construidas) |
| `tablas` | Construcción de las tablas normalizadas (`build_tables`) |
| `salidas.exportador` | `Exporter`, `SafeNames` (nombres de `export/`), `csv_protect` y `csv_restore`, zip, preparación de la carpeta de salida y filas externas (§21.13) |
| `salidas.reportes` | Reportes en Markdown, diagramas, `TABLE_DESCRIPTIONS` y `00_LEEME_REVISION.md` |
| `salidas.xlsx` | Libro Excel (`COLUMN_LABELS`). `_fit_cell`: ninguna celda pasa de las 32 767 letras que admite Excel (§21.13) |
| `salidas.html` | Informe HTML imprimible |
| `pipeline` | `Options`, `run_pipeline`, `write_outputs` y manifiesto |
| `selftest` | Autoprueba (`--selftest`) |
| `cli` | Línea de comandos (`main`) y resumen de consola |

### 16.3. La fachada (`motor/netcap_parser.py`)

La fachada no tiene lógica propia: conserva el docstring de Netcap (uso e historial de versiones), carga los 52
módulos, reexporta sus nombres y conserva la entrada de línea de comandos (`sys.exit(main())`). Entre
`# --- fachada: inicio ---` y `# --- fachada: fin ---` hay tres piezas:

- `_reexportar(*modulos)` copia a los globales de la fachada todos los nombres de cada módulo, también los privados
  (`_p2`, `_kv_dict`…), salvo los dunder (excepto `__version__`).
- Un `if __package__:` con dos ramas que cargan los mismos módulos, en el mismo orden y con el mismo alias
  (`_m_` + el módulo con `.` → `_`):
  - **Como parte de `motor`** (`from motor import netcap_parser`, como lo cargan el orquestador y la mayoría de las
    pruebas): `from .netcap.parsers import cisco as _m_parsers_cisco`.
  - **Como script o módulo suelto** (`python motor/netcap_parser.py --selftest …`, o `import netcap_parser` con
    `motor/` en `sys.path`): `from netcap.parsers import cisco as _m_parsers_cisco`.
- Una sola llamada `_reexportar(_m_constantes, …, _m_cli)` con los alias en el mismo orden.

Las dos formas de carga exportan exactamente los mismos nombres. Si dos módulos definieran el mismo nombre, en la
fachada quedaría el del último reexportado: un nombre nuevo no repite el de otro módulo.

**Por qué las importaciones son estáticas.** Un bucle con `importlib` sería más corto, pero:

1. La garantía 1 de §3 prohíbe los imports dinámicos (`importlib`, `__import__`), y la prueba estática
   (`TestStatic` en `tests/netcap/test_netcap_parser.py`) lo vigila en la fachada y en cada archivo del paquete.
2. Con líneas `from … import … as …`, qué se carga y en qué orden se lee en el texto, sin ejecutar nada: las pruebas
   de estructura comparan las dos ramas y toman el orden de capas del propio bloque.
3. Un archivo que aparezca en `motor/netcap/` no se carga solo: tiene que figurar en la fachada (y si no figura, la
   prueba de estructura lo marca como huérfano).

### 16.4. Regla de capas

El orden del bloque de fachada (rama `if __package__:`) **es** el orden de capas; no hay otra lista escrita a mano.

- Un módulo importa del paquete solo módulos **anteriores** en ese orden, con importaciones relativas y nombres
  explícitos (`from .util import fs_path`, `from ..ipv4 import make_net`), también dentro de funciones. Nunca
  `import netcap…`, `motor…` ni `netcap_parser`, ni una relativa que salga del paquete.
- Los `__init__.py` no importan nada del paquete.
- Cada `.py` del paquete (salvo los `__init__.py`) figura en el orden una sola vez.

Con esta regla, cuando la fachada carga un módulo, todo lo que él importa ya está cargado: los módulos se ejecutan
exactamente en el orden del bloque. Cada `@register` / `@_p2` agrega su parser a `PARSER_REGISTRY` cuando se ejecuta
su módulo, y `find_parser` devuelve el primer parser que coincide con el comando. Por eso el orden del bloque es
también el orden en que se registran los parsers (199 entradas; respecto de la 1.6.1 entran `parse_ntp_status`, `parse_pf_table` y
`parse_ros_snmp`, cada lector de `pfctl` tiene un solo patrón en vez de dos, y `parse_ros_interfaces` y `parse_ros_vlans` se registran antes) y
**no se reordena**: mover un módulo puede cambiar qué parser procesa un comando.

El registro solo está completo después de cargar la fachada: para usar Netcap se importa `netcap_parser` (o
`motor.netcap_parser`), nunca un módulo suelto del paquete (`motor.netcap.pipeline` solo deja el registro a medias).

### 16.5. Registros diferidos

Dos parsers de prioridad 2 tienen el código en `parsers.cisco` y el registro en `parsers.sistema`:

| Parser | Quién lo llama (en `parsers.cisco`) | Registro (en `parsers.sistema`) |
|---|---|---|
| `parse_vrf_other` | `parse_ios_vrf` (`show vrf` con formato NX-OS / FTD) | `_p2(('cisco',), ['show:2 vrf:2 <REST>'])(parse_vrf_other)` |
| `parse_nxos_ip_brief` | `parse_ip_int_brief` (`show ip interface brief` con formato NX-OS) | `_p2(('cisco',), ['show:2 ip:2 interface:1 brief:1 vrf all'])(parse_nxos_ip_brief)` |

Los llaman parsers de prioridad 1 de `parsers.cisco` y un módulo solo importa módulos anteriores, así que su código
tiene que estar en `parsers.cisco`. Pero si se registraran ahí con el decorador `@_p2`, entrarían al registro antes
que los parsers que se registran entre `parsers.cisco` y su lugar en `parsers.sistema`, y cambiaría su posición. Por
eso se definen sin decorador y se registran con la forma de llamada `_p2(…)(función)` (la misma que Netcap ya usa en
`register(…)(parse_cisco_routes)`) en el punto de `parsers.sistema` que les corresponde en el orden del registro.

### 16.6. Cómo agregar código

**Un parser en un módulo existente.**

- La función va en el módulo de su familia o grupo (`parsers/routeros.py`, `parsers/conmutacion.py`…) con
  `@register((familias), 'firma')` si está validado con salida real (prioridad 1) o `@_p2((familias), 'firma')` si
  no. Su posición dentro del módulo es su posición en el registro: uno más específico va antes que uno más general
  que también coincide.
- Lo que use de otros módulos se importa de forma relativa y solo de módulos anteriores. Si lo necesita llamar un
  módulo anterior, el código va en ese módulo y el registro donde le corresponde (como en §16.5).
- Si sus columnas de salida son texto libre (descripciones, nombres), su nombre va en `FREE_TEXT_PARSERS`
  (`redaccion/candidatos.py`). Una tabla nueva se declara en `TABLE_COLUMNS` (`esquema.py`), `TABLE_DESCRIPTIONS`
  (`salidas/reportes.py`) y `COLUMN_LABELS` (`salidas/xlsx.py`).
- **Declara qué alimenta:** su nombre va en `FAMILIAS` (`fuentes.py`) si alguna verificación usa lo que lee, o en
  `SIN_VERIFICACION` si no. Sin eso falla `tests/netcap/test_fuentes.py`.
- Si de su familia se afirma un «no hay» (NTP, SA, vecinos, reglas), declara en `VACIO` lo que escribe el equipo
  cuando no hay registros, con una muestra real. Sin eso, una tabla vacía sale `format not recognized` y se pierde el
  hallazgo.
- Lo que no entiende no desaparece ni se vuelve «any»: la fila queda con lo leído y la parte ilegible marcada.
- Muestra sintética y prueba; la suite y el selftest en verde. La fachada no se toca: reexporta el módulo entero.

**Una verificación.** Entrada en `CHECKS` y en `USA` (`fuentes.py`), con las familias que mira; o en `SIN_FUENTE`, con
el motivo, si no depende de un comando. Con eso, una captura cortada la deja `partly evaluated` sin escribir nada más.
Si afirma que algo **no está**: con la configuración, `afirma_ausencia` (§17.4); con un comando operativo,
`prueba_ausencia(dev, familia)`, o `sin_prueba`, que da el motivo. Va además en `AFIRMAN` (`test_fuentes.py`): esa prueba
daña cada salida de cada muestra y exige que lo que deja de salir se avise **y que no salga nada que la salida entera no
daba**. Un par de verificación y familia sin muestra también la hace fallar.

**Un módulo nuevo.**

1. Archivo `motor/netcap/<módulo>.py` o `motor/netcap/<sub>/<módulo>.py` (un subpaquete nuevo lleva un
   `__init__.py` con solo un docstring): docstring de una línea, importaciones de biblioteca estándar permitida
   (`ALLOWED_MODULES` en `tests/netcap/test_netcap_parser.py`) y relativas de módulos anteriores.
2. Su posición en el orden de capas: después de todos los módulos que importa y antes de los que lo importarán. Si
   registra parsers, esa posición fija también su lugar en el registro.
3. En la fachada, una línea en cada rama, en esa posición: `from .netcap[.<sub>] import <módulo> as
   _m_[<sub>_]<módulo>` en `if __package__:` y la misma sin el punto inicial en `else:`.
4. El alias, en la misma posición, en `_reexportar(...)`.
5. Nada más: la entrega (`tools/armar_entrega.py`), la huella del programa y `product_files_sha256` recorren el
   paquete completo.

`tests/netcap/test_estructura.py` verifica las dos ramas, los alias, `_reexportar`, la regla de capas y que no haya
módulos huérfanos.

### 16.7. Parches en las pruebas

Cada módulo busca los nombres que usa en sus propios globales: `tablas.py` hace
`from .inventario_ip import inventario_ip_rows` y `build_tables` llama a esa referencia. La fachada solo guarda otra
referencia al mismo objeto, así que parchear o reasignar un nombre en la fachada no surte efecto. Se parchea el
módulo **que usa** el nombre, nunca la fachada:

```python
with mock.patch('motor.netcap.tablas.inventario_ip_rows', return_value=[]):
    ...
```

Si la prueba cargó la fachada como `import netcap_parser` (con `motor/` en `sys.path`), el paquete se llama `netcap`:
`mock.patch('netcap.tablas.inventario_ip_rows', …)` o `sys.modules['netcap.pipeline'].build_tables = …` (con su
restauración). Leer y llamar a través de la fachada (`N.build_tables(...)`) sí sirve, igual que parchear un atributo
de una clase (`mock.patch.object(N.Options, …)`), porque la clase es el mismo objeto. `tests/netcap/test_estructura.py`
falla si una prueba parchea, reasigna o borra un nombre de la fachada (`patch.object(N, …)`,
`patch('motor.netcap_parser.…')`, `setattr(N, …)`, `N.nombre = …`).

### 16.8. Huella del programa y manifiesto

- **Huella del programa** (`util.program_sha256()`): SHA-256 de la lista «`<sha256>  <ruta>`» (el formato de
  `sha256sum`: una línea por archivo, ordenada por ruta) de `netcap_parser.py` y de todos los `.py` de `netcap/`,
  con rutas relativas a `motor/`, `/` como separador y sin `__pycache__`. Va en `manifest.json` como
  `script_sha256` y en la fila «SHA-256 del script» del libro Excel. Se reproduce desde la carpeta `motor/` de la
  entrega:

  ```
  cd motor
  find netcap_parser.py netcap -name '*.py' -not -path '*/__pycache__/*' | LC_ALL=C sort | xargs sha256sum | sha256sum
  ```

- **`product_files_sha256`** (`manifest.json`; lo agrega el orquestador): el SHA-256 de cada `.py` del producto,
  por ruta relativa a la raíz: `procesar.py`, los de `motor/` y, recursivamente, los de `motor/netcap/` (64 en la
  1.4.0: 1 + 6 + 57).

### 16.9. Pruebas y versiones

- `tests/netcap/test_estructura.py`: fachada (ramas, alias, `_reexportar`, nada del paquete fuera del bloque),
  capas (orden, huérfanos, importaciones), parches a la fachada en `tests/` y las dos formas de carga con los mismos
  nombres. Cada regla se prueba también con textos inventados que deben fallar.
- `TestStatic` revisa la fachada y cada archivo de `motor/netcap/`; `TestProgramSha256` compara la huella con un
  cálculo independiente.
- Las 48 tablas y `raw_sanitized/` de las muestras no cambian; selftest 608/608.
- ConfigParser 1.4.0; Netcap 1.7.0; motor ACP sin cambios (1.2.0).

## 17. Configuración filtrada, referencia de hora, CSV, LSDB de OSPF y abreviaturas (ConfigParser 1.5.0)

### 17.1. Objetivo

Que la herramienta sirva para capturas de solo lectura procesadas días después de capturar, con la configuración
tomada con el filtro de secretos que la propia herramienta recomienda (`RUNNING_CONFIG_FILTER`). Netcap 1.8.0; motor
ACP sin cambios. No se crean verificaciones: se corrigen MG-01 a MG-07, MG-10, MG-11, FW-11 y FW-12. Las columnas
nuevas van al final de su tabla; con una entrada que no ejercita un cambio, las tablas solo ganan esas columnas.

### 17.2. Decisiones

| # | Decisión | Motivo |
|---|---|---|
| D26 | Un `show running-config` cuyo filtro solo **excluye** líneas es la configuración completa menos lo que quita el patrón (alcance `filtrada`). Se afirma la ausencia de una línea si el filtro no pudo quitarla; si pudo, la verificación queda no evaluada con el motivo fijo «línea excluida por el filtro de la captura» | Con el filtro recomendado, seis verificaciones de ausencia no se evaluaban en ningún equipo |
| D27 | El desfase del reloj se mide solo contra una referencia de hora con zona explícita **de la captura**; nunca contra la hora de la corrida. Sin referencia no hay desfase. El hallazgo de desfase es `inferido` | La hora de la corrida mide la antigüedad de la captura, no el reloj, y hacía la corrida no determinista |
| D28 | Un `.csv` que ningún manejador reconoce se omite **sin pasar por el procesador de texto**, con un mensaje fijo que no cita ni cuenta su contenido (código 2) | Un CSV con secretos en columnas no tiene palabras clave que permitan redactarlo |
| D29 | Lo derivado de la LSDB de OSPF (`ospf_routers`, aristas, DOT) cuenta cada LSA una vez aunque lo reporten varios equipos; las tablas `ospf_lsdb_*` siguen siendo por equipo que reporta | Con la misma LSDB capturada en varios equipos los conteos se multiplicaban |
| D30 | Una sola forma de comparar palabras abreviadas del comando en todo el registro, con el menor mínimo no ambiguo por familia y al menos dos letras para el verbo | Abreviaturas válidas (`sh ip os data ro`, `sh span`, `sh ip int b`) no tenían parser o iban al equivocado |

### 17.3. Qué módulo hace qué

| Decisión | Módulo | Qué hace |
|---|---|---|
| D26 | `comandos` | `exclusiones(cmd)`: lee el filtro del eco del comando. Devuelve `None` (sin filtro), la lista de patrones (todas las etapas son `exclude`, `except`, `grep -v` o `egrep -v`; `no-more`, `nomore`, `cat`, `more` y `less` son neutras: solo evitan el paginador) o `False` (otra etapa, o un patrón que no compila). Las etapas se separan por `|` con espacios; el `|` pegado es alternancia del patrón. `patron_exclusion(p)` lo compila (`_` de IOS = delimitador) |
| D26 | `parsers.cisco`, `parsers.variantes` | `config_exclusions(block, terminador)`: con terminador y sin argumentos extra, guarda los patrones en `config_blocks[i]['exclude']`, salvo que alguno quite el propio terminador (entonces parcial). El bloque sigue sin ser `complete` |
| D26 | `modelo` | `Device.config_scope()` (`completa`, `filtrada`, `parcial` o vacío, calculado de `config_blocks`), `config_exclusions()` y `config_hides(*líneas)`. Desde la 1.8.0, un bloque puede ser `complete` (entero hasta donde se ve: sirve para comparar capturas) y además `closed` (se ve algo que su equipo escribe después de todo lo que se busca por ausencia, `fuentes.config_cerrada`, §21.4); **solo una `closed` da alcance `completa`**. NX-OS y Dell OS10 nunca lo son; ISE, solo si se ve su última línea. Un bloque que no declara `closed` cuenta como abierto. De varias configuraciones enteras o filtradas del mismo equipo, en `config_blocks` queda solo la que vale por la regla única de §21.5; las demás, en `superseded_config_blocks` |
| D26 | `verificaciones.ayudas` | `LINEAS_EJEMPLO`, `afirma_ausencia(dev, clave)`, `excluida_por_filtro(dev, clave)` y los motivos fijos (`MOTIVO_FILTRO`) |
| D26 | `comandos_faltantes` | `FILTER_RESOLVERS`: comando operativo que resuelve una verificación no evaluada por el filtro (MG-05 → `show ntp associations`; NX-OS `show ntp peer-status`) |
| D26 | `verificaciones.motor`, `verificaciones.motor_v12` | MG-01 a MG-07, MG-10, FW-11 y FW-12 usan las dos ayudas de §17.4 |
| D26 | `tablas` | `devices.config_filter` = patrones separados por `;`; `mgmt_plane.evaluated` usa `afirma_ausencia` por fila |
| D27 | `util` | `iso_utc(texto)` (ISO 8601 con `Z` u offset `±hh:mm`; sin zona → `None`) y `filename_utc(nombre)` |
| D27 | `entradas` | `TIMESTAMP_PREFIX_RE` acepta también el prefijo con `T`, fracción y zona, y lo quita de la línea |
| D27 | `segmentacion` | Guarda las referencias: la anotación tras `show clock`, los sellos con zona del prefijo de cada línea, el primer sello con zona del encabezado (`_header_stamp`) y, por bloque de `show clock`, la mejor de las alternativas (`_clock_alt_ref`) |
| D27 | `analisis` | `device_clock_utc(dev, c)`: hora del equipo a UTC con `clock timezone` y `clock summer-time` (IOS, IOS-XE, ASA, NX-OS) o con la tabla de abreviaturas. `clock_offsets`: elige la referencia y escribe `clock_offset_s` y `clock_ref` |
| D27 | `verificaciones.motor_v12` | MG-11: desfase `inferido` con la referencia citada; sin referencia, `MOTIVO_SIN_REFERENCIA` (cobertura «no») o, con la marca `*`/`.`, `MOTIVO_MARCA_SIN_REFERENCIA` (cobertura «si») |
| D28 | `corrida`, `constantes` | Un `.csv` sin el encabezado de eventos del FMC queda `skipped_unsupported` con `CSV_UNRECOGNIZED_MESSAGE`, sin `FileProcessor`; en `files.csv` solo nombre, tamaño, huella, estado y mensaje |
| D29 | `parsers.enrutamiento` | Llena `process`, `age`, `seq` (router) y `seq` (externa); ASA/FTD y NX-OS (métrica `TOS 0 Metric:`, banderas, área de la LSA de red) |
| D29, D26, D27 | `esquema`, `tablas` | Columnas nuevas al final (`esquema`); `tablas` llena `config_filter`, `clock_ref` y `tag_decoded` (`decode_ospf_tag`) |
| D29 | `modelo` | `DEDUP_IGNORE`: la deduplicación por equipo ignora `age` en `lsdb_router` |
| D29 | `analisis` | `lsdb_unique` (identidad y versión, §17.6), `lsdb_edges` (aristas `via = lsdb` al final de `topology_edges`) y `diagram_ospf_areas` (un `diagrams/ospf_area_<área>.dot` por área, que escribe `pipeline`) |
| D30 | `comandos` | `casa_palabra(token, 'palabra:n')` y `resto_tras(tokens, spec)`: la única comparación de palabras; la usan `command_matches` (patrones) y los comparadores por función (LSDB, proceso OSPF, `show ip route <ip>`, `show ip bgp`, `show interface[s] <nombre>`) y los parsers que leen palabras del comando |
| D30 | `parsers.*` | Los mínimos de cada palabra van escritos en los patrones (`show:2 spanning-tree:2`); `tests/netcap/test_abreviaturas.py` comprueba que son coherentes |

### 17.4. Cómo declara una verificación las líneas que busca

Cada verificación de ausencia (y cada fila de `mgmt_plane`) declara en `verificaciones.ayudas.LINEAS_EJEMPLO` las
líneas de configuración que buscaría, incluidas las variantes con palabra de secreto que un filtro podría quitar:

```python
LINEAS_EJEMPLO = {
    'MG-05': ('ntp server 192.0.2.1', 'ntp server 192.0.2.1 key 1', 'ntp peer 192.0.2.1 key 1'),
    'MG-06': ('logging host 192.0.2.1', 'logging 192.0.2.1', 'logging host inside 192.0.2.1',
              'logging server 192.0.2.1'),
    ...
    'ntp': ..., 'logging_host': ..., 'snmp': ...,      # filas de mgmt_plane
}
```

- `afirma_ausencia(dev, clave)`: `True` con configuración completa, o filtrada si `config_hides(*LINEAS_EJEMPLO[clave])`
  es falso. En alcance parcial es `False` y cada verificación decide como antes, con la evidencia presente.
- `excluida_por_filtro(dev, clave)`: alcance filtrado y el filtro pudo quitar esas líneas → la verificación queda no
  evaluada con `MOTIVO_FILTRO`, salvo evidencia presente; si `FILTER_RESOLVERS` tiene un comando operativo para
  ella, lo decide su salida (MG-05 con `show ntp associations`) o `comandos_faltantes.txt` lo pide.
- Una verificación nueva que afirme ausencia agrega su entrada a `LINEAS_EJEMPLO` y usa estas dos ayudas; no lee
  `config_complete` ni el filtro directamente. El texto de un hallazgo en alcance filtrado no dice «configuración
  completa».

**Ausencias con un comando operativo (1.8.0).** `prueba_ausencia(dev, familia)` es verdadera solo si hay una salida
`parsed` y sin filtro de la familia, y ninguna otra a la que le falte una parte, sin su copia entera. La piden MG-05,
ST-06, RT-01, L2-01 (si la base de VLAN no sale de la configuración) y FW-09 en pfSense. Un comando con error, sin una
sola línea, cortado o filtrado nunca prueba que algo no está; un «no hay» dicho por el equipo (`%NTP is not enabled.`,
una tabla de SA con encabezado y sin filas), sí. Ninguna verificación mira si **hubo** comando: mira si respondió. Dos
casos no quitan lo que ya se sabe: un comando de más que respondió con error, y un par de IPsec que alguna salida muestra
caído, que conserva su ST-06 aunque otra esté cortada.

### 17.5. Referencia de hora: fuentes y orden

La referencia es una hora UTC que trae la captura, con zona explícita. Se usa la primera que exista, en este orden:

1. **Anotación** de la herramienta de captura justo después de `show clock` (`CAPTURE_ANNOTATION_UTC_RE`; la de
   antes).
2. **Prefijo** con zona en la línea del comando `show clock` o de su salida (`[2026-12-04T10:43:03Z] `).
3. **Encabezado**: el primer sello ISO 8601 con zona antes del primer prompt del archivo.
4. **Nombre del archivo**: `<equipo>_<AAAAMMDDTHHMM[SS]Z>.<ext>` (hora UTC).

Un sello sin zona nunca es referencia; la hora de la corrida y la fecha de modificación del archivo tampoco.
`clock_ref` cita `archivo:línea` (fuentes 1 a 3) o el nombre del archivo (fuente 4). La hora del equipo se pasa a
UTC con `clock timezone <nombre> <h> [<m>]` si su nombre es el que muestra `show clock`; con `clock summer-time`,
decide la abreviatura si el nombre de verano es distinto y, si es el mismo, la regla (`recurring`, `date` o la
forma de NX-OS; por defecto la de EE. UU.) aplicada a la hora local. Sin esa configuración, la tabla de
abreviaturas (`TZ_OFFSETS`). `clock_offset_s` = hora del equipo en UTC − referencia. Sin referencia, `clock_offset_s`
y `clock_ref` quedan vacíos.

### 17.6. Identidad de un LSA

`analisis.lsdb_unique` reúne los LSA de todos los equipos y procesos. La identidad **no** lleva la secuencia:

| LSA | Identidad |
|---|---|
| Router | (área, anunciante, Link State ID) |
| Externa | (anunciante, prefijo, longitud) |
| Red | (área, anunciante, Link State ID) |

El área se compara punteada (`0` = `0.0.0.0`, `ospf_area_key`). De cada LSA se usa una sola versión completa: la de
mayor secuencia (`lsa_seq_rank`, entero con signo de 32 bits: `0x80000001` es la menor; una con secuencia gana a una
sin ella); a igual secuencia o sin secuencia, la del primero que lo reporta. Todos los enlaces de un LSA de router
salen de esa versión (equipo, proceso, secuencia). Así un LSA refrescado entre dos capturas cuenta una vez y la
misma LSDB vista por dos equipos da las mismas aristas, los mismos conteos y los mismos DOT.

### 17.7. Pruebas y versiones

- `tests/netcap/test_v150.py`: criterios de D26 (a)–(j), D27 (a)–(f) y el sello en el prefijo, D28 (a)–(c).
- `tests/netcap/test_lsdb_ospf.py`: LSDB sintética de un área (4 routers, red de tránsito, punto a punto, stub y tres
  externas de dos ASBR), la misma LSDB vista por dos equipos, LSA refrescados, ASA/FTD y NX-OS.
- `tests/netcap/test_abreviaturas.py`: tabla de casos, coherencia del registro (cada patrón con su abreviatura mínima
  resuelve a su parser y ninguna casa con dos parsers de la familia; dos excepciones previas, listadas con su motivo),
  el verbo con dos letras y la misma captura con comandos completos y abreviados.
- Determinismo: dos corridas sobre la misma entrada dan las mismas tablas, también en `clock_offset_s`; la prueba de
  que las demás tablas no cambian (`test_inventario_ip.py`) ya no lo exceptúa.
- Suite: 403 pruebas (1 omitida); selftest 608/608.
- ConfigParser 1.5.0; Netcap 1.8.0; motor ACP sin cambios (1.2.0).

## 18. Listo para sitio (ConfigParser 1.6.0)

### 18.1. Objetivo y modelo de operación

Que el producto corra en el equipo del cliente y no falle. El consultor lo corre **en un equipo del cliente** y solo
se lleva la salida. Consecuencias:

1. No se controla el equipo: sistema desconocido, sin red, sin instalar nada, usuario sin privilegios y una
   protección que puede bloquear ejecutables sin firma. Lo que haga falta (Python incluido) va en el kit antes de la
   visita.
2. No hay segunda oportunidad: las capturas no salen del sitio. Lo que puede fallar se comprueba **antes** de
   procesar, y lo que falla a medias no tumba el resto.
3. Lo que sale va cifrado con llave pública; en el sitio solo hay llaves públicas.
4. Antes de irse, el operador tiene que saber qué falta: lo dice el producto, no su memoria.

Netcap 1.9.0; motor ACP sin cambios (1.2.0). No se crean verificaciones ni tablas: con una entrada que no ejercita
un cambio, las tablas y los reportes son los de la 1.5.0 (salvo la versión). Fuera de esta versión: R-06 a R-12
(D32 a D38) y los parsers nuevos (pasan a la 1.7.0), la llave post-cuántica de age, un Python portátil para Linux y
Windows de 32 bits. Procedimientos: `docs/GUIA_CAMPO.md` (sitio) y `docs/CIFRADO.md` (llaves, ensayo, descifrado).

### 18.2. Decisiones

| # | Decisión | Motivo |
|---|---|---|
| D39 | Todo nombre de `export/` que sale de la entrada y pasa de 120 caracteres queda `<primeros 30>~<8 hex>~<últimos 80>` (8 hex del SHA-256 del original): el mismo en cada corrida y distinto para orígenes distintos | Una captura bajo 8 niveles de carpetas daba un nombre de 275 y la corrida terminaba en «ERROR interno», sin paquete |
| D40 | Una falla de escritura de una salida derivada borra el parcial y la corrida sigue (código 2, `outputs_not_written`); una común, el disco lleno o más de 20 derivadas son fatales con texto fijo (código 1, sin paquete) | Cualquier `OSError` terminaba en «ERROR interno», sin paquete y sin decir qué hacer |
| D41 | Un `.docx` o RTF que no se puede leer queda `skipped_corrupted` con instrucción; batería permanente de entradas dañadas | Un problema de la entrada debe decir qué hacer, no `error` con el tipo de excepción |
| D42 | `tools/ci_local.py`, único guion de comprobación, y CI en Linux y Windows con Python 3.8 y el actual | Hasta la 1.5.0 todo se corría a mano y nada probaba la entrega extraída |
| D43 | Lanzadores `procesar.cmd` y `procesar.sh` que buscan Python 3.8 o posterior (variable, kit, sistema); `LEEME.txt` no pide instalar Python; la consola dice con qué Python corre | En el equipo del cliente no se puede instalar nada |
| D44 | Verificación previa antes de crear la carpeta de la corrida (copia íntegra, escritura, espacio) y `comprobar` (la misma verificación y una corrida sintética con la `config/` real) | Una copia dañada, una carpeta sin escritura o un disco lleno se detectan antes de procesar, no a medias |
| D45 | Reformula D31: `export.zip` se cifra en formato age v1 (X25519) en Python puro, se verifica de ida y vuelta y solo entonces queda `export.zip.age`; código 4 si falla. En el equipo de cada dueño (nunca en el que procesa), `tools/llaves.py` y `tools/descifrar.py` | D31 llamaba a `age.exe`, que un equipo protegido bloquea; el mismo formato sale del propio producto y lo abre `age` |
| D46 | El código 3 lista los archivos de entrada implicados (sobre todas las coincidencias) y, si todas se atribuyen a un archivo, qué hacer | En sitio, el operador no sabía qué apartar |
| D47 | Avance cada 5 s, bloque «CIERRE DE SITIO», `config/equipos_esperados.txt` opcional y `local_only/consola.txt` | El operador no sabía qué faltaba antes de irse ni le quedaba guardado lo que vio |
| D48 | La entrega lleva `COMANDOS_CAPTURA.txt`, `GUIA_CAMPO.txt` y `CONSTANCIA_CIFRADO.txt`; `tools/armar_kit.py` arma el kit con Python embebibles verificados por huella | El kit se armaba a mano, sin lista de comandos ni guía, y la decisión del cliente sobre su llave no quedaba por escrito |

### 18.3. Qué módulo hace qué

| Decisión | Módulo | Qué hace |
|---|---|---|
| D39 | `netcap.util` | `safe_name(s, max_len=120)`; el `_` de un nombre reservado de Windows va antes de acotar |
| D40 | `netcap.salidas.exportador` | `Exporter.is_derived(rel)` (derivadas: `raw_sanitized/`, `configs_sanitized/`, `devices/`, `acp/`) y `Exporter._guarded`, por donde pasa toda escritura: borra el parcial y anota la derivada o lanza `FatalError` |
| D40 | `netcap.pipeline`, `netcap.salidas.reportes`, `netcap.cli`, `netcap.constantes` | Tablas después de las derivadas; sección «Salidas no escritas» de `00_LEEME_REVISION.md`; consola; `WRITE_FATAL_TEXT` y `NOT_WRITTEN_ACTION` |
| D41 | `netcap.entradas`, `netcap.corrida` | `DamagedDocument` (zip roto, sin `word/document.xml`, XML inválido, `zlib.error`, `NotImplementedError`, `RuntimeError`; RTF con grupos sin cerrar o más de `RTF_MAX_DEPTH`); una cláusula en `corrida` da `skipped_corrupted` con `DAMAGED_DOCUMENT_MESSAGE` |
| D42 | `tools/ci_local.py`, `.github/workflows/ci.yml`, `netcap_parser.py` | Seis pasos: suite, selftest, entrega (dos armados idénticos), comprobar, procesar y cifrado; la fachada agrega su carpeta a `sys.path` cuando corre como guion (Python portátil, `-I`) |
| D43 | `procesar.cmd`, `procesar.sh`, `procesar.py`, `orquestador._cabecera`, `tools/armar_entrega.py` | Búsqueda: `CONFIGPARSER_PYTHON`; en Windows `python\` (10 o posterior), `python38\` (anterior, o si `python\` falta o no corre), `py -3`, `python`; en Linux `python3`, `python`. Línea «Python <versión> (<ruta>)». La entrega marca cada entrada como Unix y el `.sh` con 755 |
| D44 | `previa`, `orquestador._previa`, `orquestador._comprobar`, `comprobar.py` | `verificar` = `copia_integra`, `escritura` y `espacio` (§18.5); `escribir_captura` (captura sintética `lab-sw-01`); `ErrorConfig` vive en `previa` |
| D45 | `cifrado_primitivas` | X25519 (RFC 7748), HKDF-SHA256 (RFC 5869), ChaCha20-Poly1305 (RFC 8439; ChaCha20 por carriles) y bech32 (BIP-173), solo con `hashlib`, `hmac` y `struct` |
| D45 | `cifrado` | `leer_destinatarios`, `autoprueba`, `cifrar_archivo` (trozos de 64 KiB) y `verificar_archivo` (MAC del encabezado, carga descifrada con la llave de archivo en memoria y SHA-256 igual al de `export.zip`) |
| D45 | `previa.destinatarios`, `orquestador._cifrar` | Nombre casi igual: código 1; autoprueba y llaves antes de procesar; tras código 0 o 2, `.tmp`, verificación, `export.zip.age` y su `.sha256`; si falla, borra lo cifrado y código 4 |
| D45 | `tools/llaves.py`, `tools/descifrar.py` | Oficina, fuera de la entrega: generar el par (sin sobrescribir, permisos 600) y abrir el `.age` comprobando `export.zip.sha256` (sus códigos: `docs/CIFRADO.md` §6) |
| D46 | `netcap.pipeline`, `netcap.constantes`, `netcap.cli` | `_secret_guidance`: archivos implicados por `line_maps` o por el origen único de una salida externa; «Qué hacer» solo si todas se atribuyen; textos `SECRET_*`; las mismas líneas en consola y `run.log` |
| D47 | `netcap.corrida` | `Run.progress(i, n)` con el reloj `corrida._now` (parcheable): «Procesando archivo i de N» si pasaron 5 s |
| D47 | `orquestador` | `_cierre` (de las tablas `devices` y `checks_coverage` y de `missing_command_rows`), `leer_esperados` (clave `host_key`, como el `device_id`) y `_Consola`/`_Duplicado` (`local_only/consola.txt`) |
| D48 | `tools/armar_entrega.py`, `tools/armar_kit.py`, `tools/terceros.json` | `comandos_captura()` desde `COMMAND_CATALOG`; guía y constancia copiadas de `docs/`; kit con `leer_terceros`, `miembros` (rechaza rutas no admitidas) y un `SHA256SUMS.txt` único |

### 18.4. Códigos de salida

| Código | Cuándo | Paquete | Cifrado | Cierre de sitio |
|---|---|---|---|---|
| 0 | Todo procesado | sí | sí, si hay destinatarios | sí |
| 2 | Advertencias: archivos omitidos, comandos sin parser o cortados, ACP con validación ERROR, dos copias del mismo comando que se contradicen, salidas derivadas no escritas | sí | sí, si hay destinatarios | sí |
| 1 | Python viejo, `entrada/` vacía, `config/` inválida, verificación previa fallida, escritura fatal, error interno (desde la 1.8.0, solo fuera de los pasos de §21.17) o interrupción | no (una interrupción durante el cifrado también lo borra, desde la 1.8.0) | no | no |
| 3 | Un valor ya tapado reaparece en el paquete, sale un patrón de alta confianza (llave privada, hash) o se desborda el registro de valores. Un candidato dudoso no detiene la corrida: se tapa y se cuenta (desde la 1.6.1) | no (`export/` se borra) | no | no: archivos implicados y qué hacer |
| 4 | No se pudo cifrar o verificar `export.zip.age` | sí, en claro, sin `.age` | falló | sí |

`comprobar` usa los mismos códigos y no muestra el cierre de sitio (la captura es sintética).

### 18.5. Qué se comprueba antes de procesar

En este orden. La primera falla detiene la corrida con código 1 y un texto fijo con la acción, sin crear la carpeta
de la corrida:

1. **Python** 3.8 o posterior (los lanzadores; `procesar.py` y `comprobar.py` remiten al kit).
2. **Entrada** (solo `procesar`): `entrada/` existe y tiene archivos utilizables.
3. **`config/`**: mapas, `opciones.ini` y `equipos_esperados.txt` legibles y válidos. Antes de leerlos (1.8.0, D110),
   `previa.revisar_parecidos`: si falta el archivo exacto y hay uno con el nombre casi bien (`zones_map.csv.csv`,
   `zones_map (1).csv`), la corrida para con PRE-06, que dice el nombre correcto. Si el exacto está, solo avisa.
4. **Copia íntegra**: cada archivo de `SHA256SUMS.txt` fuera de `config/` existe y su SHA-256 coincide («ERROR
   [PRE-01]: La copia de ConfigParser está incompleta o dañada (<ruta>). No copie nada encima ni borre la carpeta…»).
   Sin la lista: «Aviso [PRE-10]: integridad de la copia no verificada (falta SHA256SUMS.txt).» y sigue.
5. **Escritura**: en `salida/` se crea, se escribe, se relee y se borra `prueba_escritura.tmp` («No se puede
   escribir en <ruta> (<Tipo>)…»).
6. **Espacio**: al menos máx(200 MB, 4 × tamaño de `entrada/`) libres («Espacio libre insuficiente en <unidad>: hay
   X MB y se necesitan Y MB.»).
7. **Destinatarios**, si existe `config/age_destinatarios.txt` (sin él, otro de `config/` cuyo nombre contenga
   `destinatarios`, salvo el ejemplo, da código 1): autoprueba del cifrado (un vector de cada primitiva y un caso de
   respuesta conocida) y cada línea: llave X25519 `age1…`
   válida, ni post-cuántica, ni de prueba, ni de orden bajo, ni una llave privada pegada; de 1 a 20 distintas. Los
   errores citan el número de línea y a lo sumo sus primeros 8 caracteres.

Si todo pasa: «Verificación previa: correcta (copia íntegra: N archivos; espacio libre: X MB)». `comprobar` hace lo
mismo salvo el punto 2 (no lee `entrada/`; el espacio necesario es 200 MB) y después la corrida sintética.

### 18.6. Pruebas y versiones

- `tests/netcap/test_nombres.py` (D39, (a)–(g)); `tests/test_escritura.py` (D40, (a)–(f)); `tests/test_robustez.py`
  (D41: 33 casos y un control en una sola corrida, código 2, sin trazas).
- `tests/test_ci.py` (D42: pasos, resumen y código; la entrega no lleva `.github/` ni `tools/`; la fachada con
  `-I`); `tests/test_lanzadores.py` (D43, (a)–(g); las del `.cmd` solo en Windows, las del `.sh` solo en POSIX).
- `tests/test_previa.py` (D44, (a)–(i), sobre la entrega extraída en una ruta con espacios, ñ, `&` y paréntesis).
- `tests/test_cifrado_primitivas.py` (vectores de los RFC 7748, 5869 y 8439 y de BIP-173), `tests/test_cifrado.py`
  y `tests/test_cifrado_salida.py` (D45, (a)–(k)) y `tests/test_oficina.py` (llaves y descifrado, (a)–(g)); con
  `CONFIGPARSER_AGE` apuntando a un `age` real, las pruebas cruzadas en las dos direcciones (sin la variable, se
  omiten; el CI de Linux la define).
- `tests/test_codigo3.py` (D46, (a)–(f) y atribución por salida); `tests/test_cierre.py` (D47, (a)–(g));
  `tests/test_kit.py` (D48, (a)–(e) y la constancia de la entrega real).
- Muestras: el `export/` de `tests/netcap/samples` es el de la 1.5.0 salvo la versión, las fechas y las huellas del
  programa; `expected_results.json` solo cambia la versión.
- Suite: 600 pruebas (en Linux, con `CONFIGPARSER_AGE`, se omiten 5: cuatro que solo corren en Windows y la de
  LibreOffice si no está instalado); selftest 608/608; `tools/ci_local.py` OK con Python 3.8 y el actual.
- ConfigParser 1.6.0; Netcap 1.9.0; motor ACP sin cambios (1.2.0).

## 19. Decisiones D66–D85 (1.6.1)

La 1.6.1 se entrega como kit completo (reinstalación, §11 de la guía de campo) y trae el aplicador de parches
(D66–D76), el diagnóstico (D77–D85) y la salida en inglés. Una línea por decisión; el código las cita por su número.

| # | Decisión |
|---|---|
| D66 | Todo cambio se entrega como parche; el kit completo va solo para una máquina nueva, una reinstalación o un cambio de Python |
| D67 | El parche trae la versión destino completa del producto (sin Python) y las listas de todas las bases que acepta; invariante de la CI: el árbol parchado es idéntico al kit completo destino fuera de `config\`, `input\`, `output\` y `patch_history\` |
| D68 | Zip con una sola carpeta raíz `ConfigParser_patch_<base>_to_<destino>\` (`APPLY_PATCH.cmd`, `apply_patch.sh`, `PATCH.txt`, `applier\`, `payload\`, `lists\`); el aplicador ubica el kit subiendo hasta 3 niveles o por argumento, rechaza las rutas `\\…` y corre con el Python del kit |
| D69 | El parche solo toca el producto y `patch_history\`: nunca escribe en `output\` (salvo la sonda de la marca) ni toca `input\`, `config\options.ini` u otros archivos del cliente; los ejemplos y `config\README.txt` se reemplazan solo si están intactos |
| D70 | Paso 1, sin cambiar nada: versión por huella, guarda de inicio, escritura, archivos renombrables y abribles, largo de ruta, espacio y corrida en curso; motivos `PAR-nn` dictables |
| D71 | Secuencia: la lista se retira antes de la compuerta y se instala al final; el producto se verifica con la compuerta puesta; los puntos de entrada se instalan después de verificar |
| D72 | La reversión usa el mismo motor (`llevar_a`) con objetivo `previous_state.json` y fuente `backup\`; revertir un parche anterior sobre una versión más nueva se niega |
| D73 | Compatibilidad: sin secciones ni claves nuevas en `options.ini`; la reversión nunca toca `output\`; la previa avisa del parche a medias (`patch_history\IN_PROGRESS.json`) con código 1 |
| D74 | Confianza: zip con su `.sha256`, huella confirmada por teléfono antes del envío y mostrada en `PATCH.txt` en los dos formatos de `certutil`; sin firma en la 1.6.1 |
| D75 | `parche/`, `tools/armar_parche.py` y `parche/bases/` en el repositorio, bajo la prueba estática; sin `subprocess`, `ctypes` ni red |
| D76 | Registro del aplicador: `patch_history\log.txt` y un `apply_<fecha>.txt` por ejecución, con las plantillas de huecos tipados de D81 |
| D77 | Traza técnica `output\<corrida>\local_only\trace.txt` siempre: en memoria hasta que existe la carpeta de la corrida y después al disco en cada etapa, con la depuración de `run.log` |
| D77b | `output\last_error.txt`: código de motivo, versión, fecha y referencia de los errores previos a la carpeta de la corrida; una corrida que pasa la previa lo reemplaza por una línea sin error |
| D78 | Pila normalizada (rutas relativas al kit y `<python>/<módulo>`), nunca el mensaje ni valores; referencia `módulo:línea@versión` para dictar y huella de 6 caracteres para agrupar |
| D79 | `diagnose.cmd` y `.sh`, autónomos y sin compuerta: primero la integridad con `hashlib` y `os`; con diario de parche o copia no íntegra no importan nada de `motor\` |
| D80 | Paquete `output\diagnose_<AAAAMMDD_HHMMSS>\`: `diagnostic.txt` en claro y el zip cifrado solo con la copia íntegra, destinatarios y cifrado que funciona; si no, en claro y con aviso; nunca se manda solo |
| D81 | Validador: cada línea casa con una plantilla fija de huecos tipados y lo que viene del disco se valida al empaquetar; lo que no casa se omite; nunca salen nombres de archivo del cliente, equipos, IP, contenido, mensajes de excepción, rutas absolutas, usuario ni máquina |
| D82 | Sin módulos nuevos de la biblioteca estándar; lo vigila la prueba estática |
| D83 | El diagnóstico va en la 1.6.1, el primer parche |
| D84 | La guía de campo explica qué hacer si algo falla, el parche a medias y la reinstalación sin perder datos; la herramienta nunca se conecta a la red |
| D85 | Carpeta sincronizada o de red: la previa y `check` avisan en consola sin cambiar el código (heurística por variables y rutas de servicios de sincronización y `\\…` para una unidad de red) |

## 20. La 1.6.1 tal como se entregó

### 20.1. Objetivo

Kit completo (no parche sobre la 1.6.0): `ConfigParser_v1.6.1.zip` y el kit de campo, con Python embebible. Todo lo
que ven el operador, el cliente y quien lee el paquete está en inglés (consola, códigos de motivo, `files.csv`,
`run.log`, reportes, Excel, HTML, `00_README_REVIEW.md`, manifiesto, diagnóstico, traza, `config\` y documentos de
la entrega), también los **nombres** de archivos y carpetas y los encabezados de los
CSV de `tables\` (§20.9). Netcap 1.9.1; motor ACP 1.2.0. Las decisiones D66–D85 están en §19;
esta sección describe lo construido, sin repetirlas. El detalle para el cliente, en inglés: `CHANGELOG.md`.
Sale con la protección de secretos por contexto (§20.10): la 1.6.0 dejaba en claro valores cuya palabra o forma no
estaba en sus listas.

### 20.2. Qué módulo hace qué (nuevo o cambiado desde la 1.6.0)

| Módulo | Qué hace |
|---|---|
| `motor/motivos.py` | Catálogo cerrado de códigos de motivo (§20.3); `AVISOS`, `CORRIDA`, `PARCHE` |
| `motor/orquestador.py` | Además de lo de §18: opciones en inglés y `CLAVES_VIEJAS` (una opción de la 1.6.0 da `CFG-03` y nombra la nueva); toma la marca y, si es huérfana, `corrida_cortada` (§20.4); `with_retries` le pasa la pausa a Netcap (`Options.retry_wait`) |
| `motor/previa.py` | Además de §18.5: `COPIA_DANADA` y `COPIA_DANADA_DIAG` (PRE-01 de los lanzadores del diagnóstico), `RUTA_LARGA` y su texto (§20.5), `LISTO` («READY: this computer can process.») |
| `motor/marca.py` | `output\IN_USE.txt` (corrida en curso, `PRE-08`); `Marca.huerfana` si se tomó la de una corrida que no terminó |
| `motor/ubicacion.py` | Aviso `PRE-09` de carpeta sincronizada o de red (D85) |
| `motor/diario_parches.py` | Con `patch_history\IN_PROGRESS.json`, código 1 y el texto de la compuerta (`PRE-07`, D73) |
| `motor/traza.py` | Traza técnica `local_only\trace.txt`, `output\last_error.txt` y referencia `módulo:línea@versión` (D77, D77b, D78); acepta la biblioteca estándar dentro de `pythonNN.zip` (§20.5) |
| `motor/consola.py` | `local_only\console.txt` (D47), separado del orquestador sin cambiar su comportamiento |
| `diagnose.py`, `diagnose_templates.py`, `motor/diagnostico_completo.py`, `diagnose.cmd`/`.sh` | Diagnóstico autónomo y validador de plantillas (D79–D81) |
| `motor/netcap/perfil.py` | Perfil de estructura de un `.txt` sin prompts (§20.6) |
| `motor/netcap/redaccion/contexto.py` | Qué es secreto por su lugar (§20.10) |
| `motor/netcap/redaccion/crudo.py` | Bloqueo por contenido y columnas de contraseñas (§20.10) |
| `motor/netcap/pipeline.py` | El nombre del archivo de entrada se depura antes de usarlo en `raw_sanitized/` |
| `motor/netcap/util.py` | `fs_path` (`\\?\`) y `with_retries` (5 intentos, 1 s) |
| `motor/netcap/comparacion.py` | `--diff` contra una exportación de la 1.6.0: `LEGACY_VALUES` y `LEGACY_PATTERNS` traducen los valores viejos al leer, `LEGACY_TABLES` los nombres de tabla y `LEGACY_COLUMNS` los de columna (§20.9) |
| `parche/` (`compuerta.py`, `aplicador/`, `APPLY_PATCH.cmd`, `apply_patch.sh`, `PARCHE.plantilla.txt`, `bases/`) | Aplicador de parches (D66–D76); códigos `PAR-01` a `PAR-24`. En el zip, `aplicador/` sale como `applier\` y la plantilla como `PATCH.txt` |
| `tools/armar_parche.py` | Arma `ConfigParser_patch_<base>_to_<destino>.zip` |
| `tools/buscar_espanol.py` | Detector de español visible; obligatorio en 0 desde EN-I; desde EN-P5 también marca los nombres viejos y desde EN-Q3 revisa los textos del código con `tools/palabras_160.txt` (§20.9) |
| `process.cmd`/`.sh`, `check.cmd`/`.sh` | Comprueban su guion y avisan de `CONFIGPARSER_PYTHON` (§20.5) |

### 20.3. Códigos de motivo

`motor/motivos.py` tiene **50 códigos** en cuatro grupos: `PRE` (12, verificación previa), `CFG` (11, configuración,
`input\`, llave de seudónimos y nombres de la 1.6.0), `COR` (3, fallas después de la previa) y `PAR` (24, aplicador de parches). La
consola los muestra como `ERROR [PRE-02]: …`; son **avisos** (`Warning [PRE-09]: …`, no cambian el código de salida)
`PRE-09` a `PRE-12`. Un código nunca cambia de motivo; uno retirado no se reutiliza. La guía de campo §14 lleva la
tabla con las descripciones del catálogo tal cual. Los **códigos de salida** 0–4 no cambian (§18.4).

### 20.4. Corrida cortada (`PRE-12`)

Si la ventana se cerró con la X o el equipo se apagó, no hubo limpieza de emergencia y la marca `output\IN_USE.txt`
quedó sin dueño. La siguiente corrida de `process` la toma como **huérfana** y, antes de crear su carpeta, mira solo
la carpeta `AAAAMMDD_HHMMSS[_n]` **más reciente** de `output\` (orden por sello y `_n` numérico). Esa corrida no terminó si
le falta `local_only\console.txt`, que se escribe al final, y algo prueba que empezó: `local_only\trace.txt`, un paquete temporal
o `export\` sin `export.zip`. Entonces se borran su `export\` y todo archivo del paquete (`orquestador.PAQUETE`), también un
`export.zip` completo: si faltaba cifrarlo, está en claro (1.8.0). Queda `local_only\`. Las corridas anteriores no se tocan, ni una
que terminó. La consola y el `run.log` de la corrida nueva dicen `Warning [PRE-12]` con las rutas relativas y nombran lo que no se
pudo borrar. En un sistema de archivos sin candados la marca no cuenta como huérfana.

### 20.5. Windows (prueba en Windows 11, EN-L y EN-M)

- **Rutas `\\?\`** (`netcap.fs_path`) también para la captura sintética de `check`, la prueba de escritura, la
  marca de la autoprueba y el paquete del diagnóstico.
- **Ruta larga:** con la carpeta del kit de más de `RUTA_LARGA = 190` caracteres (solo en Windows), `PRE-01`,
  `PRE-02` y el diagnóstico agregan «The ConfigParser folder path has N characters and Windows cannot handle it: move
  the whole folder to a short path, for example C:\ConfigParser\, and run again.». Los `.cmd` no dicen el largo.
- **Archivo tomado** (antivirus, respaldo): `with_retries`, 5 intentos con 1 s entre uno y otro ante `PermissionError`,
  para la huella y el cifrado de `export.zip`; la limpieza de emergencia nombra lo que no pudo borrar. En el
  aplicador, un archivo en uso en el paso 1 es `PAR-19`, no «falta».
- **Lanzadores:** comprueban que su guion exista antes de buscar Python (`ERROR [PRE-01]` con el texto de copia
  dañada, código 1; los del diagnóstico remiten a la guía, sección "Reinstall without losing data"). Si
  `CONFIGPARSER_PYTHON` no apunta a Python 3.8 o posterior, avisan y siguen con la búsqueda de siempre (kit, sistema).
- **Biblioteca estándar en `pythonNN.zip`** (Python embebible): la traza escribe sus marcos como `<python>/módulo`
  (también desde `.pyc`) y el diagnóstico los valida por pertenencia al zip, sin abrirlo como carpeta.
- Aplicador: tras `REVERT`, una línea dice que la comprobación siguiente la corre la versión restaurada; una
  pregunta de `REPAIR` sin respuesta termina su línea.

### 20.6. Capturas sin prompt (161-H, 161-I)

Un `.txt` sin prompts de equipo recibe en `files.csv` un perfil de estructura (`profile`, `profile_counts`; solo
conteos, nunca texto). Con el veredicto `script_without_prompts` se lee en modo guion: cada comando conocido abre un
comando como si tuviera el prompt `equipo# comando`, y el nombre del equipo sale de la configuración, de
`show version` o del nombre del archivo. El contenido de FTD usa la familia CLISH. Código: `motor/netcap/perfil.py`;
pruebas: `tests/test_perfil.py` y `tests/test_modo_script.py`.

### 20.7. Parches y diagnóstico

Decisiones en §19 (D66–D76 parches, D77–D85 diagnóstico, traza y carpeta sincronizada). Lo que se ve: el cliente
escribe `REPAIR` o `CONTINUE`; `patch_history\` guarda el diario `IN_PROGRESS.json`, `log.txt`, un
`apply_<fecha>.txt` por ejecución, `CONTINUE.cmd` y `REVERT.cmd` (y por versión `backup\`, `new\`, `set_aside\` y
`previous_state.json`). `diagnose.cmd` deja `output\diagnose_<AAAAMMDD_HHMMSS>\` con `diagnostic.txt` y
`diagnostic.zip.age` (o un zip en claro con aviso); los nombres de `input\` van solo a `local_only\file_map.txt`, que no
se envía. La 1.6.1 se entrega como kit completo; el parche `1.6.0 → 1.6.1` se arma y se ensaya en las pruebas (`test_armar_parche`, `test_parche_invariante`,
con la base `parche/bases/1.6.0.txt`).

### 20.8. Pruebas y versiones

- Suite: **1020 pruebas** (12 omitidas en Linux: las que solo corren en Windows y las que piden herramientas
  externas); selftest **608/608**; `tests/test_modulos.py` (20) con `python -m unittest`.
- `tests/test_windows_161.py`: los arreglos de Windows simulados en cualquier sistema (ruta larga con `EN_WINDOWS`
  fijado en los dos sentidos, `fs_path` desviado, `PermissionError`); W-02 en `test_diagnostico_completo`, W-03 y W-17
  en `test_lanzadores`, W-06 en `test_marca`, W-08, W-11 y W-18 en `test_parche` y `test_parche_e2`.
- Otras de la 1.6.1: `test_motivos`, `test_traza`, `test_diagnostico*`, `test_parche*`, `test_armar_parche`,
  `test_perfil`, `test_modo_script`, `test_previa_161`, `test_marca`, `test_sin_espanol` (detector en 0), `test_columnas_ingles`, `test_textos_ingles` y
  `test_documentos_161` (textos citados en `README.txt` y la guía existen en el código; garantías iguales en §3 y en
  `CONTEXTO_IA.md` §7).
- `tests/netcap/test_contexto.py` (§20.10): palabra clave × forma del valor × plataforma, y cada excepción en los dos
  sentidos. Los casos se generan de las listas del código y de `tests/netcap/fixtures_cor1/`.
- `tools/ci_local.py`: suite, selftest, entrega armada dos veces e idéntica, `check`, `process` y corrida
  cifrada desde la entrega extraída. CI (`.github/workflows/ci.yml`): matriz `ubuntu-latest` y `windows-latest` con
  Python 3.8 y 3.x (3.8 de Linux en `ubuntu-24.04`) y el trabajo `kit` en `windows-latest`: arma el kit con los
  Python embebibles verificados por huella, lo extrae en una ruta con espacios y acentos y corre `check.cmd` y
  `process.cmd` con cifrado (`python\` y `python38\`), buscando «Encryption: export.zip.age».
- ConfigParser 1.6.1; Netcap 1.9.1; motor ACP 1.2.0. Probado en Windows 11 con Python 3.13, 3.15.2 y 3.8.10.

### 20.9. Nombres en inglés (EN-P, EN-Q)

Lo que ve el operador va en inglés, también los nombres de archivos y carpetas; la 1.6.1 no se había entregado, así
que sale con ellos sin cambiar de versión. Tabla completa (1.6.0 → 1.6.1) en `CHANGELOG.md`. Decisiones:

| # | Decisión |
|---|---|
| R1 | Verbos para lo que se corre (`process`, `check`, `diagnose`) y sustantivos para lo que se lee (`README.txt`, `FIELD_GUIDE.txt`, `input\`, `output\`, `config\options.ini`, `report.html`, `patch_history\`…) |
| R2 | `motor\`, los módulos, funciones, variables, comentarios, pruebas y los módulos de `applier\` no cambian; tampoco las fuentes del repositorio (`docs/GUIA_CAMPO.md` sale como `FIELD_GUIDE.txt`, `docs/CONSTANCIA_CIFRADO.txt` como `ENCRYPTION_RECORD.txt`, `parche/aplicador/` como `applier\`, `parche/PARCHE.plantilla.txt` como `PATCH.txt`) ni los valores internos del diario (`aplicar`/`revertir` en `IN_PROGRESS.json`) |
| R3 | El paquete también: `00_README_REVIEW.md`, `report.html`, `missing_commands.txt`, `reports\summary.md`…, `tables\changes.csv` e `ip_inventory.csv`. Las herramientas de oficina que lean `export.zip` por nombre deben buscar los nuevos |
| R4 | Un nombre de la 1.6.0 que el operador traiga se detiene con `CFG-11` (código 1, nada procesado), que nombra el nombre nuevo; así nunca conviven dos nombres. `diagnose` lo informa y sigue |
| R5 | Sigue siendo la 1.6.1 |
| C1 | 28 encabezados de CSV, en 13 de las 48 tablas, pasan a inglés; mismas tablas, misma posición y mismo contenido. Es la decisión explícita que pide la garantía 10 (§3). Tabla completa en `CHANGELOG.md` |
| C2 | Un dato que significa lo mismo lleva el nombre que ya tenía en otra tabla (`interface`, `domain`, `object`, `type`, `role`, `category`, `condition`); su descripción en `COLUMN_LABELS` dice qué es en cada una. `fuente` es `data_source` porque `source` ya existía con otro sentido |
| C5 | `--diff` sigue leyendo paquetes de la 1.6.0: traduce al leer la única columna que usa (`routes.fuente`, `comparacion.LEGACY_COLUMNS`) y los textos que compara (`pf regla N`, `dominio N`, `redundancia …`, `trunk (permitidas …)`, en `LEGACY_PATTERNS`). Una política sin nombre pasa de `acp-sin-nombre` a `acp-unnamed` sin traducción: `--diff` ya no empareja los equipos `acp-*` |

- **`CFG-11`** (`previa.NOMBRES_VIEJOS`, en `orquestador._inicio` después del diario de parches y antes de leer
  `config\`): `config\opciones.ini`, `age_destinatarios.txt`, `equipos_esperados.txt`, `ciclo.csv`, `entrada\`, `salida\`
  y la llave `llave_seudonimos.txt`. Copia en `diagnose_templates.NOMBRES_VIEJOS` y en `ap_comun.NOMBRES_160` (las
  pruebas las fijan). Un parche desde la 1.6.0 nunca toca `config\` (D69): termina con `CFG-11` hasta que el operador
  renombra, y tras «Patch applied» la consola lo dice. La guía, sección «Reinstall without losing data», lleva la tabla
  y los pasos (`config\`, `options.ini` con las claves en inglés, la llave a `output\pseudonym_key.txt`, capturas en
  `input\`).
- **Compatibilidad:** `--diff` lee un paquete 1.6.0 (`comparacion.LEGACY_TABLES`: `cambios`, `inventario_ip`); el
  aplicador acepta una base 1.6.0 (`procesar.py`/`comprobar.py` en `ap_comun.PUNTOS` y `KIT`, la corrida a medias en
  `salida\` de `ap_guardas`); PRE-06 reconoce un archivo con «destinatarios». Los parches nacieron en la 1.6.1, así que
  `patch_history\` no tiene nombres viejos que aceptar.
- **Detector** (`tools/buscar_espanol.py`, EN-P5): los nombres viejos son marca. Sin excepciones generales; solo
  `COMPATIBILIDAD` (un nombre viejo junto a su nombre nuevo en la misma línea: `CFG-11`, PRE-06, `--diff` y el aplicador
  sobre una base 1.6.0; cada par dice por qué y una prueba lo fija contra el código) y `FUENTES` (rutas del repositorio,
  R2). `tests/test_nombres_ingles.py` revisa los nombres del kit, del parche, del historial y del diagnóstico.
- **Detector, nombres y textos del código** (EN-Q3, C6, `tests/test_sin_espanol.py`): la lista corta de palabras no vio las
  columnas ni textos como «usuario X». Ahora falla también si:
  - una tabla, una columna, una clave de `manifest.json` o de los `.meta.json`, o un estado de `commands.csv` o
    `files.csv` trae una palabra que no está en `PALABRAS_APROBADAS`. Si es inglés, se agrega ahí;
  - un texto literal de `motor/` o de los guiones de la raíz trae una palabra de `tools/palabras_160.txt`: las que
    salían en los textos de la 1.6.0, en español, y ya no salen en los de hoy. Quedan fuera los nombres internos (claves de
    diccionario) y las 15 definiciones de `EXCEPCIONES_CODIGO`, cada grupo con su motivo: la comparación de reportes y la
    línea de comandos de `fmc_acp.py`, `--help` y `--selftest` de Netcap y `LEGACY_PATTERNS`.
  Límite: una palabra en español que no estaba en la 1.6.0 no se reconoce; se agrega a la lista.

### 20.10. Secretos por contexto

Hasta la 1.6.0, un valor se tapaba si su palabra **y** su forma estaban en una lista: lo que nadie previó salía en
claro, y lo parecido a un secreto detenía la corrida. Ahora:

| # | Decisión |
|---|---|
| D98 | Lo que sigue a una palabra clave es secreto por su lugar. Una palabra es clave si lo es **alguna de sus partes** (`redaccion.contexto.RAICES`), separadas por `-`, `_`, `.`, `/`, `:` o mayúscula interna, con una cifra al final, o pegadas (`key-octet-string`, `RADIUS_SECRET`, `apiKey`, `key1`, `rootpw`; de `snmp.community` o `user/pass` cuenta lo último), salvo que la última hable de la llave y no la traiga (`key-chain`: `SOBRE`). Vale en configuración, salida cruda y texto libre, con **una sola lista** de claves. Lo que va entre comillas se analiza por dentro. Un rótulo no está exento: `Password X` se tapa, y `Password Policy` no, porque lo que sigue es sintaxis. El valor empieza tras los calificadores y termina donde empieza la sintaxis conocida o la línea; si después de la sintaxis viene anunciado (`ascii`, `hex`, `0`, `7` o `:`), también es el valor. Una palabra que termina en `=` y no tiene nada pegado detrás es un valor (base64), no un parámetro |
| D99 | Las excepciones (`EXCEPCIONES`) son una lista cerrada por contexto (`send-community`, `feature password`, `ntp trusted-key`…), cada una con una prueba que falla si sobra; cada una calla solo sus palabras, no la línea (`aaa authorization … password V` se tapa), y ninguna protege un valor que no puede ser un nombre (`nombre_no`: letras y cifras alternadas, o base64). Solo cuenta como interfaz lo que empieza con un prefijo conocido (`Gi`, `Te`, `Vlan`…) y no sigue a una palabra que escriben los equipos: `server-key Vlan2026` se tapa. Una política de contraseñas no trae ninguna: se reconoce por su forma, una opción seguida de un número o un estado hasta el final (`POLITICA_RE`: `min-length 8`, `case-check enabled`), y lo mismo una lista de palabras separadas por comas (`policy=read,password,web`). Olvidar una excepción tapa de más. Olvidar una palabra clave sí puede fugar: por eso hay un segundo reconocedor y límites declarados. **Un nombre propio no es una clave** (`sin_nombres`), y la regla vale para toda palabra que **cualquiera** de los dos reconocedores tome por clave: no lo es la palabra que sigue a una de `NOMBRA` (`access-list`, `object`, `nameif`, `route-map`, `vlan`…) o a un `=`, la que está entre paréntesis (`nat (X,Y)`), la que está sola entre comillas, ni la que a media línea no está escrita como sintaxis (`pre-shared-key` sí; `SRV-OTP`, `token_in` y `bomba-pw` no), salvo que lleve detrás `:`, `=` o puntos, o un valor que no puede ser un nombre. En texto libre es clave la palabra escrita como sintaxis, o la que precede a un valor que no puede ser un nombre: `WPA2-PSK norte` se lee como nombre y `WPA2-PSK Zx7kQm41pT` se tapa |
| D100 | **Dos reconocedores que no se parecen.** El contexto y `redaccion.candidatos` (la búsqueda de la 1.6.1 anterior, completa, más clave y valor separados por un signo, también `=>`; parte las palabras por `:`). Los dos tapan, sobre la línea original, y los dos alimentan el autochequeo. Solo comparten las excepciones y los lugares de nombre |
| D101 | Lo dudoso se tapa y se cuenta (`<REDACTED:candidate>`, clase `candidate`) en su línea y sin contar en SEC-01. **Solo una orden conocida cuenta en SEC-01**: una regla con nombre, una forma de `PROPIAS` o una palabra escrita como la escriben los equipos (`es_orden`); lo que se reconoce por parecido (`foo-psk`, `clave`) y todo lo que está en un texto libre (`zonas_de_texto`: descripción, comentario, banner, `remark`, etiqueta de una regla, registro) es candidato. Un candidato que **no puede ser un nombre**, o que es una palabra con cifras al final (`Colmena2031`) (`depurable`), se depura además en todo el paquete y lo mira la comprobación final, salvo que la fuente lo use de nombre de un objeto, una lista, una interfaz, un equipo o un usuario (`SecretValueCheck.nombres`). El que sí puede serlo se tapa solo donde se vio; si se vio en la salida de un comando y no está en ninguna otra parte de la fuente, se oculta en todas las salidas y se avisa con código 2 (`pipeline.hide_candidates`). Ningún texto libre detiene la corrida. La palabra de un filtro tecleado (`\| include X`) casi siempre es un nombre: se tapa solo en ese comando, sin registrarla. La corrida solo se detiene (código 3) si reaparece un valor ya tapado, sale un patrón de alta confianza o se desborda el registro |

Orden de las capas: reglas con nombre → contexto → formas sin palabra clave (`PROPIAS`) → texto libre junto a una
palabra → columnas y comandos tecleados → bloqueo entero de comandos cuyo resultado es un secreto.
En `show interfaces description` y `status`, la clave dentro de la descripción se cambia por asteriscos del mismo
largo: los lectores cortan por columna.

**Lo tapado no rompe la línea.** No se lleva la comilla, el paréntesis, la coma ni el `;` que lo cierra (`recortar`). En una
línea de campos (`campo=valor campo=valor` de RouterOS y FortiGate; `Campo: valor, Campo: valor` de FTD), con dos o más
(`campos`), un texto termina donde empieza el campo siguiente, una clave no toma su valor de otro campo (`otro_campo`), y cada
campo se mira aparte: en `comment=llave del rack name=ether5 type=ether` el lector sigue viendo `ether5`. No es otro campo un
nombre con cifras y mayúsculas (`clave Zx7=kQm41`) ni `clave wifi=X`. Tras una palabra que anuncia una
clave, `x=V` solo es otro campo si `x` está en `CAMPOS_CONOCIDOS`; si no, V se tapa.

**Otras reglas del contexto (1.8.0, C-05).**

- **Una línea comentada se tapa como la misma línea sin comentar**, con un contexto propio. No está en uso: lo que solo se ve así
  es `candidate` y no cuenta en SEC-01.
- **Entre comillas, un valor termina en la que lo cierra**, no en un espacio ni en `\"`.
- **El nombre de un archivo de entrada** se tapa una vez, al leerlo (`contexto.tapar_archivo`), y sale igual en todo el paquete. **El
  de una regla en un evento** se tapa como en su política; si no es de ella, se mira entero.
- **La marca `candidate` lleva número** (`contexto.marca`) si el valor tiene cifras o forma de clave: el mismo valor, el mismo número
  en toda la corrida. Sin él, dos reglas que solo se distinguían por la clave eran una. Sale del orden de lectura; `--diff` lo ignora.

**`config.xml` de pfSense: por sección, no por nombre.** Solo se publican las secciones de `XML_PUBLICAS`, que el
programa lee o que son inocuas. En cualquier otra (paquetes, notificaciones, portal, `widgets`), y en
`custom_options`, se tapa todo valor que no sea interruptor, número de hasta 3 cifras o dirección:
`<REDACTED:unlisted>`, clase `unlisted_section`, un evento por sección, que no cuenta en SEC-01.

**Prueba diferencial.** `tests/netcap/test_contexto.py` compara con `fixtures_cor1/referencia.json`, que guarda lo que
tapaba la 1.6.1 anterior a este cambio (`ae8f58a`). **Una cara:** cada palabra clave, en cada lugar de clave y con cada
forma de valor: nada de lo que se tapaba queda a la vista. **La otra:** cada palabra clave usada como nombre propio, en
cada lugar de nombre de cada plataforma: ninguna línea de configuración ni comando tecleado se tapa si antes no se
tapaba. Las palabras salen de las listas de los dos reconocedores. Un cambio de esas listas corre las dos caras; con
una sola, el arreglo de una rompe la otra. Si cambian los lugares, las palabras o las formas, la referencia se rehace con
`python -m tests.netcap.test_contexto referencia <carpeta con ae8f58a>`, nunca con el código nuevo.

**Rendimiento.** Una línea puede medir 30 MB (`test_robustez`): una línea sin una raíz de clave (`tiene_raiz`, sobre la
línea en minúsculas) sale antes de analizarse, y ningún patrón vuelve a recorrer la línea entera por cada palabra. Un
`show logging` de 30 000 líneas pasa de 2.5 a 3.3–4.3 s; una configuración de ASA de 30 000 líneas, de 14.7 a 15.7 s; una
línea de 40 KB, sea JSON, XML, registro u orden, tarda menos de un segundo. Las expresiones que miran toda línea van sobre
la copia en minúsculas (`minusculas`), sin `re.I`, y lo que se vio al registrar los candidatos se reutiliza al tapar.

**Límites.** No se reconoce:

- una clave sola, sin palabra que la anuncie (tecleada como comando, o suelta en una nota);
- una palabra que no está en la lista (`ppk`, `salt`, `acceso`, `frase` y los plurales sin signo: `passwords V`,
  `credenciales V`), ni un secreto sin palabra clave cuya forma no esté en `PROPIAS`;
- una palabra común buscada con un filtro (`| include bombeonorte`): en el comando tecleado solo se tapa lo que mezcla
  mayúsculas, minúsculas y cifras;
- un valor con forma de nombre donde se espera un nombre (`match community Planta2026`), o tras una palabra compuesta
  que no está escrita como sintaxis (`CLAVE_WIFI norte` o `CLAVE_WIFI Colmena2031` en una descripción o en la
  configuración);
- un valor de solo cifras donde va un número de llave (`ntp server … key 1234`);
- un valor que puede ser un nombre y no termina en dos o más cifras (`girasolazul`, `Planta4`), repetido en otro texto sin
  palabra que lo anuncie;
- en una línea de campos sin comillas, una contraseña con espacios que trae dentro uno de `CAMPOS_CONOCIDOS` (`clave de
  wifi user=norte type=ether`): lo que sigue al espacio se lee como otro campo.

**Un texto se mira hasta el final (rc7).** Si junto a la palabra que anuncia una clave no hay un valor `seguro`, se tapa toda
palabra `depurable` del mismo texto; en una tabla, hasta la columna siguiente. Es dudosa (`nearby`): se tapa en su línea y se
anota en `Run.lejanos`. `pipeline.hide_candidates` la busca en todo el paquete si `es_de_verdad` (8 o más, mayúscula, minúscula y
cifra, y no palabras enteras con cifras) y no es un archivo, equipo, modelo, vecino ni un nombre de la
política (`ManejadorACP.nombrados`). De las demás, las que cumplen `nombre_no` (`Torre2Norte`) dan un aviso y el código 2 si siguen a
la vista; las que tienen forma de nombre (`BODEGA01`, `Girasol2031`), no. Lo dudoso del PDF entra por `ManejadorACP.lejanas`. Un nombre de la
política se conserva si solo el PDF lo dio por clave; si una captura lo anunció como clave, se tapa. Un banner se mira como una descripción.
En `Community String: X`, `String:` es parte de la palabra clave.

**Línea partida (rc7).** En RouterOS, `campo=\` deja abierto el valor. Una línea de configuración de 78 columnas o más, o en
EdgeOS/VyOS una comilla sin cerrar, puede seguir en la siguiente: se tapa el resto del valor, o se junta la palabra clave partida.
Si la línea acaba en la palabra clave o en la comilla que abre el valor, se lee junto con la siguiente. Un resto en minúsculas, sin
cifras ni comillas, no se reconoce. Con 80 columnas exactas (`LLENO`) vale también en salidas `show` y en `snmp-server user` v3. Lo
que se junta por el ancho es dudoso: nunca crea un SEC-01. En un banner, un renglón que acaba en `Password:` o `es:` se lee con la
palabra sola del siguiente, siempre como dudosa: puede ser la firma.

Y tapa de más cuando un nombre se escribe igual que una clave (`LLAVE`) y le sigue otra palabra en un comentario o en
una salida, y cuando un objeto se llama exactamente `secret` o `pre-shared-key`: ahí decide la regla con nombre, como
antes. El README del paquete lo dice y pide leer el texto libre antes de enviar.

## 21. La 1.8.0: estado de cada captura y cobertura

### 21.1. Objetivo

Kit completo, solo para Windows, que se instala desde cero y reemplaza a la 1.6.0 del cliente. La 1.6.1 y la 1.7.0 no se
entregaron: lo suyo va aquí. El mecanismo de parches (§19) se conserva para lo que siga, con base en este kit. Trae las
solicitudes R-06 a R-12 y la corrección de la auditoría de diciembre de 2026: que un «evaluated» solo salga con la fuente entera
y legible, hasta donde la captura deja verlo (el corte que no deja marca es un límite: §21.19). Netcap 1.10.0; motor ACP 1.2.1.
Todo dato nuevo va en columnas al final o en la tabla nueva `tunnels`; ninguna tabla cambia de nombre.

Correr el producto en Linux deja de tener soporte. Los `.sh` siguen en el árbol sin cambios, y el CI sigue probando ahí. Los
equipos que se analizan no cambian.

### 21.2. Solicitudes: qué módulo hace qué

| Solicitud | Módulo | Qué hace |
|---|---|---|
| Base (180-A) | `comparacion`, `constantes`, `pipeline` | `--diff` no lista como cambio los hallazgos de una verificación que el paquete anterior no tenía: una fila `summary` los cuenta. `EtherNet/IP I/O` en el puerto udp/2222. El Excel lleva el sello de la carpeta (`netcap_AAAAMMDD_HHMMSS.xlsx`) |
| R-10 (180-B) | `analisis.config_saves`, `esquema`, `tablas` | `devices.last_config_saved` y `unsaved_changes` (`yes`, `no`, `unknown`); MG-12, medium: la configuración en uso cambió después de guardarse. Nunca usa `show startup-config` |
| R-12 (180-C) | `fabricantes`, `inventario_ip`, `orquestador` | Con `config\manuf.txt` (formato manuf de Wireshark, bloques /24, /28 y /36; no se distribuye), columna `vendor` en `arp`, `mac_table` e `ip_inventory`; clave `manuf` del manifiesto; errores `CFG-06` y `CFG-07` |
| R-06 (180-D) | `constantes.EXTERNAL_LIKE`, `dominios`, `analisis.interface_vrfs` | Dominio `THIRD-PARTY`: se trata como EXTERNAL y nunca se infiere (D88). Filas `vrf:<nombre>` en `zones_map.csv`, después de la interfaz y antes de las redes (D89; `domain_source = zones_map_vrf`). RT-03 exige dos equipos (D95) |
| R-09 (180-E, 180-F) | `parsers.sistema`, `verificaciones.motor_v12`, `analisis.syslog_paths` | Parser de `show ntp status`; MG-11 también dice que el NTP está configurado y no sincroniza. MG-13, medium: el servidor de syslog no tiene camino (interfaz caída o ninguna ruta lo contiene) |
| R-11 (180-G, 180-H) | `parsers.conmutacion`, `analisis.interface_rates`, `analisis.mirror_sessions` | `span_sessions`: `span_kind`, `source_kind`, `vlan_filter`, una fila por puerto de origen. `interfaces`: `in_rate_bps`, `out_rate_bps`, `rate_interval`. L2-02 (origen inexistente o caído) y L2-03 (el destino recibe mucho menos que su origen) |
| R-08 (180-I) | `constantes.REMOTE_ACCESS_PORTS`, `verificaciones.acceso_ot` | FW-13 y FL-06: acceso remoto directo a OT, también con «cualquier servicio». FW-14 y FL-07: salida directa de OT a EXTERNAL o THIRD-PARTY; FL-07, una por equipo de origen (D93). Usan las vistas y la cobertura de §21.6 y §21.7, sin reglas propias para capturas repetidas |
| R-07 (P-J) | `verificaciones.tuneles` | Tabla `tunnels`: modo, extremos, VRF, protección y dominios de cada túnel. RT-04: túnel sin cifrar (IOS, IOS-XE, EdgeOS y VyOS) que lleva OT por otro dominio. Necesita la configuración entera y sin filtro; si algo en el equipo podría cifrar el camino, también `show ip route` entero (D92). Los de NX-OS, ASA y RouterOS se listan, sin afirmar que van sin cifrar |

El catálogo pasa de 44 a 53 verificaciones.

### 21.3. Varias capturas del mismo equipo

| # | Regla |
|---|---|
| P-1 | El resultado nunca depende del nombre ni del orden de los archivos. La captura más reciente es la de hora mayor, de cambio o de guardado, entre las comparables |
| P-2 | Un **dato** contradictorio sin hora que decida (VRF, guardado, camino de syslog, sesión espejo) es `unknown`, y su verificación queda no evaluada |
| P-3 | La VRF de una interfaz sale de la captura completa más reciente; una cortada solo cuenta si nombra otra VRF y no es más vieja. Dominio con VRF `unknown`: el que dan todas las que cuentan |
| P-4 | Con capturas cortadas o contradictorias, un `unknown` de más es correcto. No lo son una afirmación falsa, depender del orden ni perder un hallazgo que la versión anterior daba |
| P-5 | En **configuraciones y listas de reglas** no se deja de evaluar: vale una copia, elegida por §21.5, y un aviso nombra las dos. Si el resultado sale mal solo porque las capturas se contradicen, es un límite conocido y está en la guía de campo |

### 21.4. Estado de cada fuente

`commands.status` lo asigna solo `segmentacion._close_block`, en este orden:

| Estado | Cuándo | En la cobertura |
|---|---|---|
| `source_error` | forma de error conocida, o 4 líneas o menos que empiezan como un error | `answered with an error` |
| `truncated` | tras la última marca de paginador la salida no siguió, `^C` al final, línea a medias, o menos de lo que la salida siempre trae (elementos declarados, las dos unidades de un failover activo, el origen de la última regla de `show nat detail`) | `cut` |
| `empty` | sin líneas | `empty` |
| `no_end` | el archivo termina tras una línea entera, sin prompt y sin el cierre propio de una configuración (`end`, `: end`, `</pfsense>`). Sin aviso | `the file ends without a prompt after it` |
| `no_records` | hay parser, leyó 0 registros y alguna línea con cifras no es de las que ese parser declara en `VACIO` ni una leyenda | `format not recognized` |
| `parser_error` | el parser falló | `could not be read` |
| `parsed` | lo demás, incluido el «no hay» dicho por el equipo. **El único que prueba una ausencia** | — |

`expected_empty`, `unparsed`, `control` y `tech_section` siguen igual, y los estados nuevos no cambian el código de
salida: se dicen en la cobertura. Una respuesta con encabezado o totales en cero y sin filas es `parsed` con 0
registros. `OTRA_COSA_RE` es la lista cerrada de formas que un parser acepta por su principio y traen otra cosa (`show
interfaces history`).

**Un comando que el equipo no admite no es una lectura fallida.** Con `% Invalid input` y equivalentes (`no_admitido`) el
estado sigue siendo `source_error`, pero la fila lleva `rejected`: para las verificaciones es como no haberlo pedido, y
`missing_commands` no pide lo que el equipo ya dijo que no tiene (`rechazado`). No lo dice, y se sigue pidiendo, un rechazo por
cómo se tecleó (`Ambiguous`, `Incomplete`: `mistyped`), en modo usuario (`equipo>`) o sin privilegio (rechazó también su
configuración), ni el de una función que la configuración declara (`FUNCIONES`: `router bgp`…) o que no se puede descartar
porque no hay configuración. Este último sí es una lectura
fallida si ninguna otra salida de su familia respondió: ST-01 queda en parte. Un error de permisos o de conexión, también.

**Qué se pide.** `_ya_leido` compara cada comando con el lector de la familia del equipo y con el del prompt donde se capturó.
`export_requests` alimenta `missing_commands.txt`, el cierre, `report.html` y el Excel: un `/export` cuenta solo si está `parsed`;
cortado o sin prompt final, se pide. `OBJECT_COMMANDS` son las dos únicas partes de la configuración de ASA y FTD que se piden sin
el filtro: `_bloqueado` las admite por texto exacto.
`missing_commands` cuenta como configuración entera la que se pidió sin filtro o con uno que solo excluye (`_config_pedida`); de un
trozo solo vale lo que declara. Lo leído se compara por lector y por tabla (`_leidos`, `_tabla`). Un equipo sin catálogo va en
`sin_lista`, nunca como «0».

**Ctrl-C en el prompt no corta nada:** la salida anterior ya había terminado, y un comando que acaba en `^C` no llegó a
ejecutarse (`control`). Dentro de una salida sí la corta.

**Una pausa del paginador después de la última línea no corta nada.** Primero se mira el cierre: una configuración que
trae el suyo está entera aunque detrás haya una marca (`trae_cierre`). Sin cierre, decide lo que siguió
(`entradas.pager_mark`).

**Un corte que no deja marca no se detecta.** Quien sale del paginador con `q` y copia el texto de la pantalla deja una
lista más corta y el prompt detrás, igual que una entera. En el registro crudo de la sesión la marca sí queda. Un corte
ya visto no lo borra ningún parser.

**Cierre de una configuración.** Es algo que el equipo escribe **después** de lo que se busca. Una sección que solo
suele ir al final no sirve, y **el prompt tampoco**: también sale tras un corte. Cada parser de configuración declara
`closed`; sin ese dato, el bloque cuenta como abierto.

| Equipo | Cierre |
|---|---|
| IOS; ASA y FTD; pfSense | `end`; `: end`; `</pfsense>` |
| EdgeOS, VyOS | nodos en orden alfabético: algo no está si ya se ve un nodo posterior. `TRAS_EDGEOS` dice, por verificación, cuál es el que se busca (`interfaces`, también para MG-09; `system ntp`, `system syslog`…). MG-09 sale con las interfaces a la vista, pero queda en parte si no se ve nada tras `service ssh`, y entonces no supone los puertos de fábrica (22 y 443): solo usa los que lee. Las de NAT, tras `service nat`; si no, `the end of the configuration is not in the capture` |
| ISE | su última línea, `icmp echo …`; sin ella, como NX-OS **[sin muestra real]** |
| NX-OS, Dell OS10 | ninguno: nunca prueba una ausencia (`the configuration has no end mark on this platform: …`). Lo que está a la vista se evalúa igual |

### 21.5. Qué copia vale

De una configuración y de cada salida de `fuentes.UNA_COPIA` (listas de reglas, NAT detallado, failover) vale **una**
captura, si está entera: sumar otra tapa lo que falta e inventa lo que ya no está. Pero **elegir una copia nunca tira lo que
solo enseña otra**. El segmentador las lee aparte (`copias.abrir_copia`) y el equipo no recibe nada de ellas. Con todos los
archivos leídos, `copias.elegir_copias` escoge y vuelve a leer sobre el equipo. Así la regla es la misma en un archivo que en
varios, y no depende del orden ni del nombre de los archivos:

- **Hay una entera:** manda ella, y de las demás no queda nada que evaluar: ni líneas, ni interfaces, ni secretos. Si una
  incompleta enseña algo que la entera no trae, aviso que nombra las dos, código 2 y verificación en parte (`aporta` en su
  fila de `dev.commands`; `fuentes.aportan`). Si se sabe que la entera es posterior (`_posterior`), es lo que el equipo tenía
  antes: el aviso lo dice (`which is newer`) y la verificación no queda en parte.
- **No hay ninguna entera:** se suma lo que enseña cada una (`piezas.sumar`), y la verificación queda en parte.
- **Una cortada no prueba nada con su última línea** (`Copia.corte`): puede ser el principio de otra. Cuenta como regla solo
  si nadie más enseña una que empiece así. La marca de Ctrl-C no es parte de la línea, y corta aunque detrás haya un renglón
  en blanco.
- **Una filtrada nunca está entera**, aunque lo parezca (`show access-control-config | include Rule` trae todos los títulos).
  De una configuración filtrada que se sabe posterior a la entera se conserva lo que enseña de más, en parte y con aviso (`it is
  kept`). Lo que no enseña no cuenta como quitado.
- **Dos enteras que difieren avisan siempre**, también si a una le falta una lista completa o si no enseña su cierre.

El bloque de una configuración que no vale sigue en `configs_sanitized/`, marcado, y sus secretos se siguen redactando y
contando (SEC-01).

**El mismo comando** es el mismo parser con las mismas palabras ya desabreviadas, los mismos argumentos y el mismo filtro
(`registro.identidad`, en `ident` de cada fila de `dev.commands`): `sh access-l` y `show access-list` son uno; `sh run`, `show
running-config` y `write terminal`, también, y los demás pares de `MISMO_COMANDO` (`show arp` y `show ip arp`, `show vlan` y `show
vlan brief`, `pfctl -sr` y `pfctl -s rules`). Un argumento o un filtro lo hacen otro. Un comando con una palabra tapada solo
es igual a sí mismo. Dos capturas que solo difieren en un nombre tapado son distintas: se comparan por el valor que tapa la marca,
no por su número, que sale del orden de lectura (`piezas.por_valor`).

**Entre dos enteras** gana la posterior, si se sabe cuál es: por el último cambio de la configuración en uso o por el `show
clock` de su archivo (`copias._posterior`). La hora de una configuración guardada no dice cuándo se capturó, y dos horas que
se contradicen no dicen nada. Si no se sabe, gana la que da más hallazgos, por gravedad (`verificaciones.motor.hallazgos_de`):
un equipo en `Failed` gana a uno en `Standby Ready`. Luego, la de más registros, la de más líneas, la de contadores mayores
(solo suben) y el contenido.

1. **Configuraciones** (pedidas enteras, o con un filtro que solo excluye). Gana la entera sin filtro; de dos en las que una
   son las primeras líneas de la otra, la larga; y entre las demás, la regla de arriba (`Last configuration change`, `:
   Written by`, `Running configuration last done at`, `<revision>`). No difieren por una marca de hora, por cómo se tapó un
   secreto, por los valores que agrega `all` ni, en EdgeOS, por el formato. De las cortadas y las filtradas se suman las que
   enseñan líneas que las otras no traen, y las reglas de una lista repartida se ponen en su sitio (`copias._intercalar`). Una
   línea que quita un filtro solo falta si la quitan todos. Una sección suelta (`show running-config interface X`) no es una
   copia: se suma.
2. **La guardada** (`show startup-config`, entera o por partes) cuenta si no hay una en uso, o por lo que una en uso **cortada** o
   **con un filtro que excluye** no alcanza a mostrar: lo que va detrás de lo último que se ve, y lo que quita el filtro, debajo
   de su sección (`copias._resto`), con aviso. Los hallazgos que salen de ella lo dicen, y también las verificaciones:
   `configuration taken from show startup-config`, o `what the running configuration does not show is taken from show
   startup-config`. Si no, `run.log` dice que no se evaluó. Una `line vty` vista en las dos es una (`copias._unir_lineas`).
   **Un filtro que quita el título de una sección** (`| exclude line`, `| exclude object`) deja sus líneas debajo de otra. Con
   una entera al lado (la guardada, o la anterior sin filtro) se sabe qué títulos quita: la sección sale completa de la entera, y
   de la filtrada no se leen las líneas que pueden ser de una sección sin título (`copias._ubicar`); el bloque se guarda como se
   capturó. Lo que excluye un filtro se toma del comando, aunque quite también el cierre. En un patrón, `_` es un separador o el
   propio carácter (`comandos._ios_regex`): `| exclude CORP_in` quita la lista `CORP_in`.
3. **Listas de acceso:** la copia se elige por nombre, entre `show access-list` y `show access-list NOMBRE`. De una captura
   cortada valen las listas que están enteras: traen los elementos que declaran, o tienen otra detrás, sin contar una última
   regla a la que no se le ve el contador.
4. **La configuración suple** a una lista cortada, filtrada, vacía o con error y a un NAT cortado o filtrado: sus reglas, los
   contadores que sí se vieron y, con aviso, las que la configuración no trae. Se conserva también el desglose que enseñó la
   lista, donde la configuración no resuelve el objeto o el grupo, o trae menos (`consolidacion.desglosar_listas`). Si está
   entera, cerrada y sin filtro y de cada regla se sabe a qué tráfico toca (`vistas.sin_resolver`), solo FW-02 queda en parte;
   si no, el motivo nombra las reglas: `1 rule with a condition or object that could not be resolved: …`. En FTD, a una regla
   sin resolver se le suma lo que diga de ella `show access-control-config`. Si la lista está entera, vale la lista.
5. **De una lista no se sabe si está aplicada** mientras ninguna configuración enseñe dónde estaría su `access-group`
   (`vistas._sin_aplicar`): cuenta, menos en FW-02 (que nada coincida no dice que la regla sobre), que da el motivo.
6. **El corte siempre avisa.** Una copia que no vale y termina sin prompt, con otro contenido, da `Truncated block`, como
   cualquier corte. Una copia que no enseña nada que no traiga la que vale no cuenta en la cobertura (`superseded` en su fila).
7. **Lo demás se une** (interfaces, rutas, vecinos). El nombre largo de una interfaz gana al corto, y una dirección repetida
   no es secundaria.

### 21.6. Dependencias declaradas

`FAMILIAS` (familia → parsers) y `USA` (verificación → familias), en `fuentes`. `SOLO_EN` dice las familias que una
verificación solo mira en unas plataformas (MG-02, las rutas en ASA y FTD; MG-09, las reglas de pf en pfSense). Al final
de `evaluate_checks`, `settle` pasa a `no` toda fila `yes` que use una fuente incompleta sin copia entera, con
`partly evaluated: <comando>: <estado>`. `evaluated` solo vale `yes` o `no`: lo leen `--diff`, el HTML, la consola y las herramientas de la oficina. Los hallazgos
se conservan. `tests/netcap/test_fuentes.py` falla si un parser o una verificación no se declara, y daña cada salida de
las muestras para comprobar que lo que se pierde se avisa y que el daño no **crea** un hallazgo.

**Una salida de operación pedida con filtro** (`| include`, `| exclude`, `| match`; en RouterOS, `print where`) tampoco permite
decir `evaluated`: `partly evaluated: <comando>: captured with a filter` (`filtradas`), y `missing_commands` la pide sin él.
No cuenta si hay otra entera del mismo comando (§21.5: como sea que se teclee), sin filtro o sin su argumento (`_abarca`).
Otra entera de la misma familia no basta: puede ser de otra VRF, otra VLAN u otra versión de IKE. Si no trajo nada, sí basta,
salvo en las familias de las que se afirma que algo no está (`PRUEBAN`: NTP, SA, ARP, VLAN y reglas de pf); con ellas tampoco
se afirma la ausencia. Una configuración filtrada sigue la regla de §17.4; en EdgeOS, también FW-07 y FW-08.

**Una fila que ya decía «no …»** solo nombra la salida a la que le falta una parte (`impiden`): una vacía o con error no
cambia ese motivo. MG-05 y L2-01, si la configuración entera ya respondió, no quedan en parte porque su comando esté vacío,
cortado o con error (`CONFIG_RESPONDE`); con filtro, sí.
RT-03 queda en parte solo en el equipo cuya tabla está cortada, no en los que se comparan con él.

**Las que afirman que algo no está** (`AFIRMAN`, en la prueba): con la configuración cerrada (`afirma_ausencia`), MG-01 a
MG-06, MG-08 a MG-10, FW-11 y FW-12; con un comando operativo (`prueba_ausencia`), MG-05, ST-06, RT-01, L2-01 y FW-09.
ST-03 deja en duda un puerto caído si lo que falta de la configuración podría traer su `shutdown` o su IP. RT-01 mira las
rutas estáticas en uso; las de la configuración solo cuentan en una VRF cuya tabla no se capturó entera, y nunca por una
interfaz apagada.

**Las de regla propia** (`SIN_FUENTE`). MG-11, MG-13, L2-02 y L2-03 deciden al leer si la tabla, la lista de puertos o la
de sesiones está entera, con `Block.sin_final()`: ni cortada ni con el archivo acabado sin prompt. Entre varias capturas, una
configuración sin su final aporta lo que trae, pero no contradice a la que nombra un servidor.

**Presentación.** `coverage.md` agrupa por motivo, primero lo parcial, y lista cada salida incompleta con su estado.
`missing_commands.txt` vuelve a pedir lo cortado y, si una verificación lo necesita, lo vacío o con error, salvo que haya
otra captura entera. La consola y el HTML cuentan aparte lo parcial.

### 21.7. Reglas y dominios

- **Lectura mínima y máxima.** Lo que no se resuelve de una regla queda `unknown`. Se evalúa con lo leído y, si no
  dispara, con lo desconocido como cualquier cosa (`widest`, `v['wide']`). Si solo dispara así, la regla se cuenta y se
  nombra (`cover_rules`: `partly evaluated: 2 rules with a condition or object that could not be resolved: …`, hasta 8
  nombres); si no, no se menciona. Las dos lecturas usan la misma condición (`RULE_FIRES`).
- Se marca miembro por miembro: de una lista con un nombre que no se resuelve, los demás cuentan.
- Aplicación, URL, usuario, VLAN, SGT y horario son condiciones: impiden FW-01, que nombra la regla, y tapar a otra; FW-04 y FW-10
  salen igual. **Una aplicación o una URL también decide el puerto:** si la regla no lo nombra, en la lectura máxima vale por
  todos los de tcp y udp. Un horario o un usuario no abren puertos.
- `Monitor` no permite, no bloquea y no tapa: su vista no tiene ACE. Una acción que no se conoce solo permite en la lectura máxima.
- FW-03 compara números antes que redes (`_spans`): el filtro nunca decide. Si `ace_covers` aprende a cubrir algo más, `_spans`
  tiene que dejarlo pasar.
- FW-03 queda en parte si lo ilegible de una regla decide si tapa a otra o si otra la tapa (`shadow_doubt`). En el PDF,
  lo no resuelto nunca cubre ni es cubierto (D15), pero se cuenta.
- Tope de 512 combinaciones por regla (`ACE_EXPANSION_CAP`, en `combine`), en las cuatro plataformas: se toman en
  diagonal, cada valor una vez y con los `any` primero, así que FW-01 se decide igual que sobre las listas; solo FW-03
  queda sin evaluar (`with more than 512 combinations`).
- `domains_of(red, interfaces)`: el dominio de la red más específica que la contiene y los de las que ella contiene; si nada la
  contiene, además `UNKNOWN`. Entre una fila de `networks_map` y la red conectada de una interfaz con fila en `zones_map` gana la más
  específica y, con el mismo largo, la interfaz. Un dominio supuesto por el nombre nunca le gana a una fila. Una interfaz
  `management-only` dentro de la red no cuenta. `any`, `0.0.0.0/0` y `any-ipv4` son lo mismo.
- **Qué dominios vale `any`.** Si la regla tiene interfaz, el de esa interfaz: en ASA, para el origen, las de entrada
  donde se aplica la ACL; en pfSense, su `on IF`; en FTD, su `ifc`. Si no la tiene (regla flotante de pfSense, FTD sin
  `ifc`, destino en ASA) o la ACL también es global o de salida, los de todas las interfaces del equipo. Si no hay
  interfaces capturadas (PDF, FTD por consola), los de los mapas y EXTERNAL.
- **Interfaces de entrada de una ACL de ASA** (`entry_ifs`). Valen por una red de origen que los mapas no conocen; si
  la ACL también es global o de salida, se suma `UNKNOWN`. Son su zona de origen en `segmentation_matrix`: una fila por interfaz, con los
  aciertos solo si es una.
- Una zona sin dominio vale por el de las redes de la regla. Una dirección privada nunca es EXTERNAL por la ruta por
  defecto del mapa.
- **Sin dominio.** Una regla que daría FW-04, FW-06 o FW-10 si su extremo `UNKNOWN` fuera de algún dominio se cuenta
  aparte (`without a domain`). La severidad baja y la nota de `UNKNOWN` salen solo si el hallazgo depende de ese extremo.
- **Contadores (FW-02).** Valen los de la ACL, el `Rule Hits` de `show access-control-config` y los de `pfctl -v`. Hay hallazgo si todos
  los que se ven dicen cero; si faltan, `partly evaluated: no hit counters for …`.
- **FW-05 y FW-06 en FTD** se leen solo de `show access-control-config`: una regla que no está ahí se nombra, no se da por «sin
  registro» ni «sin IPS». Una regla `trust` de la ACL nunca tiene política de intrusión: da FW-06.
- **Regla sin su acción.** Pudo permitir: cada FW la nombra si, permitida, daría su hallazgo (`_unseen_action`).
- **FW-09 en pfSense.** Un bloqueo general solo de IPv6 no cuenta como regla por defecto.

#### Acceso remoto a OT y salida desde OT

- **Cualquier servicio** es `ip`, o TCP o UDP con todos los puertos (el de origen no cuenta). Las reglas abiertas sin hallazgo se
  nombran al final del motivo (`_cover_abiertas`), sin bajar `evaluated`. Con horario, aplicación, URL o un servicio sin leer, la regla queda en
  duda y se nombra. Una condición de usuario no es duda.
- **El propio cortafuegos no es la planta (D-94).** Una ACE hacia una dirección suya no cuenta, aunque esa interfaz esté en OT. Se
  mira ACE por ACE.
- **ACL de ASA.** En una solo de salida, `any` vale por los dominios de las interfaces donde se aplica. Un extremo sin mapa toma el
  dominio de ellas solo si todas dan el mismo. En una de entrada, un origen sin mapa vale por todas.
- **Sin repetir.** Una regla con FW-01 no sale en FW-13 ni FW-14; un puerto que ya da FW-04 no sale en FW-13, ni uno de FL-02 en FL-06.
  `UNKNOWN` nunca es origen ni destino de un hallazgo: la regla se nombra con `without a domain`.

#### Dónde está aplicada una ACL de ASA

- **`control-plane`** (D-28) es de cada aplicación: `acl_meta[…]['cp_only']` dice cuáles filtran lo que va al propio equipo. Se quitan de
  `applied`; si no queda ninguna, la ACL no se evalúa.
- **Una ACL se descarta por no estar aplicada solo si se vería que lo está** (`_shows_access_groups`). Ver el `access-group` de otra no
  prueba nada. Si no se vería, la vista lleva `unapplied`, la ACL se evalúa y las verificaciones de reglas quedan en parte:
  `access-group not fully captured for X`.

#### Reglas de ASA, FTD e IOS

`parse_ace_body` lee la regla de izquierda a derecha y sin buscar palabras sueltas: acción, protocolo, origen, puerto de
origen, destino, puerto de destino o tipo ICMP con su código, y **al final** las opciones. Así, un objeto llamado
`pcs-inactive` o una red `logistica` no son opciones.

- **`unread`.** Si donde va un dato hay una palabra que no se reconoce, o falta, la fila lleva `unread = True` y
  ninguna dirección ni puerto es seguro: origen, destino, puertos y las interfaces que trae la regla (`ifc`) quedan
  `unknown`. Nunca queda un campo corrido ni un `any`. Se conservan la acción, el protocolo leído, `rule-id` y los
  contadores, para que la regla se cuente y se nombre. Un `inactive` detrás de una palabra sin leer puede ser un
  nombre: la regla no se da por apagada.
- **Protocolo.** Son conocidos los de `PROTOCOL_NUMBERS`, los que escribe el equipo (`ACE_PROTOCOLS`), de 0 a 255, y
  `object` u `object-group`. Otra palabra es `protocol = 'unknown'` y `unread`. Si el protocolo sí se leyó, se conserva.
- **Opciones.** Una palabra desconocida detrás de una opción ya leída es parte de ella: no cambia direcciones ni
  puertos y no marca la fila. Sí la marca si empieza un dato de la regla (`FIELD_WORDS`: `log eq 23` no es una regla
  sin puerto) o si pone en duda otra opción: tras `rule-id`, `time-range` o `inactive`, o delante de
  `inactive`, `(inactive)` o `rule-id`. Una opción o un `(…)` nunca se toma por el nombre que pedía la palabra
  anterior: `log host (hitcnt=0)` queda `unread` y conserva su contador.
- **`rule-id`.** El número de la regla es el que va pegado; otro que venga después de una palabra no lo cambia
  (`rule-id 268440001 vlan 10`). Si falta, vale el primero antes de la opción siguiente, y de dos seguidos, el mayor:
  sin número, la regla no se uniría a su política. En los tres casos la fila queda `unread`.
- **Nombres.** Decide el lugar, no el parecido: tras `ifc` o `user` va un nombre aunque sea `host` o lo que sigue
  también sirva de máscara (`ifc CORP 0.0.0.0 0.0.0.0`), y tras `range` van dos IP. Solo si la regla se lee entera sin
  `ifc` o `user`, esa palabra es la que sobra, y la fila queda `unread` (`_takes_name`).
- **`condition = 'user or security group'`.** La regla nombra un usuario o un grupo de seguridad. Impide FW-01 y la
  sombra; FW-04 y FW-10 salen igual.
- **`any6`** no es `any`. Un alias sin su línea `name` (`HORNOS 255.255.255.0`) se conserva como texto y no se resuelve.
- **`(inactive)`** junto a `time-range` es fuera de horario: la regla cuenta y no tapa a otra. Sin horario, está
  apagada. Si antes hay una palabra sin leer no se sabe cuál de las dos es: la fila queda `unread` y no apagada.
- **Tipo ICMP** (`ace_covers`). Un tipo sin código cubre a su código (`unreachable` tapa a `unreachable 4`); un código
  no cubre al tipo entero ni a otro código. Con duda (`doubt`), un tipo `unknown` en cualquiera de las dos reglas no
  impide que una tape a la otra: FW-03 queda parcial.
- **`acl_kind`** (`clase_acl`): `standard`, `ethertype` o `webtype`. Ninguna es una regla de la política.

`tabla_names` guarda los `name IP ALIAS` del equipo y `sin_alias` cambia el alias por la IP **solo en los lugares donde
el comando lleva una IP** (`ALIAS_POS`): una interfaz, un objeto, una ACL o un puerto con el mismo nombre no cambian,
ni un `remark`.

#### Reglas de FTD por consola

`show access-control-config` se lee por columnas (`parsers.reglas_ftd`):

- `[ Rule: … ]` es un título esté en la columna que esté, y los campos que toda regla trae una sola vez (`Action`,
  `Source Networks`, `Rule Hits`…) son campos en cualquier columna, con espacio tras los `:` o sin él.
- Lo demás que esté más a la derecha que los `:` de su campo sigue la lista, aunque traiga `:` (una IPv6). A la altura de
  los campos y sin `:` es un encabezado (`Users`, `URLs`, `Applications`); lo que va debajo, con más sangría, es suyo.
- La columna de los campos es la que más se repite en cada regla: una línea corrida o con basura delante no la cambia. Si
  es la 0 (la salida se pegó sin la sangría), los miembros de una lista también están al margen: ahí solo son encabezados
  `Users`, `URLs`, `Applications` y `Logging Configuration`. Un miembro con uno de esos nombres, o con `: ` en el suyo, no
  se distingue ahí de un encabezado: si después llega un campo propio, o el encabezado se repite, el bloque queda `truncated`.
- Un campo propio que se repite es de otra regla que perdió su título: sale aparte como `(untitled rule, line N)`, con
  `untitled = True`, y el bloque queda `truncated`. Nunca se funde con la anterior. Un campo del cuerpo después de
  `Rule Hits` también lo es, si más abajo se repite otro o si las demás reglas lo traen antes; si no, es el orden de esa
  salida y sigue siendo de su regla.
- Una regla sin `Action`, o sin `Rule Hits` ni `Variable Set`, perdió líneas aunque haya otro título detrás: lleva
  `cut = True` y el bloque queda `truncated`.
- En la salida entera siempre hay otro título después de la última regla. Si falta, el bloque queda `truncated`. Si además
  la regla no llegó a `Rule Hits` ni a `Variable Set`, sale de `rules` y va a `acc['cut_rule']` con `cut = True`: sus campos
  ausentes y el resto del último campo leído son `unknown`, no `any`.
- A `dev.acc` solo llega una salida con algún título `[ … ]` y con reglas o acción por defecto. La vacía, la de error y el
  trozo que deja `| include` ni reemplazan a la buena ni ocupan su lugar, en cualquier orden y en uno o en dos archivos.

`politicas.acc` lee miembro por miembro: el que no se entiende queda `unknown` y los demás se conservan. Dentro de un
miembro también: cada dirección se conserva y el texto que la acompaña da `unknown`, y un `(…)` cerrado al final está
entero aunque el nombre traiga un paréntesis sin pareja. Si se sabe el protocolo y no el puerto, queda el protocolo con el
puerto `unknown`. Los puertos valen por número o por nombre, y en ICMP van el tipo y el código. Una IPv6 se
conserva como IPv6 (`any6` si es `::/0`). El encabezado de un grupo no es un miembro, salvo que no traiga ninguno debajo:
entonces es `unknown`. Un puerto de origen sin puerto de destino da el protocolo de ese puerto, no `ip`. `condition` es
`application or URL` (aplicación, URL, categoría o reputación) o `time range`. Con más de 512 combinaciones, `filas` da
cada valor una vez, con los `any` primero, y marca las filas con `capped`: FW-03 no compara esa regla.

- **Qué regla es la de cada `rule-id`** (`_pair_rules`). Se emparejan por nombre y en orden, primero las que no se contradicen en la
  acción. La que sobra tiene su propia vista. Sin ACL no hay `rule-id`: la segunda del mismo nombre es `Acceso (rule 5)`.
- **Prefiltro** (`vistas.passes_on`). Con `permit` (Analyze) deja el tráfico a las de acceso y no las tapa; con `trust` o `deny`, sí.
  Por eso no es un permiso (`is_permit`) y en la matriz sale como `Analyze`.
- De una regla cortada, la política de intrusión y el registro que no se ven no se dan por ausentes.
- **Acciones.** `Fast-path` y `Fastpath` son Trust. Una acción que no se conoce (`v['strange']`) no tapa y se nombra aparte: `whose
  action is not recognized`. Una acción por defecto que no se conoce no se evalúa. FW-09 toma la de
  `show access-control-config` y, si falta o no se conoce, la última regla de la ACL (`_default_rule`).
- **Condiciones.** Un campo que no se conoce, con valor, es una condición; si no es de un lado (`Source …`), también decide el servicio.
  `reglas_ftd.PLAIN_FIELD_RE` (los que no limitan), `NOT_SET` y `PERMITS` valen también para el PDF.

#### Reconocer un ASA

`es_config_asa` da True con **una** línea del encabezado (`ASA Version`, `: Saved`…) o de las que solo escribe un ASA:
`nameif`, `security-level`, `access-list X extended|standard|advanced|ethertype|webtype permit|deny|trust`,
`access-group X in|out interface Y` o `global`, `nat (a,b)`, `static (a,b)`, `global (a) N`, `ssh|telnet|http IP MÁSCARA IF`,
`route IF RED MÁSCARA SALTO`, `object network|service`, `network-object`, `port-object`, `service-object`, `protocol-object`,
`icmp-object`, `object-group service X tcp|udp|tcp-udp` y `object-group protocol|icmp-type`. Por eso una configuración pedida por secciones se lee como la
completa. Como basta una línea, un patrón nuevo exige la forma entera del comando y que ningún otro equipo de la familia
la escriba. `access-list N remark …` y `access-list N permit|deny …` son normales en IOS y no identifican a nadie: con
ellas, un router con una nota en su ACL pasaría por ASA y perdería MG-01 y MG-03.

Si la sintaxis es la única señal, la plataforma sale de `asa_signature` (`platform_source = signature`).

#### `show failover`

`dev.facts['failover']` trae por unidad (`this`, `other`), además de `role`, `state`, `model` e `ifaces`:

- `groups`: `[(grupo, estado)]` en activo/activo; `state` es entonces `Group 1 Active; Group 2 Standby Ready`. ST-02 mira
  cada grupo. Una unidad de activo/activo sin sus grupos (filtro o corte) no se guarda: su estado no se sabe.
- `estados`: `{interfaz: texto del equipo}`, y `caidas`: las que dicen `Failed` o `No Link`. `Unknown`, `Testing`,
  `Waiting` y `Link Down` (apagada a mano) no son caídas, ni ninguna `(Not-Monitored)`: el failover no la vigila.
  En un equipo con contextos el nombre es `contexto/nameif`.
- `model`: el de la ranura 0 o, si no la hay, el de la primera; las demás ranuras son módulos.

`enlaces` es `[(cuál, nombre, estado)]` del enlace de failover (`failover`) y del de estado (`state`). Con `Failover On`
el equipo escribe las dos unidades o, dentro de un contexto, `This context` y `Peer context`: si falta una y no hay filtro,
el bloque está cortado. Un contexto no dice qué equipo es: `role` vale `This context` o `Peer context`, ST-02 lo mira con
severidad `medium` (no hay muestra real) y no llena `units`, así que el rol para HA-01 sale del prompt o de la configuración.

HA-01 en activo/activo: la secundaria está activa si tiene **todos** los grupos en `Active`; repartidos es lo normal.

#### Usos de una ACL (FW-11 y FW-12)

FW-11 pide retirar una ACL, así que ante una orden desconocida la da por usada: **toda mención del nombre como palabra
suelta es un uso**, salvo tras una palabra que nombra otra cosa (`TRAS_OTRO`: `interface`, `object`, `vlan`, `username`,
`class-map`…), en el par de `nat (X,Y)`, en texto libre (descripciones, notas, avisos) o en la definición de otra lista.
Si el nombre es un número, o la configuración también lo da a otra cosa (una interfaz `CORP` y una ACL `CORP`), la mención
suelta no dice nada: solo vale tras una palabra que remite a una ACL (`TRAS_ACL` o terminada en `-list`) o en las formas de
`_es_uso`.

En IOS el texto de un aviso (`banner motd ^C`, `menu X title ^C`…) se salta hasta que vuelve a salir `^C`. Si no vuelve, o
antes se abre otro, no se sabe dónde termina: se salta solo la línea que lo abre, y FW-11 queda `partly evaluated`. En un ASA
cada línea del aviso lleva su `banner motd` y `^C` no delimita nada.

FW-12 cuenta toda interfaz de datos encendida con IPv4 fija o dinámica (`ip_dynamic`), con IPv6 (`ipv6_on`) o en un puente
(`bridge_group`); en un ASA transparente sin `bridge-group` (hasta la 8.3), todas. La ACL del BVI vale para las de su puente. No la protegen una ACL
`ethertype` o `webtype` (`acl_kind`) ni una aplicación `control-plane` (`acl_meta[X]['cp_only']`).

#### pfSense, EdgeOS y VyOS

- **pf, lectura.** Un comando `pfctl` se reconoce por sus opciones, no por su texto: `-sr`, `-s rules`, `-vvsr` y `-sr -vv` son
  el mismo. Con `-v`, cada regla lleva `hits`; sin él la clave no existe, que no es lo mismo que cero. `pf_rules_full` pide la
  salida sin filtro y sin `-a ancla`. pf siempre escribe los dos extremos o `all`: el que falta es `?`.
- **Un error no es una lista vacía.** `leer_reglas`, `leer_nat` y `leer_tabla` devuelven None si la salida tiene texto y nada
  es de pf (`pfctl: /dev/pf: Permission denied`). Un lector que devuelve None deja el comando `no_records`, si no es un
  error que §21.4 ya reconoce: no hay tabla, no se pone `pf_rules_full` y la tabla se vuelve a pedir. Una tabla con direcciones y alguna línea ajena
  queda `partial`.
- **`config.xml`.** Una regla se carga cuando llega su etiqueta de cierre: lo que un corte dejó a medias no entra. La regla con
  `disabled` tampoco, y `line` cuenta su lugar. En NAT, `disabled`, `nordr` y `nobinat` dejan la fila con `disabled`. Un extremo
  sin dato legible es `?`; `not` pone `!` delante, salvo en `any`, que sigue siendo `any`. Una regla flotante lleva su
  `direction` y es `quick` solo si lo dice; las demás son de entrada y `quick`. `dev.facts['pf_ifaces']` guarda la interfaz
  física de cada identificador (`opt1` → `igb2`), porque las reglas nombran el identificador.
- **Servicios de `config.xml`.** `servicios_xml` distingue apagado, vacío y no capturado. SNMP y syslog cuentan solo con su
  `enable`; el syslog, además, con un servidor en cualquiera de `remoteserver`, `remoteserver2` y `remoteserver3`. `visto` dice si
  la sección está entera; con un `grep` no lo está, y la etiqueta suelta cuenta.
- **pf, puertos.** `PF_SERVICES` son los nombres de FreeBSD y mandan sobre `PORT_NAMES`, que son los de Cisco.
- **pf, extremos.** `Extremos` devuelve redes, `any`, `self` o `?texto`. Una tabla entera gana al alias del mismo nombre; de una
  tabla filtrada o cortada vale lo que se ve, y se sabe que falta el resto. Dentro de una tabla, `!red` es una excepción a la
  red que la contiene; en una regla, `!x` es todo menos `x`. Si algo de `x` no se sabe, lo que queda tampoco.
- **`self` es el equipo, no la planta (D-94).** `(self)`, `(igb1)`, `lanip` y una dirección propia del cortafuegos son `self`:
  dominio `UNKNOWN`, y ninguna red la cubre ni ella cubre a otra. `(igb1:network)` y `lan` sí son la red de la interfaz.
- **Combinaciones.** Hasta 512 por regla, todas. Si no caben, cada origen y destino sale una vez, y cada puerto con cada
  protocolo, con los `any` delante, y la vista queda con `capped`: basta para dominios y servicios, no para decir que otra
  regla la tapa (FW-03, que hoy no se evalúa en pf). El producto completo nunca se arma.
- **NAT de EdgeOS y VyOS.** El orden de las líneas de una regla no cambia el resultado. En `nat static`, `original` es el equipo
  y `translated` la dirección pública, como en el 1:1 de pfSense. Una regla `exclude` no publica nada.

#### NAT del ASA (FW-07 y FW-08)

- **NAT, lectura.** Las palabras de una regla se reparten por su posición (dirección real, traducida, `destination`, `service`
  y, al final, las opciones). Un objeto llamado `inactive`, o una descripción que lo diga, no apaga la regla. `dev.nat` lleva
  `disabled` (`inactive`) y `one_way` (`unidirectional`). En `show nat detail`, una lista de direcciones sigue en los
  renglones con sangría. Una línea `static` incompleta también entra en `nat_config`, con lo que falte vacío.
- **NAT, lado externo.** `lado_externo` responde sí, no o no se sabe (`None`). Una interfaz es externa por su dominio
  (EXTERNAL o THIRD-PARTY) o, si el mapa no dice otra cosa, por su IP pública o por la ruta por defecto. `any` son todas las
  interfaces menos la del otro lado: basta una externa; si ninguna lo es y a alguna le falta dominio, no se sabe. Sin
  interfaces capturadas, `any` son las que nombran las reglas y el mapa de zonas.
- **NAT, lado real.** Puede traer varias redes (una lista, un rango, un grupo): cuenta el dominio de cada una y gana el más
  sensible (OT, OT-DMZ, los demás internos). La interfaz decide si es externa (entre EXTERNAL y
  THIRD-PARTY no se publica un equipo interno), si la red no tiene dominio, si la red también abarca el de la
  interfaz o si el mapa solo la da por externa. Un nombre que no se resuelve conserva el dominio de su interfaz. Un objeto se
  vuelve a resolver por su nombre, porque el texto de la tabla solo enseña sus primeras cuatro redes.
- **NAT, qué no expone.** La identidad (con o sin `/32`, con o sin el nombre del objeto), la regla apagada y la
  `unidirectional` escrita desde dentro. `destination static` desde la interfaz externa sí expone aunque sea
  `unidirectional`: esa opción solo impide empezar la conexión desde el destino. FW-08 no cuenta ninguna apagada ni
  `unidirectional`.
- **NAT, lo que no se pudo leer.** Un lado sin ninguna dirección ni nombre, con una dirección ilegible o con una lista que no
  cierra, o una interfaz de la que no se sabe si es externa, deja FW-07 en `partly evaluated: 1 NAT rule not evaluated:
  address of manual 1` (o `no domain for …`), con hasta ocho motivos. Nunca detiene la corrida, y las direcciones legibles de
  la misma regla dan su hallazgo. FW-08 nombra las reglas de `show nat detail` sin contadores.
- **NAT, de dónde sale.** Manda un `show nat detail` entero. Si falta o no está entero (`nat_incompleto`: cortado, con filtro
  o con una regla a medias), `reunir_nat` lo junta con la configuración. La regla que está en los dos conserva sus contadores
  y toma de la configuración las direcciones que falten; si un filtro quitó el título de la sección, se empareja sin ella. Ninguna fuente quita nada a la otra: la regla que solo enseñó el show se
  conserva y se avisa (§21.5). Si la configuración está completa, esa regla se llama `manual show 1`, porque puede haber otra con
  ese número. Con una configuración parcial o filtrada, la que solo está en ella se llama `manual config 1`, porque su número en
  el equipo no se sabe. FW-07 y FW-08 dicen `partly evaluated: show nat detail: cut` (o `filtered`).
- **NAT, costo.** `Lados` guarda por equipo las direcciones de cada texto y el dominio de cada red e interfaz: un grupo se
  resuelve una vez, no una por regla.

#### Eventos de conexión del FMC

- **Eventos.** Cada evento se lee dos veces, como una regla: lo que dice da el hallazgo; si lo que no dice (acción, puerto de
  destino, dominio de un extremo, regla o política del equipo) podría darlo, se cuenta y la verificación queda
  `partly evaluated: N flows not evaluated: …`. Lo que no podría dar un hallazgo no se cuenta: un evento sin puerto entre dos
  redes de IT no toca a FL-01.
  - Un evento sin acción, o con una que no se reconoce, no es permitido ni bloqueado (`flow_action`). Uno sin protocolo
    vale por su puerto, y el hallazgo lo dice.
  - Los nombres de regla se comparan sin distinguir mayúsculas ni espacios repetidos. El nombre entero gana; si no es una regla
    de la política, se buscan reglas conocidas en la lista separada por comas (`Regla, Monitor`). El tiempo crece en
    proporción al tamaño de la celda.
  - «No es any-any» y «no sé qué regla es» son respuestas distintas. Un evento que nombra algo que no está entre las reglas
    capturadas (política cortada o cambiada, ACL sin `remark`, nombre recortado) se cuenta en FL-03 y en FL-05:
    `the rule name is not in the captured policy`. `Default Action` no es una regla y no se cuenta [supuesto].
  - FL-03 recibe `None` si la política del equipo no se capturó: no es lo mismo que una política sin reglas any-any. Si una
    regla que podría ser any-any no se pudo leer, FL-03 queda parcial y la nombra, como FW-01.
  - FL-04 agrupa por zona y dominio; si falta la zona, por dominio.
  - Dos filas de `flows.csv` nunca se funden en un hallazgo: si darían el mismo texto, se agrega lo que las distingue.
  - FL-05 no afirma nada si de ningún evento se conoce la regla. Si falta en algunos, queda parcial y los hallazgos se
    conservan.
  - Una fila del CSV que no se pudo leer no dice de qué equipo era: deja parciales las FL de todos.
- **Comilla suelta.** Junta en una sola fila las líneas que hay hasta la próxima comilla, y esa fila puede quedar bien escrita
  y con las columnas correctas. `filas_csv` la distingue de una celda con saltos de línea en que las líneas de en medio, o la
  primera y la última, parecen por sí solas filas. Entonces lee sola la primera línea, la cuenta como perdida y sigue en la
  siguiente. **Lo que no ve:** una comilla abierta en el encabezado y otra que la cierra más abajo en la misma columna se llevan las
  filas de en medio sin aviso (igual que en la 1.6.1).
- **Límite.** Un CSV cortado dentro de la última celda, sin fin de línea, entra con el valor recortado y sin aviso: no se
  distingue de un archivo que termina sin fin de línea. Si lo recortado es la regla, FL-03 y FL-05 lo cuentan.

#### Conmutadores: puertos y OSPF

- **Nombre de puerto.** Letras, espacio y número son un solo nombre (Dell OS9, Dell OS10, Cisco ISE). `nombre_iface` lo toma de
  una línea ya partida e `IFACE_NAME_RE`, del principio de un texto; lo que sigue (`point-to-point`, `mode …`) no es
  parte de él. `interface breakout 1/1/25 map …` (OS10) divide un puerto: no da nombre, y no crea interfaz. Todo lector de
  `interface X N` usa `nombre_iface`: la configuración, las VRF y el syslog de cada captura (`analisis`) y los túneles de ST-06.
- **Clave de una interfaz.** `expand_iface` e `iface_key` no distinguen el espacio, se abrevie o no el nombre: `Te 1/5`, `Te1/5` y
  `TenGigabitEthernet 1/5` son la misma, igual que `Fo 1/49` y `fortyGigE 1/49` (rc6). `Fi` es siempre FiveGigabit: el de 50 Gb de OS9 queda en dos filas. `mgmt1/1/1` y `Management 1/1/1` (OS10)
  tienen la misma clave. En la tabla queda el nombre largo como lo escribe el equipo. Donde el nombre es libre
  (`FREE_NAMES`: RouterOS, EdgeOS, pfSense, HiOS), el espacio sí cuenta: `vlan 10` y `vlan10` son dos (`DeviceData.iface_id`).
- **`err-disabled`.** Todo lector de estado pasa el texto por `norm_oper` (`errDisabl`, `errDisable`, `errDisabled`,
  `Error disabled`, `error-disabled`). `down` y `notconnect` no lo contradicen: lo cuentan con menos detalle, y no lo cambian
  ni en la misma sesión ni desde otra captura. Lo contradicen un puerto arriba y uno apagado:
  - en una sesión, y entre dos sesiones del mismo archivo, vale lo último;
  - entre archivos vale la captura más reciente, y `admin` y `oper` salen las dos de ella. Su hora es la de sus
    configuraciones en uso: `Last configuration change` o, en NX-OS, `!Time:`. `show startup-config` no cuenta;
  - ante cualquier duda (una captura sin configuración completa o con una sin hora, un reloj sin poner, zonas distintas a
    menos de 26 h, horas que contradicen el orden dentro del archivo), queda `err-disabled` y `run.log` lleva un aviso
    (código 2) con las dos líneas.

  `merge` guarda cómo vio cada sesión el puerto en `oper_seen`, así que el orden de los archivos no cambia el resultado.
  `port_status` conserva el texto del equipo.
- **`admin down`** en `show interface` del ASA, y `is down (Administratively down)` en NX-OS, es un puerto apagado; en
  `iface_shown` queda siempre `administratively down`.
- **OSPF, forma breve.** `show ip ospf interface brief` no dice si una interfaz es pasiva: `passive` queda vacío, que quiere
  decir «no se sabe», no `no`. ST-04 lo busca en la forma larga y en `dev.cfg['ospf_passive']`, los `passive-interface` de
  `router ospf` (`iface` es la clave o `*` por `default`; `on`; `process`; `ref`). Lo que se dice de una interfaz gana a
  `default`, y solo vale en su proceso. Un `default` en una sección cortada no prueba nada: el `no passive-interface` pudo
  quedar fuera. Si no se sabe, el hallazgo sale `medium`, con confianza inferida, y su texto lo dice. `LOOP` y `DOWN` no
  cuentan.

#### Configuración de IOS, NX-OS, Dell y ASA

- **Un secreto ya quitado prueba que el dato existe.** Cuentan `<removed>`, solo asteriscos y `<REDACTED:…>`, si la línea tiene la
  forma del comando; en una comentada, solo `<removed>` (RANCID). Una comunidad va a `snmp_v12`; una contraseña de acceso, a
  `dev.cfg['credenciales_quitadas']`.
- **`snmp-server host`** es v1/v2c si trae `version 1|2c` o, sin versión, una comunidad. Con `no snmp-server` (en ASA,
  `no snmp-server enable`), las comunidades de esa configuración no se cargan.
- **Servicios apagados.** `no logging on` queda en `dev.cfg['logging_off']`. En un ASA, también `logging host` sin `logging enable` o sin
  `logging trap` (D-104), solo con la configuración entera; si un filtro pudo quitar la línea, va a `logging_unseen`. A un FTD no se
  le exige `trap`.
- **Rutas.** `ip route` acepta `RED/LARGO`, también bajo `vrf context X`. En ASA, `Null0` no tiene siguiente salto, y una ruta `tunneled`
  va en su propia tabla: no es la salida del equipo (`fuentes.TUNNELED`).
- **NAT de IOS.** `ip nat inside source static` usa las claves del ASA y vale en las interfaces `ip nat outside`. `inside destination` y
  `source static` publican y no se interpretan: FW-07 queda en parte y las nombra.
- **Pegada sin sangría.** No se sabe dónde acaba cada sección: no se cargan interfaces, `line` ni rutas de VRF. El bloque cuenta como
  cortado, con código 2 y la marca `sin_sangria`.
- **OSPF pasiva en NX-OS** va dentro de la interfaz: cada captura guarda lo que vio y decide ST-04 con todas juntas.

#### Tablas de Cisco y Dell

Regla común: una fila que no se entendió, o a la que le falta su segunda línea, marca la salida como cortada (`block.truncated`), y sus
datos no pasan a la siguiente.

- **`show vlan`.** El formato sale del encabezado. El nombre puede llevar espacios y el estado es la última palabra de esa clase. Con
  `show vlan id N` (`vlans_pedidas`) o una lista de RANCID a medias (`vlans_parcial`), que falte otra VLAN no prueba nada: L2-01
  queda en parte. L2-01 mira también la VLAN de voz.
- **Estado de un puerto.** `modelo.oper_class` lo reduce a `up`, `down`, `notconnect`, `err-disabled`, `disabled` u `other`, también con
  las palabras cortadas de NX-OS; con una desconocida, ST-03 queda en parte y la nombra. ST-03 no mira `Virtual-Template`,
  `Virtual-Access` ni `NVI`. `show interfaces status` se alinea contando bytes, por los acentos.
- **BGP y OSPF.** El resumen se lee por las columnas del encabezado y une las filas partidas. `TWOWAY` es `2WAY`; un vecino `N/A`
  está configurado y nunca respondió. Un tiempo en palabras (`2 weeks 3 days`, Dell OS10) es una sola columna. Si se capturó un resumen que ningún lector lee, ST-01 queda en parte (`resumen_bgp_sin_lector`).
- **VRF del siguiente salto.** `via <ip>%<vrf>` de NX-OS queda en `dev.cfg['next_hop_vrf']`; `routes.csv` no tiene columna para ella.
- **Pila y módulos.** `show version`, `show switch` y `show module` completan la misma fila de `units`; con otra serie es otro equipo.
  Los módulos de un chasis son inventario: su serie no es la del equipo. En Dell, la serie es la etiqueta de servicio de la unidad
  marcada con `*` en `show inventory`; sin etiqueta, su número de serie (OS9). Una pila guarda cada miembro como `switch N`.
- **NTP.** En ISE 3, `^*` es el servidor elegido: con filas y ninguno, MG-11 da el hallazgo; con un candidato sin elegido no se sabe. En
  FTD es `Being Used`. Una lista sola deja `synced` vacío, no `no`.
- **HSRP y VRRP.** `neighbor_ip` es la IP virtual, IPv4 o IPv6; si no se ve, queda vacía. En Dell OS9 el puerto va con espacio y el
  grupo puede llevar `IPv4` delante; una fila con espacio que no cuadra no se prueba con las formas de los demás: la salida queda
  `truncated`.
- **ST-02 y HA-02.** Un enlace de failover en `Failed` es un hallazgo; en otro estado que no sea `up`, ST-02 queda en parte. HA-02 queda en
  parte si la interfaz de pfsync no está en la captura.

#### Rutas (RT-01, RT-02 y RT-03)

- **RT-01.** Cada salto se busca en la tabla ARP de su VRF. La VRF sale de `next_hop_vrf`, la línea de la configuración, la interfaz o la
  única otra VRF que tiene esa red (`_Equipo.vrf_del_salto`, también en RT-03). Un salto fuera de las redes conectadas es
  recursivo solo si se conocen todas. Lo que no se puede decidir se cuenta: `N static routes not evaluated: …`.
- **RT-02.** Una interfaz apagada no tiene red conectada. `mgmt0` de NX-OS está siempre en `management`; el puerto de gestión de IOS-XE sin
  VRF a la vista queda en `VRF not stated in the captures`.
- **RT-03.** El siguiente salto se busca en la VRF de la ruta. Una ruta hacia otro equipo capturado se compara donde termina el
  prefijo. Solo dice `evaluated` si se comparó todo; lo demás se cuenta, con hasta tres nombres. Dos equipos con la misma
  dirección: no se elige uno.

#### VPN (ST-05, ST-06 y ST-07)

- **SA establecida:** `ESTABLISHED_SA` es la única lista. En `show crypto ipsec sa`, un par está arriba solo si se ve un SPI; con la salida
  cortada, no se sabe. IKE arriba no basta: `_solo_ike` aparta las filas que solo prueban IKE. Si una salida entera de IPsec no trae
  la SA, sale ST-06; si no hay ninguna, la cobertura dice `N peers with IKE up and no IPsec SA seen`.
- **IPsec de `config.xml` (pfSense).** No se lee: `_st06` lo dice en ST-06 y ST-09 en vez de que no hay pares.
- **Par caído (ST-06):** una salida lo muestra sin SA, o no está en una salida entera de su versión de IKE. `show crypto isakmp sa` prueba
  IKEv1 en IOS; en ASA, también IKEv2.
- **Par de respaldo.** Basta un par arriba por entrada de `crypto map`. `tunnel protection ipsec` con destino es un par; sin destino fijo,
  la cobertura cuenta `N tunnels without a fixed peer`.
- **Salida de unos túneles** (`pide_parte`). Con algo más que `detail`, `brief` o `sort` (`peer X`, `map X`, `filter …`) no prueba nada
  de los demás pares, y `missing_commands` pide la entera. En RT-01, lo mismo con `show ip arp <IP>` (`_Arp`).
- **ST-05.** Sin la hora del equipo, el saludo más reciente es una cota: `partly evaluated: capture date to date the last handshake`.

#### RouterOS

- **Un nombre es toda la columna (D-77).** Los nombres de interfaz llevan espacios: `ENLACE NORTE` y `ENLACE SUR` son dos. En
  tabla vale la celda entera; en `clave=valor`, lo que va entre comillas o, en `terse`, hasta la clave siguiente. En GATEWAY,
  los espacios separan siguientes saltos solo si cada trozo es una IP o `ip%interfaz`.
- **La columna la dice el encabezado.** Cada valor cae sobre su título, alineado por la izquierda o por la derecha
  (`_ros_celdas`): una cifra más ancha que su título (`12 234 567 890` bajo RX-BYTE) no es parte del nombre. Una fila corrida
  vale si trae un valor por título. Si no se sabe de qué columna es algo, no se da a ninguna; la línea queda en
  `block.ros_fuera` y el lector, ya guardado lo demás, termina en `ros_cuadra` con `RowOutsideColumns`: estado `parser_error`,
  código 2 y las verificaciones que usan esa salida, evaluadas en parte. Todo lector que use `_ros_table` o `_ros_rows` llama a
  `ros_cuadra` al final. También lo provocan dos interfaces cuyo nombre sale cortado o tapado igual.
- **Escapes.** En un nombre, `_ros_valor` cambia `\_`, `\"`, `\\` y `\C3` por lo que representan; `/export` escribe `\_` donde
  parte la línea en un espacio. En los comentarios solo `\_`: una clave repetida ahí tiene que seguir como se registró, para que la
  depuración la tape.
- **Lo apagado se cuenta y no se usa (D-80).** Una dirección con `X` o `disabled=yes` queda en `dev.cfg['ros_addresses']` y crea
  la interfaz, sin IP ni estado. Una ruta apagada no entra en `dev.routes`; una inactiva sí, con `selected` falso. Las dos
  cuentan en lo que devuelve el lector: si no, su salida parecería no reconocida.
- **SNMP apagado (D-104).** El equipo sale de fábrica con la comunidad `public` y SNMP apagado. `cierra_snmp` decide con
  `dev.cfg['ros_snmp']`: con `enabled: no`, MG-04 queda evaluada y sin hallazgo; sin `/snmp print`, o con un valor ilegible, el
  hallazgo se queda, la tabla del plano de gestión pide ese comando y MG-04 dice `partly evaluated: capture /snmp print …`. Si dos capturas se contradicen, gana `yes`.
- **Filas sin número (D-90).** RouterOS 7 no numera las filas dinámicas en `detail` ni `terse`: `_ros_records` las reconoce por
  sus banderas a la izquierda de la columna de las claves. Lo que empieza más a la derecha continúa el registro.
- **`cierra_ros`.** Cada lector guarda lo suyo en `dev.cfg` (`ros_states`, `ros_comments`, `ros_identity`, `ros_snmp`) y la
  llama al terminar; `finalize_device` la repite, porque los comandos pueden venir en archivos distintos. Da lo mismo en
  cualquier orden: el estado de `/interface print` gana a `/export` y a las direcciones; los `print` de `/system` ganan al
  encabezado de `/export`; la misma VLAN en dos puertos es una fila con los dos nombres y los dos puertos.
  La IP principal y las secundarias salen de `ros_addresses`: primero las de `/ip address print`, en su orden, y después las que
  solo trae `/export`. Los nombres y puertos de una VLAN van ordenados por nombre.
- **Nombres tapados.** La redacción deja `PW NORTE` entero en un comando, `PW *****` en otro y `PW <REDACTED:password>` en
  `/export`. `_cierra_nombres` los une solo en la llamada final (`cierra_ros(dev, final=True)`, desde `finalize_device`), ya
  vistos todos los comandos, y solo si no pueden ser dos: ninguna salida repite ese nombre tapado y, en la que trae todas las
  interfaces (`/interface print` sin filtro o, si falta, `/export`), una sola casa (`_ros_unico`, con `dev.cfg['ros_nombres']`).
  Si no, quedan aparte y `cierra_ros` devuelve el aviso, que la consolidación pasa a `run.warn` (código 2). Una interfaz activa no
  hereda el `disabled` de otra: un nombre tapado que puede ser de varias solo sale apagado si lo están todas y ninguna
  dirección encendida lo lleva. Una dirección igual, entera en `/ip address print` y tapada en `/export`, es del nombre entero.
- **ARP y comunidades con `X`.** No resuelven ni responden: se cuentan como leídas y no se usan. En `/snmp community print detail`
  y `terse` la redacción tapa las banderas con letra como si fueran la comunidad: esa marca antes de `name=` vale por la `X`.
- **`/export`.** `terse` escribe la sección en cada línea; `_ros_seccion` la separa del verbo. Un `comment=` es la descripción de
  una interfaz que ya se conoce por otra línea o comando; no crea la fila por sí solo.

### 21.8. Qué equipo es y capturas con el mismo nombre

**Plataforma por la sintaxis** (`plataforma_config`), si ninguna salida la dice. `_SENALES` da puntos a cada patrón: 2, la línea solo
la escribe esa familia, y basta; 1, es suya, pero hace falta otra señal; 0, también la escriben las marcas que imitan a Cisco. Con dos
familias queda `unknown`: evaluar con las reglas de otro equipo da hallazgos falsos. Una línea de un equipo sin lector que se parece a
IOS (IOS-XR, EOS, FRR…) basta para no tomarlo por Cisco. Un patrón nuevo de 1 o 2 exige que ninguna de esas marcas lo escriba. Sin
plataforma, un aviso por equipo con alguna salida capturada, haya configuración o no: nombra sus archivos, código 2 y `the platform
could not be identified`. Le falta `show version` (`missing_commands.txt` y el cierre), si no se capturó ya.

**Un equipo o dos** (`Run.formar_equipos`, con todos los archivos leídos, así que no depende del orden). Partir un equipo esconde lo
que solo se ve con todo junto; fundir dos le da a uno las direcciones del otro. `agrupar` usa la `Huella` de cada sesión:

1. Une las que comparten una serie. Las del sistema y del chasis unen y separan; las de tarjetas nunca separan.
2. Une las dos unidades de un par de failover, si algo lo prueba y nada lo contradice.
3. Dos series que no se pueden comparar (sistema y chasis de un ASA) son un equipo, con aviso.
4. Una captura sin serie va con el único equipo que tiene su tarjeta o que viene en su archivo; si no, aparte.

El de la serie menor conserva el nombre; los demás son `nombre (2)`, `nombre (3)`. Dos capturas con el nombre de fábrica (`Switch`,
`ciscoasa`…) y una sin serie son un equipo, con aviso. Los avisos dan código 2 y nombran archivos, nunca series.

**Una interfaz caída en una captura y arriba en otra** (`Run._sin_enlace`). Vale la posterior; si no se sabe cuál es, la caída.

### 21.9. Lo que llega se lee entero o se dice

- **Word y RTF.** Un párrafo es una línea, esté en el cuerpo, en un cuadro de texto o en una celda. Lo que no se lee queda en
  `info.unread` (imágenes, archivos incrustados, comandos en encabezados o notas): sale en `files.csv` y `run.log`, con código 2.
- **Archivos omitidos.** Un archivo o carpeta oculta, un enlace y una carpeta que no se deja abrir salen como `skipped_unsupported`. Un
  archivo solo es `duplicate` de otro que se leyó.
- **Rutas hondas en Windows (AUD-11).** `process`, el espacio, la traza y el diagnóstico recorren `input/` con `fs_path`: cuentan
  también las capturas de más de 260 letras de ruta.
- **Fines de línea.** Además de LF y CRLF terminan una línea VT, FF, NEL, U+2028 y U+2029, y un CR suelto si lo que sigue no se
  escribe encima. En la duda son dos líneas.
- **Sin prompts y con varias salidas** (`_plan`). Se recorre una vez para saber qué empieza en cada línea. Un equipo dura hasta que
  otro nombre lo desmiente. Lo que queda entre dos equipos y no dice de cuál es no se lee, y se avisa con sus líneas: un hallazgo
  nunca queda en el equipo equivocado. Los trozos sin `hostname` se leen juntos, en parte.
- **Nombre recortado [supuesto].** En modo configuración IOS deja 20 letras del nombre en el prompt. Uno de 20 letras justas se
  completa si el nombre entero ya se vio y ningún otro del archivo empieza así (`_is_cut`). En la duda son dos equipos.
- **Eco cortado** (`_cut_echo`, `_read_cut`). Si tras el prompt hay `$`, el comando se completa solo si lo visible es de un filtro del
  catálogo, y su salida lo confirma (encabezado y `hostname`). Si no, una configuración se lee como parte y lo demás no se lee;
  siempre con aviso. El trozo visto no se publica: puede ser el de una clave. Uno partido en renglones se une antes de leer
  (`_whole_echoes`).
- **Texto sin comando** (`_lost_from`). Un prompt con otro texto delante y un comando siempre avisa; la salida se corta ahí solo si ese
  texto se repite en las líneas que siguen, como lo pone un programa de captura. Dos líneas de salida de un equipo sin su comando no
  se atribuyen a nadie y se avisan. Banners, saludos y syslog no avisan. Dentro de un banner que se cierra, un prompt solo
  avisa, no corta. El texto de 8 bits en un archivo UTF-16 no se lee (`_eight_bit`).
- **Nombres** (`host_key`, `same_host`). Dos nombres son el mismo equipo si son iguales o uno es el otro con un dominio: lo que
  sigue trae otro punto y su última parte, letras, o está en `DOMAIN_SUFFIXES`. `same_host` compara nombres enteros
  (`host_name`); `host_key` puede dejar el dominio a medias. Un nombre con dominio es del más largo de los cortos (`names_of`).
  `host_key` quita el dominio desde la última parte con cifras o, sin cifras, si termina como un dominio y delante hay una o dos
  partes. `Run._juntar_nombres` decide con todas las sesiones a la vista. `Run.equipo_de` busca así al equipo que nombran los
  eventos y el PDF del FMC; con varios candidatos, aparte y con aviso.
- **Usuario en el prompt.** En ISE, `equipo/usuario#` es el mismo equipo si bajo ese prompt hay una línea que solo escribe ADE-OS.
- **Equipo que no se conoce.** `UNREAD_PROMPTS` reconoce el prompt de FortiGate, Junos y Huawei: desde ahí nada se lee ni se copia
  hasta el siguiente prompt conocido, y se avisa.

### 21.10. Plano de administración y borde

- **MG-02.** Una `access-class` restringe solo si es de entrada y su ACL existe, tiene entradas y no deja entrar a cualquier origen a los
  puertos de administración. Una ACL que no existe es un hallazgo solo en IOS e IOS-XE; en NX-OS y Dell, en parte. Lo que no se
  sabe de una ACL se dice y no es un hallazgo. De una sección cortada o filtrada no se afirma que le falte algo.
- **MG-01 y MG-03.** Sin `transport input`, MG-01 avisa como inferida. En Dell cuenta `ip telnet server enable`. MG-03 usa también
  `feature http-server`, `nxapi http port N` y el `<webgui>` de pfSense.
- **MG-05 y MG-06.** MG-05 no se evalúa si la hora va en otro lado (ASA sobre FXOS, contexto de ASA, FTD sin `show ntp`). Servidores de
  syslog con el envío apagado dan MG-06 `medium`.
- **MG-07.** `username X nopassword` es `high`. Una credencial de tipo `unknown` no es débil ni fuerte.
- **MG-10.** Es un respaldo solo si la configuración sale del equipo sin cifrar. Si el nombre del archivo no lo dice, queda en parte.
- **MG-09, origen, puerto y destino** (`regla_expuesta`). Una red, un rango o una negación es pública si admite alguna dirección
  pública. Un grupo, alias o puerto que no está en la captura no se toma por privado ni por «todos»: MG-09 queda en parte y lo
  nombra. No cuentan una interfaz apagada ni un servicio que solo escucha en la LAN. Las reglas de MikroTik no se evalúan.
- **MG-08** compara el firewall local entre equipos del mismo rol: acción por defecto, reglas activas y su orden, con los grupos
  cambiados por sus miembros. No cuentan los nombres, los números, la descripción ni el registro.
- **Tabla `mgmt_plane`.** Solo dice `(not configured)` si `afirma_ausencia` lo permite.

### 21.11. Túneles (`tunnels` y RT-04)

- **De dónde sale.** De la configuración ya redactada: `interface Tunnel` (IOS, IOS-XE, NX-OS, ASA), `interfaces tunnel` (EdgeOS, VyOS)
  y `/interface gre|eoip|ipip` (RouterOS). Una fila por túnel, sin llaves ni secretos.
- **`protected`.** `yes`: hay `tunnel protection ipsec`, un par IPsec que lo cubre o `ipsec-secret`. `no`: solo en IOS, IOS-XE, EdgeOS y
  VyOS, con un modo que va en claro y una configuración entera, sin filtro y con su cierre a la vista. Lo demás es `unknown`, y
  `protection` dice por qué.
- **Líneas ajenas.** Un mensaje de consola dentro de una interfaz la interrumpe: lo que falte después ya no se afirma. Si el mensaje se
  llevó una línea con la protección, `tuneles._con_mensajes` la busca en el archivo.
- **Por dónde sale (D92).** Si algo en el equipo cifra o podría cifrar, `no` exige `show ip route` de su VRF, entero y sin filtro.
- **RT-04.** `protected=no`, encendido, OT en un lado y otro dominio en el otro: `high`; si el otro no tiene dominio, `medium`. Sin
  `zones_map.csv` no se evalúa. Cada túnel que no se pudo decidir se cuenta y se nombra.

### 21.12. Nombres y redes en los mapas

- En `zones_map`, el equipo vale con o sin dominio y la interfaz en cualquiera de sus formas (`Gi1/0/1`), salvo donde el nombre es libre
  (`FREE_NAMES`). Gana la fila con el nombre completo, luego la del corto y luego la de `*`. El orden de las filas nunca decide.
- Si una fila puede ser de dos equipos, o dos iguales dan dominios distintos, no se aplica ninguna: `UNKNOWN`, y la verificación
  queda en parte.
- En `config.xml` de pfSense una interfaz tiene dos nombres: el interno (`opt1`) y el visible (`PLANTA`). `zones_map` acepta los dos,
  y también el físico. Con solo `ifconfig`, el interno no se conoce.
- Las filas que no coincidieron con nada, y las redes sin su largo, salen en `run.log`.

### 21.13. El paquete: nombres, seudónimos y celdas

- **Entero o nada (D111).** `write_zip` escribe `export.zip.tmp`, lo comprueba (archivos y CRC) y solo entonces lo renombra.
- **Los nombres también son contenido.** Todo nombre de `export/` que sale de la captura pasa por `SafeNames`: se tapan los secretos,
  va el seudónimo y al final `safe_name`. Dentro de una carpeta no se repiten, sin contar mayúsculas.
- **Una celda de CSV nunca es una fórmula.** La que empieza por `=`, `+`, `-` o `@` y no es un número lleva un apóstrofo delante
  (`csv_protect`); quien lea un paquete usa `Exporter.read_back`.
- **Excel.** `_fit_cell` corta la celda de más de 32 767 letras, le pone ` … [cut: N characters; see the CSV]` y avisa, con código 2.
- **Seudónimos.** `Pseudonymizer` cambia una IP también con guiones, guiones bajos o ceros a la izquierda. Quedan las máscaras, las
  fechas, los OID, las MAC y las versiones. En la duda, es preferible perder una versión que mostrar una IP real.

### 21.14. EdgeOS en llaves

- `llaves_a_set` convierte `show configuration` en las líneas de `show configuration commands`, con el número de la línea original:
  hallazgos, cobertura y tablas son los mismos en las dos formas. La forma la decide solo `forma_edgeos`.
- **Llaves que no cierran** (`sin_cerrar`). `zone-policy` va al final, así que no se afirma que falte el firewall local: MG-08 y MG-09
  quedan en parte. Un corte en líneas `set`, o justo tras la llave que cierra `system`, no se distingue de un equipo sin zonas.
- **Zonas.** Una `local-zone` con un `from … firewall name` es un firewall local (`zona_local`).
- **VyOS 1.4 o posterior** no se lee: `not evaluated: VyOS 1.4 or later syntax is not read` (`sin_lector`, D-112).

### 21.15. `--diff`, topología y ciclo de vida

- **`--diff`** exige un paquete completo (`REQUIRED_TABLES`) y dice siempre lo que no compara (`NOT_COMPARED`): en la consola y en la
  primera fila de `changes.csv`. Un hallazgo que ya no sale es `removed` solo si su verificación se evaluó entera y el comando del que
  salió está completo; si no, `not compared`. Las demás tablas no consultan la cobertura: lo no capturado sale `removed`.
- **Topología (D-145).** `_Neighbors` decide a qué equipo corresponde un vecino: manda el nombre; la IP sola vale si no dijo ninguno.
  Un nombre cortado a 20 letras se completa solo si es seguro; si no, queda `UNRESOLVED`. `topology_edges` lleva una fila por enlace.
- **`lifecycle.csv` (D-154)** va con comas o punto y coma. Una fecha ambigua (`01/02/2031`) no se usa. Una versión vale por su
  principio, salvo que el corte parta un número: `9.1` no es de `9.14`. Lo que no se usó sale en un aviso con su línea (código 2).

### 21.16. Orden de las verificaciones y sus motivos

- **«Falta el comando» y «no se leyó» no son lo mismo (D-114, D-132).** `say_unread` agrega al motivo de lo que no se evaluó los
  comandos que sí se capturaron y ningún lector leyó: `; captured but not read: …`. Va después de `settle`.
- **Orden en un equipo.** `firewall`, `ot_access` y detrás `unapplied_acls` (D-12), que corrige la cobertura de las dos. `rt04` va antes
  de `say_saved`. FW-13 y FW-14 cuentan también para elegir entre dos capturas que se contradicen.

### 21.17. Un error interno en un equipo no detiene a los demás

Hasta la 1.6.1, una excepción después de la lectura dejaba sin reporte a todos los equipos. Ahora cada paso se llama por medio de
`resguardo`, que atrapa `Exception` y deja pasar `FatalError`, `MemoryError` y lo que no es `Exception`.

| Paso | Si falla en un equipo |
|---|---|
| Decidir qué capturas del mismo nombre son de un equipo, o leer la salida que da la serie (`firmas.DAN_IDENTIDAD`, `UnreadIdentity`) | Cada captura queda como su propio equipo, en parte. Si falla ya sumándolas, código 1 |
| Elegir entre copias, consolidar | Nada de ese equipo queda evaluado ni salen sus hallazgos, salvo SEC-01 y MG-10, que quedan en parte. No entra en las comparaciones entre equipos, la topología ni la segmentación |
| Segunda lectura de una salida (`Copia.leer`) | Queda `parser_error`; lo que la usa, en parte, y nada se da por ausente |
| Un dato (reloj, VRF, syslog, espejo…) o un grupo de `evaluate_checks` | Solo las verificaciones que dependen de él (`resguardo.Paso.depende`) |
| Eventos, política en PDF, RT-03 y MG-08 | En parte o sin evaluar en todos los equipos que dependen de él: `not compared with <equipo>` |
| Topología, segmentación, tablas | Se repite sin el equipo que falla; si no es por uno, la tabla sale vacía (topología, segmentación) o código 1 (tablas) |

- **Dónde se dice.** La cobertura, `internal error in the program (see run.log)`; `summary.md` y `report.html`, la sección «Internal errors»;
  `run.log`, el equipo, el paso y el tipo de la excepción, nunca su mensaje, que puede citar la captura. Código 2. En `--diff`,
  `not compared`. **En la pantalla** (`cli.warning_lines`), antes de `Package:`, solo cuentas: `Internal errors: N (equipos)`, con los
  nombres depurados, y `Warnings: N`, los de cualquier motivo. Con código 0 no sale ninguna de las dos.
- **Lo que sigue deteniendo la corrida (código 1).** `hide_candidates`, los seudónimos, la revisión de claves, `write_outputs`, el paquete
  y su hash: seguir después podría entregar una clave sin tapar o un paquete incompleto.
- **Cuatro formas de depender** (`FALTA`, `PROPIA`, `MITAD`, `MEDIA`) dicen si el motivo que tenía la verificación se reemplaza o se
  queda detrás del error.
- Un paso nuevo que recorra equipos se agrega a la tabla de `resguardo` y a la que `test_c18` lleva aparte. Sin fallas no cambia ni un
  byte de la entrega.

### 21.18. Decisiones, pruebas y versiones

| # | Decisión |
|---|---|
| D88 a D97 | Las del diseño de la 1.8.0: §21.2 cita D88, D89, D92, D93 y D95. Además: R-10 son columnas y no una tabla (D90); el NTP sin sincronizar va a MG-11 y el syslog sin camino a MG-13 (D91); `manuf.txt` no se distribuye (D94); `--diff` cuenta aparte lo que la versión anterior no evaluaba (D96). D97 (parche con base en la 1.6.1) ya no aplica: la 1.8.0 es un kit completo |
| D98 a D101 | Secretos por contexto: §20.10 |
| D102 | Un solo lugar asigna el estado de una fuente, y solo cierra una configuración lo que el equipo escribe después de lo que se busca (§21.4) |
| D103 | `evaluated` no gana un tercer valor: lo parcial es `no` con el motivo `partly evaluated: …` |
| D104 | Toda verificación declara sus fuentes y todo parser su familia; olvidarlo hace fallar una prueba |
| D105 | Una sola regla para dos copias, en un archivo o en varios; el comando se identifica por lo que es, no por cómo se tecleó (§21.5) |
| D106 | Lo no resuelto se lee dos veces (§21.7) y solo se cuenta si podría haber dado un hallazgo |
| D107 | P-5: dos capturas que se contradicen son un límite declarado, con regla fija y aviso |
| D110 | Un archivo de `config/` con el nombre casi bien detiene la corrida (§18.5) |
| D111 | `export.zip` se escribe aparte y se renombra al final; de una corrida cortada solo queda `local_only/` (§21.13) |

Versiones: ConfigParser 1.8.0; Netcap 1.10.0; motor ACP 1.2.1. El paquete `motor/netcap/` tiene 83 módulos. La suite completa la
corre GitHub (`tools/ci_local.py`).

### 21.19. Límites

Los que pueden engañar a quien lee el reporte están en `docs/GUIA_CAMPO.md`, «Limits», con el texto que sale en la cobertura. Las
muestras reales que faltan y el detalle de cada formato, en `docs/netcap/SUPUESTOS.md`. De diseño:

- Dos capturas del mismo equipo que se contradicen (P-5): vale una, con regla fija, y un aviso nombra las dos.
- **Un corte sin marca** (salir del paginador con `q` y copiar el texto de la pantalla): la salida parece entera y puede decir
  `evaluated`.
- En NX-OS y Dell OS10, y en ISE sin su última línea, no se afirma que falte algo en la configuración.
- Si el archivo acaba sin el prompt siguiente, lo que lee la última lista o tabla queda sin evaluar.
- `raw_sanitized/` y el texto libre dependen de una palabra clave (§20.10).
- Una IPv6 no se evalúa contra los mapas, que son IPv4: queda en la tabla y no cuenta como «any».

### 21.20. Revisión a ciegas

Con la 1.8.0 lista para entregar, quince revisores que no conocían el código la probaron con capturas sintéticas y siete verificadores
intentaron refutar cada hallazgo. Se corrigieron 33 puntos antes de la entrega; cada uno tiene su prueba en `test_rc1` a
`test_rc7`:

| Rama | Área | Dónde se explica |
|---|---|---|
| rc1 | Lectura de entradas | §21.9 |
| rc2 | Reglas de cortafuegos y PDF del FMC | §7.3, §21.7 |
| rc3 | Borde: EdgeOS, VyOS y pfSense | §21.7; `SUPUESTOS.md`, W-08 |
| rc4 | VPN, ASA y título de SEC-01 | §21.7 |
| rc5 | Lo que falta por capturar | §21.4 |
| rc6 | Cisco y Dell | §21.7 |
| rc7 | Secretos | §20.10 |

Una segunda revisión, más corta, miró lo corregido y las mismas áreas. Sus pruebas están en `test_fx1`, `test_fx3`, `test_fx4`,
`test_fx5` y `test_rc7`, y lo que cambió se explica en las mismas secciones. El código ya no lleva las claves de esas tareas.

Lo que no se corrigió y puede engañar a quien lee el reporte está en la guía de campo, «Limits». La sintaxis de los equipos se comparó
de memoria: Dell, FTD y MikroTik siguen sin una captura real.
