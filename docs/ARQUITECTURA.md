# ConfigParser: arquitectura unificada

Versión del documento: 1.3 (3 de diciembre de 2026; §13 para ConfigParser 1.1.0, §14 para la 1.2.0 y §15 para la
1.3.0). Autor: arquitecto del proyecto.
Este documento es el contrato de diseño. Cualquier desviación se consulta con el arquitecto antes de implementarla.

## 1. Objetivo

Unir dos herramientas independientes en un solo producto que el cliente ejecuta en **su** equipo con una sola
instrucción, sin banderas:

```
python procesar.py
```

(o doble clic en `procesar.py`). El producto procesa las salidas de comandos que pedimos al cliente y el PDF de la
Access Control Policy del FMC, y entrega un solo paquete revisable (`export.zip`).

Motores de origen:

| Motor | Versión de origen | Qué hace |
|---|---|---|
| `netcap_parser.py` | 1.2.5 | Capturas de texto, Word, RTF, CSV de eventos del FMC y RANCID → redacción de secretos, tablas, hallazgos, Excel, HTML, `export.zip`, autochequeo de secretos |
| `fmc_acp_pdf_a_excel.py` | 1.1.0 | PDF "Access Control Policy Report" del FMC → Excel de reglas, objetos, Variable Sets y configuración, con validación |

## 2. Decisiones (tomadas con el propietario)

| # | Decisión | Motivo |
|---|---|---|
| D1 | Un solo punto de entrada, `procesar.py`, sin banderas ni diálogos | Lo más sencillo para el cliente |
| D2 | Entradas en `entrada/` junto al script; resultado en `salida/<AAAAMMDD_HHMMSS>/` | Predecible con doble clic o desde cualquier carpeta; cada corrida en su carpeta, nunca se sobrescribe |
| D3 | **Paquete único**: los PDF de ACP se convierten dentro de la misma corrida de Netcap y su Excel va en `export/acp/`, cubierto por el autochequeo de secretos, el manifiesto y `export.zip` | Un solo entregable y una sola garantía de no-fuga |
| D4 | ~~Las reglas del ACP **no** alimentan todavía las verificaciones FW de Netcap~~ — **reemplazada en la 1.1.0 por D11-D19 (§13)** | Fase 2 (ver §12 y §13) |
| D5 | ~~Seudonimización de IPv4 **activa por defecto**~~ — **reemplazada en la 1.2.0 por D20 (§14)**: por defecto el paquete lleva las IP reales; con `seudonimizar = si` se seudonimiza todo el paquete, también el Excel de ACP, con el mismo seudónimo para la misma IP | Pedido del propietario (inventario de IP) |
| D6 | Pausa "Presione Enter para cerrar" al terminar, solo si stdin y stdout son una consola interactiva | Con doble clic la ventana no se cierra sola; en automatización no bloquea |
| D7 | Ajustes opcionales en `config/`, detectados por nombre exacto; si un archivo no existe, se ignora | Sin banderas, pero configurable por nosotros antes de entregar |
| D8 | Sin comparación automática de reportes ACP en el flujo del cliente | El propietario no la eligió; el código de comparación se conserva en el motor |
| D9 | El repositorio es **público**: no contiene datos de clientes, nombres de clientes, PDFs reales ni capturas reales | Pedido del propietario: público con documentos limpios |
| D10 | Solo biblioteca estándar, Python 3.8 o posterior | Hereda la restricción más estricta (Netcap) |

## 3. Garantías que se conservan (no negociables)

Heredadas de Netcap y extendidas a todo el producto, incluido el orquestador y el motor ACP:

1. Sin red ni DNS. Sin `subprocess`, `os.system`, `eval`, `exec`, `pickle`, `ctypes`, `__import__` ni imports dinámicos.
2. No modifica, mueve ni borra nada en `entrada/`.
3. Escribe solo en `salida/` (y crea `entrada/` si no existe).
4. Ningún secreto aparece en consola, bitácora, mensajes ni salidas. El autochequeo por valor corre sobre **todo**
   `export/`, incluido `export/acp/`; si encuentra una fuga, borra `export/`, no genera paquete y sale con código 3.
5. Nunca una traza (traceback) en consola: puede citar contenido de la entrada.
6. Ante un error inesperado **o una interrupción (Ctrl+C)**, no queda nada sin verificar en `export/` ni en `export.zip`.
7. Dos corridas sobre la misma entrada dan el mismo paquete, salvo fechas.
8. Las rutas que se escriben en las salidas son nombres de archivo, nunca rutas absolutas del equipo del cliente.

## 4. Estructura del repositorio

```
ConfigParser/
├── procesar.py                 # único punto de entrada (delgado: valida Python y llama al orquestador)
├── motor/
│   ├── __init__.py             # versión del producto: __version__ = '1.1.0'
│   ├── orquestador.py          # flujo sin banderas (§6)
│   ├── manejador_acp.py        # adaptador entre Netcap y el motor ACP (§7, §13)
│   ├── acp_politica.py         # 1.1.0: reporte ACP -> política normalizada para las verificaciones (§13)
│   ├── netcap_parser.py        # motor Netcap (1.2.5 → 1.3.0 → 1.4.0)
│   └── fmc_acp.py              # motor ACP (de fmc_acp_pdf_a_excel.py 1.1.0 → 1.2.0)
├── entrada/.gitkeep            # vacía; el cliente deja aquí sus archivos
├── config/
│   ├── LEEME.txt               # qué archivo hace qué
│   ├── opciones.ini            # valores por defecto comentados
│   ├── zones_map.ejemplo.csv
│   ├── networks_map.ejemplo.csv
│   └── ciclo.ejemplo.csv
├── LEEME.txt                   # guía del cliente (se entrega)
├── README.md                   # guía del repositorio y del desarrollador
├── CHANGELOG.md                # historial del producto unificado
├── docs/
│   ├── ARQUITECTURA.md         # este documento
│   ├── netcap/                 # especificación, supuestos, changelog e informes de Netcap (limpios)
│   └── acp/                    # explicación para auditoría y cambios del motor ACP (limpios)
├── tests/
│   ├── netcap/                 # test_netcap_parser.py, samples/, fixtures_v12/, selftest_output.txt
│   ├── acp/                    # pruebas del motor ACP + fixture sintético + verificacion/ (indep*.py, tokens.py)
│   └── test_orquestador.py     # pruebas del flujo completo
├── tools/
│   └── armar_entrega.py        # arma dist/ConfigParser_v<versión>.zip y SHA256SUMS.txt
└── .gitignore                  # entrada/*, salida/, dist/, config real del cliente, __pycache__
```

`.gitignore` debe impedir que se suban: todo `entrada/` salvo `.gitkeep`; `salida/`; `dist/`; en `config/`, todo
salvo `LEEME.txt`, `opciones.ini` y `*.ejemplo.*` (los mapas reales describen la red de un cliente).

No se usa ningún módulo llamado `configparser.py`: taparía el módulo estándar del mismo nombre.

## 5. Experiencia del cliente

1. Descomprime `ConfigParser_v1.0.0.zip`.
2. Copia sus archivos (txt, log, docx, rtf, csv del FMC, PDF de la ACP) en `entrada\`. Puede usar subcarpetas.
3. Ejecuta `python procesar.py` o da doble clic en `procesar.py`.
4. Revisa `salida\<fecha_hora>\export\00_LEEME_REVISION.md` y envía `export.zip` con su `.sha256`.

Consola (solo conteos y nombres de archivo, en español):

```
ConfigParser 1.2.0 (Netcap 1.5.0, ACP 1.2.0)
Entradas: C:\...\entrada (12 archivos)
Configuración: zones_map.csv, networks_map.csv; seudonimización: no (el paquete lleva las direcciones IP reales)
... resumen de Netcap (incluye "Inventario de IP: N hosts y M redes únicos (K filas)") ...
Reportes ACP: 2 (CORRECTO 1, ADVERTENCIA 1, ERROR 0)
Paquete: C:\...\salida\20261203_154210\export.zip
SHA-256: ...
Revise export\00_LEEME_REVISION.md antes de enviar.
Presione Enter para cerrar...
```

## 6. Orquestador (`motor/orquestador.py`)

`procesar.py` solo hace: comprobar Python ≥ 3.8 (si no, mensaje, pausa y código 1) y llamar a
`orquestador.main()`, devolviendo su código con `sys.exit`.

Flujo de `main()`:

1. **Raíz** = carpeta de `procesar.py` (no la carpeta actual).
2. **Entrada**: si `entrada/` no existe, la crea, explica qué poner y sale con 1. Si no tiene archivos utilizables
   (se ignoran ocultos, `~$*`, `.gitkeep`), lo explica y sale con 1.
3. **Configuración** (`config/`), cada archivo opcional:

   | Archivo | Se pasa a Netcap como |
   |---|---|
   | `zones_map.csv` | `--zones` |
   | `networks_map.csv` | `--networks` |
   | `ciclo.csv` | `--lifecycle` |
   | `logo.png` | `--logo` |
   | `opciones.ini` | sección `[general]`: `organizacion` → `--org-label`, `proyecto` → `--project-label`, `seudonimizar = si|no` (por defecto `no` desde la 1.2.0, D20) |

   Un `opciones.ini` con una clave desconocida o un valor inválido es error de configuración: mensaje claro y código 1.
   Los archivos `*.ejemplo.*` nunca se usan.
4. **Salida**: `salida/<AAAAMMDD_HHMMSS>/` (si existe, sufijo `_2`, `_3`…). Nunca se reutiliza una carpeta.
5. **Llave de seudónimos persistente**: si la seudonimización está activa y existe `salida/llave_seudonimos.txt`,
   se pasa como `--pseudo-key-file`; si no existe, al terminar la corrida se copia ahí la llave generada
   (`local_only/pseudonym_key.txt`). Así la misma IP recibe el mismo seudónimo entre corridas. Esta llave **nunca** va
   en `export/` ni en `export.zip` (con ella se pueden revertir los seudónimos) y `LEEME.txt` lo advierte. Sin
   seudonimización (el valor por defecto desde la 1.2.0) la llave no se crea, no se lee ni se valida; si existe de
   una corrida anterior, queda intacta.
6. **Ejecución**: construye las opciones de Netcap con su propio `build_arg_parser()` (para heredar valores por
   defecto y validaciones) y llama a la función de corrida de Netcap pasando el manejador ACP (§7). No se
   reimplementa nada de Netcap.
7. **Interrupción**: `KeyboardInterrupt` (y cualquier `BaseException` que no sea `SystemExit`) durante la corrida
   ejecuta la limpieza de emergencia de Netcap (`export/`, `export.zip`, `.sha256`) y sale con 1. Hoy Netcap solo
   captura `Exception`; se corrige en el motor o en el orquestador, pero debe quedar probado.
8. **Resumen y pausa**: imprime el resumen (§5) y, si `sys.stdin` y `sys.stdout` son TTY, espera Enter
   (tolerando `EOFError` y `KeyboardInterrupt`).

Códigos de salida del producto (los de Netcap, sin cambios de significado):

| Código | Significado |
|---|---|
| 0 | Todo procesado |
| 2 | Terminó con advertencias (archivos omitidos, comandos sin parser, ACP con validación ERROR, etc.) |
| 1 | Error: Python viejo, `entrada/` vacía, configuración inválida, error interno o interrupción |
| 3 | El autochequeo encontró un secreto: no hay paquete |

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
- `_output_desc`, `resumen.md`, `reporte.html`, `00_LEEME_REVISION.md`, el manifiesto y el resumen de consola
  incluyen los Excel de `acp/`: archivo PDF, política, reglas, objetos, variables y estado de validación.
- Validación ACP `ERROR` → `run.warn(...)` (código 2). `ADVERTENCIA` → solo en el mensaje de `files.csv` y en el
  resumen. Excepción del motor ACP → el manejador la convierte en `skipped_corrupted`/`error` con mensaje sin
  contenido del PDF; nunca se propaga.
- El manifiesto agrega: `product` (`ConfigParser`), `product_version`, versiones de ambos motores y el SHA-256 de
  cada archivo `.py` del producto. `script_sha256` se conserva por compatibilidad.
- `__version__` de Netcap pasa a `1.3.0`. Su línea de comandos (`--selftest`, `--input`, etc.) sigue funcionando
  para desarrollo y pruebas.

### 7.2 Motor ACP (`fmc_acp.py` 1.2.0)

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

### 7.3 Manejador (`motor/manejador_acp.py`)

- `procesar(ruta, nombre)`: `parse_report` + `analyze`. Si la portada dice que no es un Access Control Policy
  Report (por ejemplo un NAT Policy Report), devuelve `skipped_unsupported` con el mensaje del motor ACP.
- `escribir(carga, transformar)`: un `.xlsx` por PDF, nombre `acp/<safe_name(nombre sin extensión)>.xlsx`;
  si dos PDF dan el mismo nombre, sufijo `_2`, `_3` determinista (por orden de nombre de archivo).
- Los nombres de archivo de salida también pasan por la seudonimización (un PDF llamado con una IP no la filtra).

## 8. Seudonimización

- Desactivada por defecto desde la 1.2.0 (D20, que reemplaza a D5): el paquete lleva las IP reales y lo avisa. En
  `opciones.ini`, `seudonimizar = si` la activa con el comportamiento de la 1.1.0 (llave persistente, mapa local).
- Reglas de Netcap sin cambio: formato `N<6 hex>.<último octeto>`; no se reemplazan `127.0.0.1`, `0.0.0.0` ni
  máscaras/wildcards contiguas.
- El Excel de ACP usa la misma instancia: misma IP → mismo seudónimo en tablas, HTML, configuraciones y ACP.
- Rangos (`10.0.0.1-10.0.0.10`) y CIDR (`10.1.2.0/24`) del ACP se seudonimizan dirección por dirección; se debe
  probar que la notación queda legible.
- `local_only/pseudonym_map.csv` y la llave quedan fuera del paquete, como hoy.

## 9. Distribución

`tools/armar_entrega.py` (biblioteca estándar) genera, de forma reproducible:

- `dist/ConfigParser_v<versión>.zip` con **solo**: `procesar.py`, `motor/*.py`, `entrada/` (vacía),
  `config/` (LEEME, `opciones.ini` y ejemplos), `LEEME.txt`, `SHA256SUMS.txt`.
- `SHA256SUMS.txt` con el SHA-256 de cada archivo, verificable con `Get-FileHash` en PowerShell.
- No se entregan pruebas, muestras, documentación de desarrollo ni `__pycache__`.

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
   FMC) a partir de datos inventados, con IPs de rangos de documentación, que el motor lea con validación CORRECTO.
   Si no se logra en un esfuerzo razonable, se informa y se cubre con pruebas sobre `ParsedReport` construido a mano.
4. **Orquestador**: `entrada/` inexistente o vacía; detección de cada archivo de `config/`; `opciones.ini` inválido;
   carpeta de salida nueva por corrida; llave persistente reutilizada (mismo seudónimo entre dos corridas); pausa
   desactivada sin TTY; códigos 0/1/2/3; Ctrl+C simulado deja `export/` y `export.zip` vacíos.
5. **Paquete único**: con PDF ACP + capturas, `export/acp/*.xlsx` existe, está en el manifiesto y en `export.zip`;
   una IP presente en capturas y en el ACP tiene el mismo seudónimo en ambos; un PDF NAT queda
   `skipped_unsupported`; un secreto conocido de las capturas inyectado en una celda ACP hace fallar el autochequeo
   (código 3, sin paquete).
6. **Garantías**: búsqueda estática en `procesar.py` y `motor/` sin `subprocess`, `socket`, `urllib`, `eval(`,
   `exec(`, `pickle`, `ctypes`, `__import__`, `os.system`.
7. **Compatibilidad**: sintaxis válida para Python 3.8 (`ast.parse(..., feature_version=(3, 8))`).
8. **Windows**: el arquitecto corre la entrega en Windows 11 con Python 3.13 antes de aprobar.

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

#### 13.4.1 Conversión ACP → Netcap (`motor/acp_politica.py`, nuevo, solo biblioteca estándar)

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
  conocido de la interfaz de la fila en el mismo equipo; si no, `DESCONOCIDO`.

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
