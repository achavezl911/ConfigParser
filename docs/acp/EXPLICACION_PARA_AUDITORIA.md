# fmc_acp_pdf_a_excel.py: documento para auditoría del código

> **Nota (ConfigParser 1.0.0).** Este documento corresponde a `fmc_acp_pdf_a_excel.py` 1.1.0. En ConfigParser el motor está en `motor/fmc_acp.py` (versión 1.2.0, cambios en `CAMBIOS.md`) y el cliente no lo ejecuta directamente: deja el PDF en `entrada/` y ejecuta `python procesar.py`; el Excel queda en `export/acp/` del paquete. Las referencias a líneas del código corresponden a la 1.1.0. La huella SHA-256 publicada de la 1.1.0 ya no es vigente: la de cada archivo está en el `SHA256SUMS.txt` de cada entrega.


Este documento lo escribió quien desarrolló el script. Explica qué hace el código, de qué depende, cómo se probó y qué puntos conviene revisar. No sustituye la revisión: está para que el auditor no tenga que deducir la intención de cada parte. Cuando digo "línea N" me refiero al archivo identificado en la ficha.

---

## 1. Ficha del archivo

| Dato | Valor |
|---|---|
| Archivo | `fmc_acp_pdf_a_excel.py` |
| Versión | 1.1.0 (`__version__`, línea 63) |
| Tamaño | 152,236 bytes, 3,467 líneas |
| SHA-256 | `ce53e709973386a4356341fad23457b80423e1dc324698a3f6fd757a185a54ac` (1.1.0, histórico; ya no vigente: ver `SHA256SUMS.txt` de la entrega) |
| Lenguaje | Python 3, un solo archivo, sin código de terceros |
| Interfaz | Línea de comandos y, sin argumentos, un diálogo gráfico (tkinter) |

### Cambios de la versión 1.1.0 respecto de la 1.0.1

**Origen.** La versión 1.1.0 incorpora dos cosas:
- **Revisión independiente.** Tres revisores sin contexto previo revisaron cada uno una parte del código (lector PDF y diseño; interpretación y validación; escritor de Excel, comparación y programa principal). La consigna era reproducir cada hallazgo con una prueba concreta.
- **Reportes nuevos.** Se probó con 15 reportes reales que no se habían usado: 11 de Access Control y 4 "NAT Policy Report" (reportes reales de clientes, no incluidos en el repositorio). En total, las pruebas de la 1.1.0 usan 26 reportes de Access Control de 3 políticas: 25 íntegros y uno dañado.

Cada hallazgo se reprodujo antes de corregirlo y se volvió a probar después de la corrección.

**Corregido: casos que podían dar datos incorrectos o incompletos sin aviso**
1. **Índice leído a medias.** htmldoc escribe el título y la línea de puntos del índice como fragmentos que se solapan entre 1.5 y 2 pt.
   - Antes se perdían 16 de unas 40 entradas, y el control "Secciones" solo cubría el resto.
   - Si se perdía un encabezado como "Referenced Objects", "Port" o "Default Rules", los datos quedaban mal clasificados y el estado seguía en OK.
   - Ahora el índice se lee por renglón (`_visual_rows`) y se leen todas las entradas (40 a 42 en las muestras).
   - El control exige además el mismo nivel y avisa de títulos del cuerpo que no figuran en el índice.
2. **Comparación con nombres de regla repetidos.** El FMC permite nombres repetidos, y antes esas reglas se emparejaban por orden de aparición. Al borrar o insertar una de ellas, se inventaban cambios en la regla equivocada.
   - Ahora se emparejan primero las de contenido idéntico y después las más parecidas.
   - Si hubo que elegir por parecido, se genera una ADVERTENCIA.
3. **Dos exportaciones escritas sobre el mismo archivo.** Si la exportación nueva era más corta que la vieja, se leía completo el reporte viejo, con la fecha del nuevo y sin aviso.
   - Ahora se detectan las tablas xref que la cadena final no alcanza y se marca ERROR.
   - De 15 superposiciones simuladas, 14 dan ERROR y la otra se rechaza porque el resultado es un reporte NAT. Antes, 5 pasaban sin aviso.
4. **Páginas perdidas.** Una entrada dañada del árbol de páginas hacía desaparecer la página sin aviso. Ahora se compara con `/Count` y se marca ERROR.
5. **"Reglas que lo usan".** Antes se contaba un uso cuando el nombre aparecía en cualquier campo de la regla. Por ejemplo, la aplicación "RDP" contaba como uso del objeto de puerto "RDP", y "any" en VLAN Tags como uso del grupo de red "any".
   - Ahora solo cuenta si el campo es del mismo tipo que el objeto: red, puerto o URL.
   - Los campos desconocidos y los objetos de tipo desconocido siguen contando en cualquier campo.
   - En los 26 reportes reales solo cambió una celda, en el PDF dañado.
6. **Índice y portada mal reconocidos.**
   - Una página del cuerpo con "....." (por ejemplo, en una Description) se tomaba como índice y se perdía. Ahora una página es índice solo si la mayoría de sus renglones terminan en puntos.
   - Si el PDF no tenía portada, se descartaba la primera página del cuerpo. Ahora la portada debe tener un título "... Report" o pocas líneas.
7. **Variables y configuración sin etiqueta.** Una fila sin etiqueta (continuación que no se unió) se aceptaba sin aviso. Ahora genera ADVERTENCIA; en Variable Sets, además, se agrega a la variable anterior.
8. **Pie de página.** Cualquier número en los 60 pt inferiores se descartaba como número de página. Ahora solo se descarta la línea más baja.
9. **Sombreado de filas.**
   - Nuevo control "Diseño del reporte" (ADVERTENCIA): avisa si las filas no alternan sombreado, porque en ese caso la unión de filas partidas entre páginas no es confiable. En los 26 reportes reales hay 0 pares con el mismo sombreado.
   - `_is_shade` interpretaba CMYK al revés; ahora usa `_brightness`.
10. **Valores posiblemente partidos por ancho.** El aviso pasa de INFO a ADVERTENCIA.
11. **Texto con forma `_xHHHH_`.** Excel lo decodificaba: `OBJ_x0041_NAME` se leía como `OBJANAME`. Ahora se escribe escapado (`_esc_text`), lo que se verificó en Microsoft Excel.

**Corregido: fallas visibles o menores**
12. **Otros tipos de reporte.** Un "NAT Policy Report" (u otro reporte del FMC) ahora se rechaza con un mensaje claro, en vez de producir 83 errores confusos.
13. **Regla sin número que usa un Variable Set.** Provocaba un `TypeError` y no se generaba el Excel (`_ranges` ahora tolera reglas sin número).
14. **Caracteres no admitidos por XML.** Un carácter sustituto suelto (U+D800–DFFF) provocaba un error al guardar. Ahora ese carácter y los de control se reemplazan por U+FFFD, visible en la celda. Antes los de control se eliminaban sin dejar rastro.
15. **Archivo .tmp huérfano.** Quedaba un `.tmp` cuando el destino estaba bloqueado o fallaba la escritura. Ahora se borra.
16. **Nombres de salida repetidos.** Dentro de una ejecución con `--sobrescribir`, dos PDF podían terminar con el mismo nombre de Excel (mismo nombre en distintas carpetas, o nombres acortados por ruta larga), y el segundo sobrescribía al primero.
    - Ahora nunca se reutiliza una ruta dentro de la misma ejecución.
    - El nombre acortado lleva una huella de 6 caracteres.
17. **Resumen.** Una lista de dispositivos muy larga se truncaba sin aviso en esa hoja. Ahora se acorta de forma explícita y remite a la hoja Configuración.
18. **PDF no generado por htmldoc.** Ahora se genera una ADVERTENCIA, porque probablemente se volvió a guardar con otro programa.
19. **Entradas libres en la xref.** Una entrada libre (`f`) en una sección xref más reciente ahora oculta la entrada anterior del mismo objeto.
20. **Orden en el diálogo.** Al comparar desde el diálogo, A y B ya no se invierten cuando solo uno de los dos reportes tiene "Last Modified".
21. **Carpetas inválidas.** Una carpeta de salida o de entrada inválida ahora da `[FALLÓ]` con un mensaje, no un traceback.
22. **Etiqueta "Emparejada por".** Ahora dice `nombre sin marca "disable" ni mayúsculas`, porque ese paso también ignora mayúsculas.

**Verificación de la 1.1.0**
- **Regresión 1.0.1 → 1.1.0:** 26 reportes de Access Control de 3 políticas, los 4 NAT y 22 comparaciones.
  - Los estados son idénticos. Los 4 NAT ahora se rechazan.
  - Las diferencias aparecen solo donde se esperaban: conteo de secciones del índice, textos de mensajes, la etiqueta "Emparejada por" (225 celdas), más errores detectados en el PDF dañado y una celda de uso en ese mismo PDF.
- **Verificadores independientes** sobre los 25 reportes íntegros: `indep.py`, `tokens.py` e `indep_extra.py` (nuevo) dan 0 diferencias.
- **Pruebas de los revisores:** cada una se volvió a ejecutar contra la 1.1.0 y su caso queda detectado o corregido.
- **Fuzzing:** 60 variantes dañadas al azar. Ninguna da datos distintos con estado OK y ninguna produce una excepción no controlada.
- **Excel y compatibilidad:** Microsoft Excel abre los archivos de extracción y de comparación. La sintaxis sigue siendo compatible con Python 3.7 y 3.8.

### Cambios de la versión 1.0.1 respecto de la 1.0.0

1. **Aviso de celdas truncadas.** En la 1.0.0, si una celda superaba el límite de Excel (32,767 caracteres), el aviso se perdía en el libro: la hoja Resumen decía "CORRECTO" y la hoja Validación no lo mostraba, porque el truncamiento solo se conocía al guardar, después de armar esas hojas. Solo la consola lo reflejaba, y en el modo comparación no se reportaba en ningún lado.

   Ahora `_note_truncation` (línea 2419) cuenta esas celdas antes de armar Resumen y Validación y las registra como ADVERTENCIA, con el nombre de cada hoja afectada. Esto se aplica a la extracción y a la comparación.

   Para lograrlo, `build_workbook` y `build_compare_workbook` arman primero las hojas de datos y al final Resumen y Validación. El orden de las hojas en el archivo no cambia.
2. **Metadato del .xlsx.** `docProps/app.xml` decía `<Application>Microsoft Excel</Application>`; ahora dice `fmc_acp_pdf_a_excel.py`.
3. Se eliminó una variable sin uso (`policy_name`) en `build_workbook`.

**Verificación de estos cambios:**
- Se reconstruyó la versión 1.0.0 exacta (su SHA-256 `c0b6286c…ca90e37` coincide con el publicado antes).
- Se compararon las salidas de ambas versiones con 15 reportes y 13 comparaciones: el contenido de los .xlsx (valores, formatos, paneles, filtros y anchos) es idéntico, salvo la versión de la herramienta y la fecha de extracción.
- Con celdas de 40,000 caracteres inyectadas, el Resumen y la Validación muestran ahora la advertencia, tanto en extracción como en comparación.
- Microsoft Excel abre los archivos nuevos.

---

## 2. Para qué sirve

Cisco Firepower Management Center (FMC) exporta cada Access Control Policy (ACP) como un PDF ("Access Control Policy Report"). El script lee ese PDF y genera un Excel (.xlsx) con todas las reglas, todos los objetos referenciados, los Variable Sets y la configuración de la política. El objetivo es auditar una política en equipos donde no se puede usar IA ni instalar nada.

Además tiene un **modo de comparación**: recibe dos reportes de la misma política (por ejemplo, la auditoría anterior y la actual) y genera un Excel con lo que cambió. Incluye reglas agregadas, eliminadas, modificadas campo por campo, renombradas y movidas, además de objetos, variables y configuración.

Lo que no hace:
- No se conecta al FMC.
- No modifica el PDF.
- No usa OCR (un PDF escaneado como imagen no sirve).
- No procesa otros tipos de reporte del FMC (NAT, Intrusion, etc.). Si la portada dice que es otro reporte (por ejemplo "NAT Policy Report"), lo rechaza con un mensaje claro.

---

## 3. Dependencias

### 3.1 Para ejecutar el script

| Requisito | Detalle | ¿Obligatorio? |
|---|---|---|
| **Python 3.6 o superior** | El código lo exige en la línea 65: con una versión menor imprime un mensaje y sale con código 2. **Solo se ejecutó en Python 3.13.14 (Windows 11 Enterprise).** La sintaxis se verificó compatible con 3.7 y 3.8 mediante `ast.parse(..., feature_version=...)`. Con 3.6 no se pudo probar: no está instalado y el `ast` de 3.13 no acepta 3.6. El código no usa f-strings, `:=`, `dataclasses` ni `typing`. En la revisión no se encontraron APIs posteriores a 3.6, salvo `sys.stdout.reconfigure` (3.7+), que va protegida con `hasattr`. | Sí |
| Biblioteca estándar, importada al inicio (líneas 50–61) | `__future__` (print_function), `argparse`, `datetime`, `hashlib`, `os`, `re`, `sys`, `time`, `zipfile`, `zlib`, `collections` (`Counter`, `OrderedDict`) | Sí |
| `bisect` (estándar) | Importado dentro de `_lis` (línea 2666). Solo se usa en el modo comparación. | En comparación |
| `base64` (estándar) | Importado solo si un flujo del PDF usa el filtro ASCII85 (línea 564). Los PDF del FMC no lo usan. | Solo en ese caso |
| `tkinter` (estándar) | Solo para el modo gráfico, cuando se ejecuta sin argumentos (`gui_mode`, líneas 3367–3417). Si no está disponible, imprime la ayuda y sale con código 1. En Windows viene con el instalador de python.org (componente "tcl/tk and IDLE"). En Linux suele ser un paquete aparte (`python3-tk`). | No (solo diálogo) |
| `zlib` | Viene compilado con CPython. Descomprime los flujos FlateDecode del PDF y comprime el .xlsx (ZIP_DEFLATED). | Sí |
| Paquetes de `pip` | **Ninguno.** | n/a |
| Red / Internet | **Ninguna conexión.** Las 22 apariciones de `http://` en el código son espacios de nombres XML del formato Office Open XML que se escriben dentro del .xlsx. No se contactan. | n/a |
| Sistema operativo | Pensado para Windows: maneja rutas de más de 260 caracteres con el prefijo `\\?\` (función `_lp`, línea 70) y el límite práctico de Excel de 218 caracteres en la ruta. El código es portable, pero **no se ejecutó en Linux ni macOS**. | n/a |
| Para abrir el resultado | Cualquier programa que lea .xlsx. Se verificó que Microsoft Excel lo abre (automatizado vía COM) y que openpyxl lo lee sin errores. | n/a |

Búsqueda hecha en el código: no aparecen `subprocess`, `socket`, `urllib`, clientes HTTP, `ctypes`, `eval(`, `exec(`, `pickle`, `tempfile`, `shutil`, `os.system` ni `__import__`.

### 3.2 Solo para las pruebas (no hacen falta para usar el script)

| Paquete | Versión usada | Para qué |
|---|---|---|
| pdfplumber | 0.11.11 (con sus dependencias, entre ellas pdfminer.six) | Reconstrucción independiente del PDF para contrastar resultados |
| openpyxl | 3.1.5 | Releer los .xlsx generados y comprobar su contenido |

Los tres scripts de verificación están en la carpeta `verificacion/`:
- **`indep.py`:** reconstruye reglas y objetos con pdfplumber usando otro algoritmo (bandas verticales por posición, sin sombreado). Después los compara campo por campo con el resultado del script.
- **`tokens.py`:** compara, carácter por carácter, todo el texto que decodifica el script con el que extrae pdfplumber, sin los números de página del pie.
- **`indep_extra.py`** (nuevo en 1.1.0): verifica las hojas Configuración y Variable Sets y las listas de Security Intelligence. Lee el .xlsx generado, así que la prueba cubre también el escritor de Excel. Hace dos controles:
  - **Completitud:** por región, el multiconjunto de palabras del PDF debe coincidir con el del Excel.
  - **Emparejamiento:** el centro vertical de cada campo debe coincidir con el de su valor en la página, porque htmldoc centra el contenido de la fila.

  Se comprobó que detecta 5 tipos de alteración inyectados a propósito: valores intercambiados, variable eliminada, elemento eliminado, valor de otra variable y fila de configuración eliminada.

Uso de los tres: `python verificacion\indep.py <carpeta_del_script> <pdf> [<pdf> ...]`, y lo mismo con `tokens.py` e `indep_extra.py`.

Ojo: los tres importan el script principal. `indep.py` reutiliza `KNOWN_RULE_FIELDS` y llama a `parse_report`/`analyze` para obtener el resultado que compara. Son independientes en el algoritmo de extracción, no en la autoría, porque los escribió el mismo autor. En cambio, la revisión de la versión 1.1.0 sí la hicieron revisores independientes.

---

## 4. Uso, entradas y salidas

### 4.1 Formas de ejecutarlo

```text
usage: fmc_acp_pdf_a_excel.py [-h] [-c ANTERIOR.pdf NUEVO.pdf] [-o SALIDA]
                              [--sobrescribir] [--version]
                              [entradas ...]
```

- **Sin argumentos (doble clic):** abre un diálogo para elegir uno o varios PDF.
  - Si se eligen exactamente dos, pregunta si se quieren comparar (Sí / No / Cancelar).
  - Al comparar desde el diálogo, ordena los reportes solo: el de "Last Modified" más antiguo es el anterior (A) y la fecha de creación del PDF sirve de desempate.
- **`entradas`:** archivos PDF o carpetas. Una carpeta se procesa sin recursión, por orden alfabético y con todos los `.pdf` (sin distinguir mayúsculas).
- **`-c / --comparar ANTERIOR NUEVO`:** compara en el orden indicado, sin reordenar. Si A resulta más reciente que B, lo avisa en la hoja Validación. No admite otras entradas a la vez.
- **`-o / --salida CARPETA`:** carpeta de salida. Se crea si no existe.
- **`--sobrescribir`:** reemplaza el .xlsx si ya existe.

### 4.2 Qué archivos escribe

| Caso | Archivo | Ubicación |
|---|---|---|
| Extracción | `<nombre del PDF>.xlsx` | Junto al PDF, o en `-o` |
| Comparación | `Comparacion_<A>__vs__<B>.xlsx`. Si los nombres comparten un prefijo de 12 caracteres o más (cortado en un `-`, `_`, espacio o punto), en B ese prefijo se abrevia como `...` | Carpeta del PDF B, o `-o` |

Comportamiento al escribir:
- **Si el destino ya existe** y no se usó `--sobrescribir`, agrega `_AAAAMMDD_HHMMSS` (y luego `_2`, `_3`…). Nunca sobrescribe sin el parámetro.
- **Si se usó `--sobrescribir` pero el archivo está bloqueado** (por ejemplo, abierto en Excel), guarda con fecha y hora en el nombre y lo avisa. Ese nombre alternativo también se verifica para no pisar otro archivo.
- **Dentro de una misma ejecución nunca se reutiliza una ruta**, aunque se use `--sobrescribir`. Por ejemplo, si dos PDF se llaman igual y están en carpetas distintas pero se escriben en el mismo `-o`, el segundo recibe fecha y hora en el nombre.
- **Escritura atómica:** primero escribe `<destino>.tmp` y después hace `os.replace`. Si la escritura o el reemplazo fallan, borra el `.tmp`. Solo puede quedar uno huérfano si el proceso muere de golpe.
- **Longitud de la ruta:** limita la ruta completa a 218 caracteres, porque Excel no abre rutas más largas. Para eso acorta el nombre por el centro, así: `inicio~huella~final`. La huella son 6 caracteres del SHA-1 del nombre completo, para que dos PDF distintos no terminen con el mismo nombre. Si la carpeta ya es demasiado larga, imprime `[AVISO]` y sugiere `-o C:\Auditoria`.
- **El PDF solo se lee.** No se escriben logs, configuración ni nada más.

### 4.3 Consola y códigos de salida

Por cada PDF imprime:
- política, número de reglas, objetos, variables y páginas;
- el resultado de la validación;
- hasta 6 errores;
- la ruta del Excel.

| Código | Significado |
|---|---|
| 0 | Todo correcto, o solo con ADVERTENCIAS (las advertencias **no** cambian el código) |
| 1 | Algún archivo falló (excepción, o no es un Access Control Policy Report) o su validación dio ERROR; en comparación, si el resultado es ERROR. También si no se encontraron PDF, si no se pudo crear la carpeta de salida o leer la de entrada, o si falta tkinter en modo gráfico. |
| 2 | Python menor que 3.6, o error en los argumentos (argparse) |

Un archivo que falla no detiene el lote: se registra como `[FALLÓ]` y se sigue con el siguiente.

---

## 5. Cómo funciona, de PDF a Excel

```text
bytes del PDF ─► PdfDocument (objetos, flujos, páginas)
             ─► extract_page / _interpret (fragmentos de texto + rectángulos con color)
             ─► page_lines (líneas visuales + "firma" de sombreado)
             ─► ReportLayout (portada, índice, títulos, celdas, filas, tablas; une filas partidas entre páginas)
             ─► _interpret_tables (reglas / objetos / variables / configuración)
             ─► _validate (controles de integridad)
             ─► analyze (une líneas partidas, tipos de grupo, uso de objetos)
             ─► build_workbook ─► XlsxBook.save (.xlsx escrito a mano con zipfile)
```

El código está dividido en 8 secciones marcadas con comentarios `# ===`.

### 5.1 Lector PDF (líneas 82–905)

Se escribió un lector propio para no depender de librerías externas.

- **Carga y rechazos.** Lee el archivo completo en memoria. Rechaza:
  - archivos sin `%PDF` en los primeros 1,024 bytes;
  - PDF cifrados (`/Encrypt` en el trailer).
- **Tabla xref** (`_load_xref`, `_read_xref`, `_rebuild`, línea 373 en adelante):
  - Lee tablas xref clásicas y sigue la cadena `/Prev`. Para cada objeto manda la sección más reciente, también cuando lo marca como libre (`f`).
  - Si la tabla es ilegible o es un *xref stream* (PDF 1.5+), registra una advertencia y reconstruye el índice buscando los patrones `N G obj` en todo el archivo. Toma la última aparición.
  - Cuenta los `startxref` del archivo que la cadena final no alcanza (`stale_xref`). Son restos de otro documento escrito en el mismo archivo, como ocurre cuando dos exportaciones quedan superpuestas.
  - **Los objetos guardados dentro de object streams (`/ObjStm`) no se soportan** (ver la sección 9).
- **Recuperación de objetos** (`get`, línea 481). Si el desplazamiento de la xref no apunta al objeto correcto, busca otras apariciones del mismo número en el archivo y cuenta esos objetos como "recuperados". Así se detectan archivos sobrescritos o dañados.
- **Flujos** (`_stream_bytes`, `stream_data`, líneas 521–577).
  - Usa `/Length` si justo después viene `endstream`; si no, busca `endstream`.
  - Filtros soportados: FlateDecode, ASCIIHexDecode y ASCII85Decode. Con cualquier otro filtro, o con datos zlib incompletos, la página se marca como dañada.
- **Páginas** (`pages`, `_walk`, línea 578).
  - Recorre el árbol de páginas heredando `/Resources` y `/MediaBox`, con protección contra ciclos.
  - Cuenta las entradas del árbol que no se pueden leer (`lost_pages`) y guarda el `/Count` declarado. `parse_report` marca ERROR si faltan páginas.
  - Si no hay catálogo, busca objetos `/Type /Page` en el archivo; esto se reporta como ERROR.
- **Fuentes** (`Font`, línea 626).
  - Codificación base WinAnsi (cp1252), modificada con `/Differences` mediante una tabla de nombres de glifo (`GLYPHS` y `uniXXXX`).
  - Mapas `ToUnicode` (bfchar y bfrange) y fuentes Type0 de dos bytes.
  - Anchos tomados de `/Widths` (por defecto 556, o 600 si la fuente es Courier).
- **Intérprete de contenido** (`_interpret`, línea 788). Cubre lo que usa htmldoc; con PDF de otros generadores tiene limitaciones (ver la sección 9, punto 13).
  - Procesa los operadores de texto: `BT Tf Td TD Tm T* TL Tc Tw Tz Ts Tj ' " TJ`.
  - Procesa el estado gráfico (`q Q cm`), el color de relleno (`rg g k sc scn`) y los rectángulos rellenos (`re` seguido de `f/F/f*/B/b…`).
  - Produce fragmentos de texto (x, y, x final, tamaño, fuente, texto) y rectángulos con su color.
  - En `TJ`, un desplazamiento mayor que 0.2 em se convierte en espacio.
  - Las imágenes se ignoran: `BI…EI` se salta y los XObject no se procesan.
  - Un operador que falla se ignora individualmente (try/except).
  - Si falla el tokenizador, la excepción la captura `parse_report` y la página queda marcada como ERROR.

### 5.2 Reconstrucción del diseño (líneas 906–1274)

El PDF no tiene estructura de tabla, solo texto posicionado y rectángulos de color. Aquí se reconstruye la tabla.

- **`page_lines`** (línea 998):
  - Une fragmentos en la misma línea base: diferencia vertical menor que 0.6, tamaño de letra similar (±0.6) y separación entre −1.5 y 0.4×tamaño. Inserta un espacio si la separación supera 0.15×tamaño.
  - A cada línea le asigna una **firma de sombreado**: los colores de los rectángulos de fondo que la contienen, del más externo al más interno. También guarda el borde derecho de esos rectángulos.
  - Un rectángulo es fondo (y no una línea separadora) si mide al menos 3 pt por lado y su luminosidad es de 0.2 o más (`_brightness`). Esa función maneja gris, RGB y CMYK.
- **`ReportLayout._split`** (línea 1113):
  - **Pie de página:** entre las líneas no negritas de los 60 pt inferiores que sean un número o un número romano, solo la **más baja** se toma como número de página y se descarta. Un valor numérico del cuerpo cerca del pie se conserva.
  - **Portada:** la página 1, si no es índice y tiene un título "… Report" o, como máximo, 8 líneas.
  - **Índice (TOC):** las páginas siguientes donde al menos 3 renglones, y la mitad o más del total, terminan en `.....` (`_is_toc_page`). Se lee por renglón visual (`_visual_rows`), porque htmldoc escribe el título y los puntos como fragmentos que se solapan. El nivel se calcula por la sangría.
  - **Títulos de sección:** líneas en negrita de tamaño 9 o mayor. Cada tamaño distinto es un nivel, de mayor a menor (en los PDF probados, 13.8 / 11.5 / 9.6 = H1 / H2 / H3). Dos líneas seguidas del mismo nivel en la misma página se unen.
  - **Títulos de tabla:** las demás líneas en negrita (por ejemplo, `12:NombreRegla` en 8 pt).
- **`tables`** (línea 1183):
  - **Celdas:** líneas con la misma x (±0.6) y separación vertical de hasta 1.56×tamaño.
  - **Filas:** una celda a la derecha de otra en la misma página se suma a la fila.
  - **Tablas:** quedan delimitadas por títulos.
  - El título de tabla que htmldoc repite al inicio de cada página (thead) se ignora.
- **`_merge_pages`** (línea 1231). Une una fila que el salto de página partió en dos. Lo hace si se cumplen tres condiciones:
  - la última fila de la página P y la primera de la P+1 tienen la misma firma de sombreado (las filas alternan fondo gris y blanco);
  - las páginas son consecutivas;
  - la fila anterior llegaba a más del 75 % de la altura de la página.

  Cada unión se registra como INFO. Además, cuenta los pares de filas seguidas en una misma página que tienen el mismo sombreado. En un reporte normal son 0 (así ocurre en los 26 reportes reales). Con 3 o más, `_validate` genera la ADVERTENCIA "Diseño del reporte", porque el supuesto en que se basa la unión ya no se cumple.
- **`Table.right_edge`** (línea 1068). Calcula el borde derecho útil de cada columna: el inicio de la siguiente columna menos 5 pt, o el borde del sombreado menos 2.5 pt. Se usa para detectar líneas que htmldoc partió por falta de ancho. Si el ancho de la tabla varía entre páginas, no se arriesga y devuelve None.

### 5.3 Interpretación del reporte (líneas 1275–1813)

- **`_interpret_tables`** (línea 1544) clasifica cada tabla según su sección H1:
  - `Rules` → reglas.
  - `Referenced Objects` → objetos (o Variable Sets).
  - Cualquier otra sección → configuración.
  - Caso de recuperación: un título `N:` fuera de `Rules` (y fuera de `Referenced Objects`) se trata como regla y genera una ADVERTENCIA. Sirve para PDF dañados que perdieron el título "Rules".
- **Reglas** (`_rule_table`, línea 1603):
  - El título `N:nombre` da el número y el nombre.
  - La categoría es el H2 (por ejemplo, "Mandatory Rules").
  - Cada fila es una etiqueta (columna 0) más sus valores, **una línea = un valor**.
  - Si un campo aparece dos veces, se unen los valores con una ADVERTENCIA. Los valores sin etiqueta se agregan al campo anterior, también con ADVERTENCIA.
- **`cell_items`** (línea 1376). Convierte cada línea de una celda en un valor. **No une líneas**: solo marca una línea como "candidata a continuación" cuando geométricamente su primera palabra no cabía al final de la línea anterior pero sí cabe en una línea vacía.
- **Objetos** (`_object_table`, línea 1653):
  - El tipo de objeto es `H2 [- H3] [- título de tabla]`.
  - Tablas simples: `nombre | valores`.
  - Tablas con tres columnas o más (anidadas): nombre más pares atributo|valor, guardados como `"atributo: valor"`.
- **Variable Sets** (`_variable_table`, línea 1731). Guarda conjunto, variable, tipo (de `"nombre (tipo)"`) y valor. Las líneas del valor se unen con espacio, salvo después de una coma. Si una fila trae solo la columna de valores (una continuación que no se unió), la agrega a la variable anterior con ADVERTENCIA.
- **Configuración** (`_config_table`, línea 1780). Guarda tuplas (sección, subsección, grupo, campo, valor, página). De ahí salen los datos de "Policy Information" (nombre, Last Modified, Modified By…) y los "Device Targets". Si encuentra un valor sin nombre de campo, genera una ADVERTENCIA.
- **Metadatos y tipo de reporte** (`parse_report`, línea 1446):
  - SHA-256 y tamaño del archivo.
  - `CreationDate` del PDF, que se convierte en "Fecha de generación del PDF". Se marca "(UTC)" si la zona es Z o +00'00.
  - `Producer` del PDF: si no contiene "htmldoc", genera una ADVERTENCIA.
  - Si el título de la portada termina en "Report" y no es "Access Control Policy Report" (por ejemplo, "NAT Policy Report"), el archivo se rechaza con `PdfError` y un mensaje claro.

### 5.4 Análisis (`analyze`, línea 1940)

- **Líneas partidas por ancho:**
  - Una secuencia de líneas candidatas se une **solo si el texto unido es exactamente el nombre de un objeto del reporte**, probando primero la unión más larga.
  - Si no coincide con ningún objeto, se dejan como valores separados y se genera una ADVERTENCIA "podrían ser un solo valor; verifique en el PDF". Era INFO hasta la 1.0.1.
  - No genera ese aviso para literales (IP, puerto, URL) ni para entradas con prefijo como `User:x` o `Realm:x`.
  - El campo `Comments` se une en un solo valor con saltos de línea.
- **Subtipo de los grupos:** se infiere por mayoría de los tipos de sus miembros, de forma recursiva con profundidad máxima de 20. El resultado se muestra como "Grupo de Network (inferido)". Un miembro cuyo nombre corresponde a objetos de distinto tipo no vota.
- **Familia de cada objeto** (`o.family`): Network, Port o URL según el tipo, el subtipo inferido del grupo o la lista de Security Intelligence. Si no se puede saber, queda en None.
- **Uso de cada objeto:**
  - `rule_direct`: reglas en las que el nombre exacto aparece como valor de un campo **del mismo tipo**:
    - de red: Source/Destination Networks y Original Client Networks;
    - de puerto: Source/Destination Ports;
    - de URL: URLs.
    - Los campos que no están en `KNOWN_RULE_FIELDS` y los objetos de familia desconocida cuentan en cualquier campo.
  - `rule_via_group`: reglas que usan un grupo compatible que lo contiene, de forma transitiva.
  - `groups`: los grupos padre directos compatibles.
  - `var_refs`: Variable Sets cuyo valor contiene `${nombre}`.
- **INFO de referencias:** lista los nombres usados en campos de red o puerto que no aparecen en "Referenced Objects". Pueden ser objetos de sistema o literales.

### 5.5 Controles de validación (`_validate`, línea 1817, y `parse_report`)

El resultado global es **ERROR** si hay al menos un ERROR, **ADVERTENCIA** si hay al menos una advertencia, y **OK** en otro caso. Este resultado aparece en la hoja Resumen y en la consola.

| Control | Nivel | Condición |
|---|---|---|
| Tipo de reporte | rechazo (`[FALLÓ]`) | La portada dice que es otro reporte del FMC (por ejemplo "NAT Policy Report") |
| Integridad del PDF | ERROR | Cualquiera de estos casos: página ilegible o con flujo dañado; sin catálogo de páginas; objetos recuperados por escaneo cuando hay páginas dañadas; tablas xref de otro documento (`stale_xref`), es decir, dos exportaciones escritas sobre el mismo archivo; menos páginas leídas que las declaradas en `/Count`, o entradas dañadas en el árbol de páginas |
| Integridad del PDF | ADVERTENCIA | xref ilegible y reconstruida; objetos recuperados sin páginas dañadas; PDF cuyo `Producer` no es htmldoc |
| Texto no asignado | ERROR / OK | Cualquier línea del cuerpo que no terminó en ninguna hoja (se listan hasta 200). **Es el control principal contra pérdida silenciosa de datos.** |
| Secciones | ERROR / OK / ADVERTENCIA | **ERROR:** alguna entrada del índice no aparece en el cuerpo en el mismo orden y con el mismo nivel. **ADVERTENCIA:** títulos del cuerpo que no figuran en el índice; no hay índice; reglas fuera de "Rules". **OK:** todas las entradas se encontraron. Desde la 1.1.0 se leen todas las entradas del índice (40 a 42 en las muestras); antes se perdían 16. |
| Diseño del reporte | ADVERTENCIA | 3 o más pares de filas seguidas, en la misma página, tienen el mismo sombreado. La unión de filas partidas entre páginas deja de ser confiable. |
| Reglas: numeración | ERROR / ADVERTENCIA / OK | Duplicados o huecos (ERROR); fuera de orden (ADVERTENCIA); 1..N continua (OK) |
| Reglas: campos | ADVERTENCIA / OK | Todas las reglas deben tener el mismo conjunto de campos principales. El bloque de logging se valida aparte: debe estar completo o ausente, porque FMC lo omite si la regla no registra conexiones. También avisa de campos que no están en `KNOWN_RULE_FIELDS`. |
| Reglas: acción | ERROR | Regla sin el campo Action |
| Reglas sin logging | INFO | Cuenta cuántas reglas no muestran los campos de logging; en Excel aparecen como "(no figura)" |
| Objetos | ADVERTENCIA / ERROR | Objeto duplicado; fila sin nombre; valores sin nombre de objeto |
| Variable Sets | ADVERTENCIA / ERROR | Valores sin nombre de variable: se agregan a la variable anterior (ADVERTENCIA) o, si no hay una, ERROR |
| Configuración | ADVERTENCIA | Valor sin nombre de campo |
| Saltos de página | INFO | Filas partidas entre páginas que se unieron |
| Líneas partidas | INFO / ADVERTENCIA | Uniones hechas (INFO) y casos ambiguos que se dejaron sin unir (ADVERTENCIA) |
| Referencias | INFO | Nombres usados en reglas que no figuran como objeto |
| Límite de Excel | ADVERTENCIA | Celdas de más de 32,767 caracteres que se truncarán, con el total y las hojas afectadas. Lo registra `_note_truncation` (línea 2419) antes de armar Resumen y Validación, también en el modo comparación. |

### 5.6 Escritor de .xlsx (líneas 2109–2345)

- El formato Office Open XML se genera a mano. El archivo contiene:
  - `[Content_Types].xml` y las relaciones;
  - `workbook.xml`, `styles.xml` (11 estilos) y `sharedStrings.xml`;
  - una `sheetN.xml` por hoja;
  - `docProps/core.xml` y `docProps/app.xml`.

  Todo va comprimido con zipfile (DEFLATED).
- **Texto:** todo el texto se escribe como cadena compartida con formato de celda "Texto" (`numFmtId 49`). Las IP, los puertos y los nombres numéricos no se convierten en números ni fechas.
- **Fórmulas:** nunca se escriben. Un valor que empiece con `=` se queda como texto, así que no hay inyección de fórmulas en el .xlsx.
- **Números:** el número de regla, los conteos y las páginas se escriben como celdas numéricas.
- **Limpieza:**
  - Los caracteres que XML no admite (controles, sustitutos sueltos, U+FFFE/U+FFFF) se reemplazan por U+FFFD, que queda visible en la celda.
  - Un `_` que inicia una secuencia `_xHHHH_` se escribe como `_x005F_`, para que Excel no la interprete como carácter escapado. Se verificó en Microsoft Excel: `OBJ_x0041_NAME` se lee igual.
  - Las celdas de más de 32,767 caracteres se truncan con una marca visible y se registran como ADVERTENCIA (ver 5.5).
- **Metadatos:** `docProps/app.xml` declara `<Application>fmc_acp_pdf_a_excel.py</Application>`, y `core.xml` registra como autor `fmc_acp_pdf_a_excel <versión>` y la fecha de creación (UTC).
- **Nombres de hoja:** se sanean (`[]:*?/\` → `_`, máximo 31 caracteres).
- **Vista:** cada hoja tiene paneles inmovilizados y autofiltro.

### 5.7 Hojas del Excel de extracción (`build_workbook`, línea 2440)

| Hoja | Contenido |
|---|---|
| **Resumen** | Resultado de la validación; nombre, ruta, SHA-256, tamaño y páginas del PDF; fecha de generación del PDF; fecha de extracción; versión de la herramienta; datos de la política; dispositivos; acción por defecto; conteos por categoría, acción y tipo de objeto; conteos de controles; notas de lectura. Un dato de la política o una lista de dispositivos de más de 4,000 caracteres se acorta de forma explícita y remite a la hoja Configuración, donde está completo. |
| **Reglas ACP** | Una fila por regla: `#`, Categoría, Nombre, una columna por campo en el orden del PDF y Página PDF. Varios valores van en la misma celda, uno por línea. "(no figura)" = el campo no aparece en el PDF; celda vacía = el campo aparece sin valor. |
| **Reglas (detalle)** | Una fila por cada valor de cada campo: `#`, Categoría, Nombre, Acción, Campo, Valor, Página. Las listas `User:a,b,c` del campo Users se separan en filas. |
| **Objetos** | Tipo, Subtipo, Nombre, Valores/Miembros, Cantidad, Reglas que lo usan (directo), Reglas que lo usan (vía grupo), Contenido en grupos, Referenciado en Variable Sets, Página. Al final, cada Variable Set como objeto. |
| **Miembros de grupos** | Una fila por miembro: grupo, tipo de grupo, miembro, tipo y valor resuelto del miembro ("(valor literal)" si no es un objeto). Si varios objetos de distinto tipo comparten el nombre, se prefiere el del tipo del grupo. Si el tipo del grupo no se conoce, la fila dice "Ambiguo" y muestra todos los candidatos. |
| **Variable Sets** | Set, Variable, Tipo, Valor, Cantidad de elementos, Página |
| **Configuración** | Sección, Subsección, Grupo, Campo, Valor, Página: todo lo que no es regla ni objeto (Policy Information, Device Targets, Security Intelligence, Default Action, ajustes avanzados, logging…) |
| **Validación** | Nivel, Control, Detalle y Página de cada control de la sección 5.5, ordenados de ERROR a OK |

"Página PDF" es el número de página del archivo (el que muestra el visor), no el número impreso al pie.

### 5.8 Comparación de dos reportes (líneas 2627–3222)

1. Se leen y analizan los dos PDF con el mismo proceso de la extracción.
2. **Emparejamiento de reglas** (`compare_reports`, línea 2824). El número de regla no sirve para emparejar, porque cambia al insertar reglas. Se hace en tres pasos:
   1. Por **nombre exacto**. Si un nombre se repite (el FMC lo permite), se emparejan primero las reglas de contenido idéntico y después las más parecidas, es decir, las de menos cambios según `_diff_rule_pair`; el desempate es por cercanía de posición.
      - En "Emparejada por" queda `nombre repetido, contenido idéntico` o `nombre repetido, mayor parecido`.
      - En el segundo caso se genera una ADVERTENCIA, porque no hay forma segura de saber qué regla corresponde a cuál.
      - Hasta la 1.0.1 se emparejaban por orden de aparición, y eso podía inventar cambios.
   2. Por **nombre sin la marca "disable" y sin distinguir mayúsculas**, solo si el resultado es único en ambos lados. El equipo del usuario deshabilita reglas renombrándolas a `X(disable)`. La expresión `_DISABLE_MARK` (línea 2630) reconoce `(disable)`, `(disabled)`, `[disable]`, `-disable` y ` disabled` al final del nombre, aunque se repitan.
   3. Por **contenido idéntico**: misma categoría y mismos valores en todos los campos. Se reporta como "Renombrada".

   Las reglas que no se emparejan se reportan como agregadas o eliminadas.
3. **Diferencias por campo** (`_diff_rule_pair`, línea 2768):
   - Cada campo se compara como multiconjunto: cambiar solo el orden de los valores dentro de un campo no cuenta como cambio.
   - Un campo de un solo valor se muestra como `antes → después`.
   - Se indica "Campo nuevo" o "Campo ya no figura". Si todo el bloque de logging aparece o desaparece, se resume en una sola línea.
4. **Reglas movidas** (`_lis`, línea 2664). Se ordenan las parejas por su posición en A y se calcula la subsecuencia creciente más larga de sus posiciones en B. Las parejas que quedan fuera son "Movida". Así, un simple corrimiento de numeración por reglas insertadas o eliminadas arriba **no** cuenta como movida.
5. **Objetos, variables y configuración:**
   - Objetos: clave (tipo, nombre); valores comparados como multiconjunto.
   - Variables: clave (set, variable); el valor se compara elemento por elemento, separando por comas.
   - Configuración: clave (sección, subsección, grupo, campo).
6. **Controles de la comparación:**
   - Estado de la extracción de cada PDF: si alguno tiene ERROR, la comparación se marca "NO CONFIABLE".
   - SHA-256 idénticos.
   - Nombres de política distintos.
   - Orden: A más reciente que B.
   - **Cuadre de reglas:** A − eliminadas + agregadas = B, y cada regla de A y de B aparece exactamente una vez.
   - Estadísticas del emparejamiento.
   - Nombres de regla repetidos (INFO), y ADVERTENCIA si alguno tuvo que emparejarse por parecido.
   - Celdas truncadas por el límite de Excel.
7. **Hojas del Excel:** Resumen, Cambios en reglas, Cambios reglas (detalle), Cambios en objetos, Cambios en Variable Sets, Cambios en configuración y Validación.
8. **Orden desde el diálogo** (`run_compare` con `auto_order`): se invierte A/B solo si los dos reportes tienen fecha "Last Modified", o si ninguno la tiene.

### 5.9 Programa principal (líneas 3223–3467)

- `main` interpreta los argumentos y `run` procesa la lista de archivos con manejo de errores por archivo. `run` lleva el registro de las rutas ya generadas en la ejecución para no reutilizarlas. Si no puede crear la carpeta de salida o leer una carpeta de entrada, `main` imprime `[FALLÓ]` y devuelve 1.
- `process` encadena `parse_report`, `analyze`, el cálculo de la ruta y `build_workbook`.
- `gui_mode` es el diálogo con tkinter.
- `output_path_for` y `compare_output_path` calculan los nombres de salida, con apoyo de `_unique_path`, `_retry_path`, `_middle_trunc` y `path_warning`.
- Al arrancar, si la consola no es UTF-8, configura `stdout` para reemplazar los caracteres que no pueda mostrar en lugar de fallar.

---

## 6. Supuestos sobre el formato del PDF

El script depende de cómo el FMC genera el reporte: con **htmldoc** (los PDF probados dicen htmldoc 1.9.8), fuentes Helvetica Type1 con `/Differences` y flujos FlateDecode. En concreto, supone lo siguiente:

- **Títulos:** los de sección van en negrita con tamaño 9 o mayor; los de tabla y regla van en negrita más pequeña, con el formato `N:nombre`.
- **Tablas:** son de 2 columnas (etiqueta | valor), con filas que alternan fondo sombreado (0.88, 0.91, 0.93) y blanco. Las tablas anidadas usan el gris (0.88, 0.88, 0.88).
- **Celdas:** pueden partirse entre páginas y van centradas verticalmente.
- **Valores:** cada valor de una lista va en su propia línea. htmldoc solo parte una línea por ancho si el texto tiene espacios.
- **Secciones:** el H1 se llama "Rules" para las reglas y "Referenced Objects" para los objetos.

Si Cisco cambia el diseño del reporte, la validación debería notarlo con alguno de estos controles: texto no asignado, secciones del índice que faltan o con otro nivel, campos no reconocidos, filas sin sombreado alterno o un generador distinto de htmldoc. Pero no hay garantía de que cualquier cambio se detecte.

---

## 7. Seguridad y manejo de datos

- **Archivos:** lee solo los PDF indicados y escribe solo el .xlsx de salida (y su `.tmp`). No hay red, procesos externos ni ejecución dinámica de código.
- **Entradas dañadas:** el lector PDF es propio y se probó dos veces con 60 archivos corrompidos a propósito, en la 1.0.0 y en la 1.1.0. Ninguno provocó una caída sin control y ninguno produjo datos incorrectos sin marcar error. Las excepciones se capturan por archivo y se reportan como `[FALLÓ]`, sin detener el lote. Un anidamiento muy profundo provocaría un `RecursionError` en `_build`, que también se captura de esa forma.
- **Sin límite de descompresión:** `zlib.decompress` no tiene tope de tamaño. Un PDF malicioso (bomba de compresión) podría agotar la memoria. Se asume que la entrada es un reporte exportado del FMC.
- **Datos que quedan en el Excel:** la hoja Resumen guarda la **ruta completa del PDF**, que puede incluir el nombre de usuario de Windows, y su SHA-256. Conviene tenerlo en cuenta antes de compartir el archivo. (En ConfigParser el manejador reemplaza la ruta por el nombre del archivo dentro de `entrada/`.)

---

## 8. Pruebas realizadas

Todas se ejecutaron en Windows 11 con Python 3.13.14.

| Prueba | Alcance | Resultado |
|---|---|---|
| Contraste con algoritmo independiente (`indep.py`, pdfplumber) | 14 reportes íntegros de una política (distintas fechas) y 1 reporte de otra política | 0 diferencias en la lista de reglas, en cada campo y en los objetos de tipo Network, Port, URL y Object Groups |
| Decodificación carácter por carácter (`tokens.py`) | Los mismos PDF | 0 diferencias |
| Lectura de vuelta del .xlsx | Lectura con openpyxl y apertura en Microsoft Excel (COM) | Correcta |
| Fuzzing | 60 variantes dañadas generadas a partir de PDF reales (por ejemplo, archivos truncados) | Ninguna caída sin control y ningún dato incorrecto sin marcar como ERROR |
| PDF realmente dañado | Un reporte de la serie en el que dos exportaciones del FMC se escribieron sobre el mismo archivo | Se detecta como ERROR y se indica que hay que regenerarlo |
| Comparación | Cambios sintéticos conocidos aplicados a 6 reportes, y diff independiente sobre 13 pares reales consecutivos | Se detectaron los cambios esperados; 0 diferencias con el diff independiente |
| Rutas largas | Carpetas con rutas de más de 260 caracteres y nombres que superan el límite de Excel | Se leen y escriben sin error; los nombres se ajustan a 218 caracteres o se imprime `[AVISO]` |
| Ejecución limpia más reciente (v1.0.1) | Un reporte real de cliente (no incluido en el repositorio) | Validación OK; código de salida 0 |
| Regresión 1.0.0 → 1.0.1 | 15 extracciones (14 de una serie de la misma política, incluido el reporte dañado, más uno de otra política) y 13 comparaciones consecutivas, generadas con ambas versiones | Contenido idéntico (valores, formatos, paneles, filtros, anchos y estado), salvo la versión y la fecha de extracción |
| Celdas truncadas (v1.0.1) | Valores de 40,000 caracteres inyectados en una regla (extracción) y en un objeto (comparación) | Resumen: "CON ADVERTENCIAS"; Validación: indica 2 celdas y las hojas afectadas; el aviso no se duplica si el libro se regenera |
| **Reportes nuevos (v1.1.0)** | 15 reportes reales de clientes no usados antes (no incluidos en el repositorio): 11 de Access Control de dos políticas y 4 "NAT Policy Report" | Los 11 de Access Control dan 0 diferencias con `indep.py` y `tokens.py`. Los 4 NAT, que en la 1.0.1 daban 83 errores confusos, ahora se rechazan con un mensaje claro. |
| **Contraste de Configuración, Variable Sets y SI** (`indep_extra.py`, v1.1.0) | 25 reportes íntegros de 3 políticas (el dañado se omite) | 0 diferencias en completitud y emparejamiento campo → valor. Detecta las 5 alteraciones inyectadas a propósito. |
| **Revisión independiente (v1.1.0)** | Tres revisores sin contexto, uno por cada parte del código, con decenas de pruebas de reproducción (archivos dañados a propósito, casos sintéticos, comprobación en Excel vía COM) | Lo corregido está en la sección 1 (22 puntos) y cada caso se volvió a probar contra la 1.1.0. Lo que no se corrigió está en la sección 9. |
| **Regresión 1.0.1 → 1.1.0** | 26 reportes de Access Control de 3 políticas, los 4 NAT y 22 comparaciones consecutivas (13 de una política y 9 de otra) | Estados idénticos, salvo los 4 NAT, que ahora se rechazan. Diferencias solo donde se esperaban (ver la sección 1). Comparaciones: idénticas salvo la etiqueta "Emparejada por". |
| **Fuzzing (v1.1.0)** | 60 variantes dañadas al azar (bytes cambiados, bloques borrados o duplicados, ceros, truncados) de dos reportes | 30 iguales al original, 25 distintas con aviso, 5 rechazadas. Ninguna distinta con estado OK y ninguna excepción no controlada. |
| **Superposición y páginas perdidas (v1.1.0)** | 15 superposiciones simuladas de dos exportaciones y páginas eliminadas del árbol de páginas | Todas dan ERROR, salvo una que se rechaza porque el resultado es un reporte NAT |

**Lo que estas pruebas no cubren:**
- Se probaron reportes de **tres** políticas, generados por **dos** FMC (a juzgar por el prefijo de los nombres de archivo), todos con htmldoc 1.9.8. Otra versión del FMC no se probó.
- Los contrastes independientes los escribió el mismo autor del script. La revisión de la 1.1.0, en cambio, sí fue independiente.

---

## 9. Limitaciones conocidas y puntos a revisar

1. **Python 3.6:** el script lo declara como mínimo, pero solo se ejecutó en 3.13. La sintaxis se verificó compatible con 3.7 y 3.8; 3.6 no se probó.
2. **Linux y macOS:** no se probaron.
3. **PDF re-guardados por otra herramienta** (Acrobat, "Imprimir a PDF", optimizadores): pueden usar xref streams u object streams (`/ObjStm`), que este lector no soporta. Desde la 1.1.0, un PDF cuyo `Producer` no es htmldoc genera una ADVERTENCIA, pero la lectura de esos archivos **no se probó**. Hay que usar el PDF tal como lo exporta el FMC.
4. **Diseño del reporte:** solo se probó con los PDF de htmldoc 1.9.8 de tres políticas. Otra versión del FMC con otro diseño podría requerir ajustes. Los controles de la sección 6 deberían avisarlo.
5. **Umbrales geométricos:** todos son heurísticos y se ajustaron con los PDF disponibles: 0.6 pt, 1.56×tamaño, 75 % de la página, 60 pt del pie, 5 pt de margen de columna, 0.4×tamaño para unir fragmentos. Son el área con más riesgo de error ante PDF diferentes.
6. **Líneas partidas por ancho:** un valor con espacios que no coincide con ningún objeto conocido (por ejemplo, un literal largo o el nombre de una Intrusion Policy) puede quedar dividido en dos valores. Desde la 1.1.0 se genera una ADVERTENCIA para verificarlo en el PDF, pero el valor sigue dividido en el Excel.
7. **Comparación, regla renombrada y modificada a la vez:** no se puede emparejar y aparece como una eliminada más una agregada. Es una limitación del diseño: no coincide ni por nombre ni por contenido.
8. **Comparación, reglas "movidas":** cuando hay varias subsecuencias crecientes de la misma longitud máxima, cuáles reglas se marcan como movidas depende de la que elija el algoritmo. El total es mínimo, pero la selección concreta puede variar.
9. **Zonas horarias mezcladas:** la "Fecha de extracción" está en hora local sin zona; la "Fecha de generación del PDF" se indica en UTC.
10. **Caracteres no admitidos por XML:** se reemplazan por U+FFFD en la celda, pero no generan un aviso en Validación. Un retorno de carro (CR) se convierte en salto de línea (LF). No se encontraron en los PDF probados.
11. **Acentos en la consola:** pueden verse mal si la salida se redirige con otra página de códigos (por ejemplo, en PowerShell). Es solo visual: el Excel no se ve afectado.
12. **Subtipo de grupo:** es inferido por mayoría y se rotula así ("inferido"). No es un dato del PDF. Si los miembros llevan nombres que comparten objetos de distinto tipo, el tipo puede quedar "no determinado".
13. **Intérprete de contenido limitado a lo que usa htmldoc.** Con PDF de otros generadores fallaría en varios puntos, que los revisores comprobaron con PDF fabricados:
    - `q`/`Q` no guardan el estado de texto (fuente, tamaño, espaciados);
    - el texto dentro de Form XObjects (`Do`) no se lee;
    - una imagen en línea cuyos datos contienen `EI` corta el resto de la página;
    - los nombres de glifo desconocidos en `/Differences` usan el carácter cp1252 del código;
    - se ignoran `/Encoding` por nombre (por ejemplo MacRoman) y `/BaseEncoding`;
    - en fuentes Type0 no se leen los anchos `/W`.

    La ADVERTENCIA por `Producer` distinto de htmldoc es la protección para estos casos.
14. **Users en "Reglas (detalle)":** una entrada compacta `User:a,b,c` se separa por comas. Un nombre de usuario o grupo que contenga una coma quedaría partido en esa hoja. La hoja "Reglas ACP" conserva el valor original.
15. **Comparación, mayúsculas:** el paso 2 del emparejamiento ignora mayúsculas. Una regla eliminada y otra nueva, sin relación, cuyos nombres solo difieren en mayúsculas se reportan como "Renombrada" (con todos sus cambios visibles), no como eliminada más agregada.
16. **"any" en campos de red:** el valor `any` en Source/Destination Networks cuenta como uso de un grupo llamado "any" si el reporte lo incluye. El PDF no distingue entre "sin restricción" y el objeto "any".
17. **Pie de página:** se descarta la línea numérica más baja de los 60 pt inferiores. Si una página no tuviera número y su último valor fuera solo un número, ese valor se tomaría como pie. No ocurre en los PDF probados: todas las páginas llevan número.

Los dos puntos que en la versión anterior de este documento eran el 9 (aviso de truncamiento) y el 10 (metadato "Microsoft Excel") se corrigieron en la versión 1.0.1. Ver "Cambios de la versión 1.0.1" en la sección 1.

---

## 10. Sugerencias para la revisión

- Confirmar que el SHA-256 de cada archivo coincide con el `SHA256SUMS.txt` de la entrega.
- Ejecutar el script sobre un reporte y comparar a mano de 3 a 5 reglas complejas contra el PDF: muchas redes o usuarios, comentarios, celdas partidas entre páginas.
- Probar con un PDF truncado o alterado para ver que el resultado sea ERROR y no datos incompletos sin aviso.
- Dedicar más atención a las heurísticas:
  - `page_lines`, `ReportLayout.tables` y `_merge_pages` (reconstrucción de tablas);
  - `cell_items` y `rejoin_wrapped` (líneas partidas);
  - `_DISABLE_MARK` y `_lis` (comparación).
- Revisar que el control "Texto no asignado" (`_validate`, línea 1817) realmente cubra todos los caminos. Cada función que consume texto marca `L.used = True`, y cualquier línea que no se marque se reporta como ERROR.
