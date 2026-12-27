# Historial de cambios: fmc_acp_pdf_a_excel.py

| Versión | Estado | SHA-256 del script |
|---|---|---|
| 1.2.1 | Actual (`motor/fmc_acp.py` de ConfigParser 1.8.0): una regla partida entre dos páginas ya no invalida la política, y dos grupos de distinto tipo con el mismo nombre ya no se confunden (`docs/ARQUITECTURA.md` §7.2) | Ver `SHA256SUMS.txt` de cada entrega |
| 1.2.0 | Reemplazada por la 1.2.1 (ConfigParser 1.0.0 a 1.6.1) | Ver `SHA256SUMS.txt` de cada entrega |
| 1.1.0 | Reemplazada por la 1.2.0 | `ce53e709973386a4356341fad23457b80423e1dc324698a3f6fd757a185a54ac` (histórico) |
| 1.0.1 | Reemplazada por la 1.1.0 | |
| 1.0.0 | Versión inicial | `c0b6286c…ca90e37` |

Este historial es el mismo que aparece en la sección 1 de `EXPLICACION_PARA_AUDITORIA.md`. Las referencias a líneas del código corresponden a la versión 1.1.0.

## Cambios de la versión 1.2.0 respecto de la 1.1.0

El archivo pasa a llamarse `motor/fmc_acp.py` y lo usa el producto unificado ConfigParser 1.0.0 (ver
`docs/ARQUITECTURA.md` §7.2). Cambios mínimos; **no se tocó** el lector PDF, la reconstrucción del diseño, la
interpretación ni la validación.

1. `XlsxBook` acepta `transformar` (opcional): una función que se aplica a **toda** cadena antes de la tabla de cadenas
   compartidas (`_sid`), antes del control de truncado. ConfigParser la usa para seudonimizar las IPv4 y redactar los
   secretos conocidos con la misma instancia que Netcap. Sin `transformar`, el libro es idéntico al de la 1.1.0.
2. `XlsxBook.to_bytes()` arma el .xlsx en memoria; `save()` lo usa y conserva la escritura atómica (`.tmp` + `os.replace`).
3. `build_workbook(rep, out_path=None, transformar=None)`: sin `out_path` no toca el disco. Nueva
   `build_workbook_bytes(rep, transformar=None)` devuelve `(bytes, libro)`.
4. La comparación (`--comparar`), la línea de comandos y el modo gráfico se conservan para desarrollo; el flujo del
   cliente no los usa.
5. El rechazo de otro reporte del FMC por su portada (p. ej. "NAT Policy Report") es la excepción `NoEsACP`,
   subclase de `PdfError`, con el mismo mensaje. ConfigParser la captura por tipo y, además, solo acepta un PDF cuya
   portada diga exactamente "Access Control Policy Report".
6. `build_workbook`/`build_workbook_bytes` aceptan `herramienta` (opcional): texto de la fila "Herramienta" de la
   hoja Resumen y de `docProps/app.xml`. Sin él se conserva el de la 1.1.0.

**Verificación:** `tests/acp/test_fmc_acp.py` compara el libro de la 1.2.0 sin `transformar` con el que genera la 1.1.0
para el PDF sintético (`tests/acp/fixture/esperado_v110.xlsx`): todos los miembros del .xlsx son iguales salvo la
fecha y el número de versión.

## Cambios de la versión 1.1.0 respecto de la 1.0.1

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

## Cambios de la versión 1.0.1 respecto de la 1.0.0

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
