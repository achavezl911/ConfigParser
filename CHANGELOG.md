# CHANGELOG de ConfigParser

Historial del producto unificado. El de cada motor está en `docs/netcap/CHANGELOG.md` y `docs/acp/CAMBIOS.md`.

## 1.6.1 (2026-12-08)

Primer parche sobre la 1.6.0 (Netcap 1.9.1; ACP 1.2.0 sin cambio). Llega al cliente como
`ConfigParser_parche_1.6.0_a_1.6.1.zip`; el paquete (`export.zip`) no cambia, salvo la versión. Lo que ve el cliente:

- **Parches:** `PARCHE.txt` explica cómo comprobar la huella y aplicar `APLICAR_PARCHE.cmd`, que cambia solo el
  programa (nunca `config\`, `entrada\`, `salida\` ni el Python del kit) y deja en `historial_parches\` cómo
  continuar (`CONTINUAR.cmd`) o regresar (`REVERTIR.cmd`). Una copia que no coincide del todo se repara con `REPARAR`.
- **`diagnostico.cmd`:** junta lo necesario para entender una falla, sin capturas, contraseñas, nombres de equipo ni
  IP, aunque la copia esté dañada o un parche a medias.
- **Códigos de motivo** para dictar por teléfono (`ERROR [PRE-02]: …`, `Aviso [PRE-09]: …`; `PRE`, `CFG`, `COR` y
  `PAR`), la referencia `[ref …]` de un error interno y `salida\ultimo_error.txt`.
- **Copia dañada:** el mensaje ya no manda copiar nada encima; remite a `diagnostico.cmd` y a la guía.
- **Corrida en curso y carpeta sincronizada:** dos `procesar` a la vez en la misma carpeta ya no corren; un aviso si
  la carpeta está en OneDrive, Google Drive, Dropbox, iCloud o en red.

**Cierre (161-G)**
- **Versiones:** ConfigParser 1.6.1, Netcap 1.9.1 y ACP 1.2.0; fecha fija de la entrega 2026-12-08
  (`ConfigParser_v1.6.1.zip`).
- **`PARCHE.txt` final** (`parche/PARCHE.plantilla.txt`, UTF-8 como los demás `.txt` del kit): qué trae la 1.6.1, los
  seis pasos (huella con `certutil` en sus dos formatos, cerrar, extraer dentro del kit, `APLICAR_PARCHE.cmd` con el
  mismo usuario, qué hacer si falla y borrar la carpeta extraída con «LISTO»), `REVERTIR`, el último recurso y la
  carpeta fuera de OneDrive, Google Drive, Dropbox, iCloud o red (moverla completa; nunca copiar encima).
- **Guía de campo:** «Aplicar un parche», «Parche a medias: no copie nada encima», «Si algo falla», «Reinstalar sin
  perder datos» y la tabla de todos los códigos de `motor/motivos.py`; sin «vuelva a copiar la carpeta» ni «ERROR: …»
  sin código en `LEEME.txt`, la guía, `docs/CIFRADO.md` ni `docs/ARQUITECTURA.md`. `LEEME.txt`: `diagnostico.cmd`,
  parches e `historial_parches\`.
- **Garantías:** `docs/ARQUITECTURA.md` §3 y `docs/CONTEXTO_IA.md` §7 tienen la misma lista de 12 (la 12, nueva: el
  parche); se precisan la 1 (`parche/`), la 4 (el paquete de diagnóstico lo cubre el validador de plantillas) y la 5
  (compuerta, aplicador y `diagnostico.py`).
- **Diagnóstico:** la carpeta extraída de un parche (`ConfigParser_parche_*`) ya no cuenta como sobrantes; va en su
  línea «Integridad: carpeta de parche extraída: N».

**Armador del parche (161-F)**
- **`tools/armar_parche.py`** arma `ConfigParser_parche_<base>_a_<destino>.zip` y su `.sha256`, reproducible. Una
  sola carpeta raíz con `APLICAR_PARCHE.cmd` (CRLF), `aplicar_parche.sh` (LF, 755), `PARCHE.txt` (de
  `parche/PARCHE.plantilla.txt`; texto provisional hasta 161-G), `aplicador\` con la compuerta, `carga\` (el producto
  destino completo, como en el kit, sin Python) y `listas\`. La lista destino es la del kit completo con el mismo
  Python: producto y `config\` del árbol; `python\`, `python38\` y `LICENCIAS\`, de la base. No arma si el destino no
  es mayor que cada base, si las bases difieren en Python o si el árbol tiene destinatarios, `entrada\`, `salida\` o
  llaves. La huella del zip no va dentro: `PARCHE.txt` explica `certutil -hashfile` en sus dos formatos.
- **`parche/bases/1.6.0.txt`:** el `SHA256SUMS.txt` del kit 1.6.0 entregado, byte a byte (`02a2ff93…`, sin
  conversión de fin de línea en `.gitattributes`).
- **Invariante (EP12) y cadena (EP15)** en `tests/test_parche_invariante.py` y en el paso `parche` de `ci_local`
  (sin omitir). El checkout de CI trae la historia (`fetch-depth: 0`). La versión no cambia.

**Lo que ve el cliente (161-E2)**
- **`REPARAR`.** Si la copia no coincide del todo con la base, o es la destino con diferencias (también solo la
  lista), el parche lista los archivos y ofrece `REPARAR`; solo si el cliente lo escribe sigue igual que un parche
  normal. Los archivos distintos quedan en `respaldo\` (o en `aparte\`, si ya había un parche aplicado, cuya reversión
  se conserva). `REVERTIR` de una copia reparada la deja como estaba, con el aviso `PAR-24`. Así, el zip del último
  parche repara sin reinstalar. Nunca con el Python del kit alterado (`PAR-03`).
- **Guardas.** Una versión instalada más nueva que la del parche da `PAR-18` sin cambios; su `REVERTIR` señala el del
  último parche. En el paso 1, un archivo de solo lectura o abierto por otro proceso da `PAR-19`, con su ruta.
  Después, 5 intentos con 2 s de pausa; si sigue bloqueado, `PAR-20` y el diario dice cómo seguir. Una corrida viva
  (sonda de `salida\EN_USO.txt`, sin tocarla) da `PAR-21`; en la 1.6.0, una corrida sin terminar pide escribir
  `SEGUIR` (`PAR-22`). Una ruta de red da `PAR-23`.
- **Ubicación.** Los lanzadores y el aplicador buscan el kit subiendo hasta 3 niveles: «Extraer aquí», «Extraer
  todo» e `historial_parches\`. Desde el zip, `PAR-01` (extraerlo dentro del kit), sin escribir nada. En Linux, los
  `.sh` del producto quedan ejecutables al aplicar y al revertir. Pruebas: `tests/test_parche_e2.py` (EP5, EP6, EP8,
  EP9, EP10, EP13, EP14, EP16 a EP18) y la versión 1.6.2 sintética en `kit_parche.py`. `time` solo en
  `ap_reintentos.py`.

**Lo que ve el cliente (161-E1)**
- **Aplicador de parches** (`parche/`; el zip del parche lo arma 161-F y la entrega del kit no cambia por él).
  `APLICAR_PARCHE.cmd` (o `sh aplicar_parche.sh`) usa el Python del kit, aplica la secuencia de 11 pasos con el
  diario `historial_parches\EN_CURSO.json` y, si termina con 0, corre `comprobar`. Reconoce la versión por huella
  (producto, `python\` y `python38\` contra sus propias listas; la lista del disco puede faltar o estar en LF). Con
  todo íntegro en el destino y sin diario dice «ya aplicado»; ante cualquier otra diferencia, código 1 sin cambios.
  Retira la lista antes de la compuerta, verifica con la compuerta puesta (si falla, regresa solo) y la instala al
  final: ningún corte muestra «copia dañada» ni corre código mezclado. Nunca escribe en `salida\`, `entrada\` ni en
  los archivos del cliente en `config\`; ejemplos y `config\LEEME.txt` solo si están intactos.
- **`historial_parches\<destino>\`:** `CONTINUAR.cmd` termina lo que dice el diario y `REVERTIR.cmd` regresa al
  estado previo (`estado_previo.json` y `respaldo\`, verificados por huella antes de usarlos); con un corte,
  `PARCHE_A_MEDIAS_LEAME.txt` en la raíz lo explica. Mientras tanto `procesar` y `comprobar` muestran la compuerta
  (ASCII, código 1, con pausa).
- **Códigos `PAR-01` a `PAR-17`** (`ERROR [PAR-nn]` o `Aviso [PAR-nn]`), también en `motor/motivos.py`. Registro en
  `historial_parches\registro.txt` y `aplicacion_<fecha>.txt`, solo con las plantillas del diagnóstico. Nunca una
  traza. `REPARAR`, guardas de versión más nueva, bloqueos, corrida en curso, rutas difíciles y extracción: 161-E2.

**Lo que ve el cliente (161-D2)**
- **Diagnóstico completo con la copia íntegra.** Si la copia está íntegra y no hay parche a medio aplicar,
  `diagnostico.cmd` agrega:
  - **Configuración:** cada archivo conocido de `config\` (y `salida\llave_seudonimos.txt`) con «válido», «no hay» o
    su código de motivo, nunca su texto ni sus valores; los demás archivos se cuentan. De `age_destinatarios.txt`,
    cuántas llaves hay y los últimos 8 caracteres de cada llave válida; de una línea no válida, solo el código.
  - **Corridas:** las trazas de las 3 corridas más recientes, con su código final, y `salida\ultimo_error.txt`,
    validadas línea por línea («línea omitida» lo que no casa).
  - **Autoprueba:** `comprobar` en su carpeta, sin mostrar sus textos; solo su código de salida y de motivo. Al final
    borra esa carpeta, solo si es la suya (marca propia, hija directa de `salida\`, sin enlaces). No toca
    `ultimo_error.txt`.
  - **Cifrado:** con destinatarios válidos, `diagnostico.zip.age` y ningún zip en claro; si no, o si el cifrado
    falla (`COR-01`), el zip en claro con aviso. `diagnostico.txt` siempre queda en claro.

  Todo entra en el mismo presupuesto de tiempo que la entrada.
- **Traza: falla de un parser.** Cuando falla el análisis de un comando, la traza anota el tipo de excepción, la
  referencia, la huella y la pila. La consola y `export.zip` no cambian.
- **Aviso de carpeta sincronizada.** También avisa si la variable `OneDrive` trae la ruta en forma corta de Windows
  (8.3) y la carpeta está en forma larga.

**Lo que ve el cliente (161-D1)**
- **Diagnóstico autónomo.** `diagnostico.cmd` (o `sh diagnostico.sh`) funciona aunque la copia esté dañada o a
  medio parchar: no importa nada de `motor\`, no toma `salida\EN_USO.txt` y nunca muestra una traza. Verifica la
  copia contra `SHA256SUMS.txt` o las listas del aplicador (versión por huella; si no coincide ninguna, cuántos
  archivos están en base, en destino, ausentes y otros, y nombra los del producto que fallan; los sobrantes, solo
  contados por extensión), el Python del kit por huella (sin ejecutarlo), el diario de parches, el ambiente, la marca
  de corrida y `entrada\` (por archivo: número, extensión, tamaño, SHA-256 corto y tipo por sus primeros bytes; el
  hash tiene un presupuesto de 120 s o 2 GB). Deja `salida\diagnostico_<fecha>\` con `diagnostico.txt` y
  `diagnostico.zip` en claro, con aviso; los nombres de archivo solo en `local_only\correspondencia.txt`, que no va en
  el zip. Si no puede escribir en `salida\`, código 1 y el resumen con códigos en la consola. Toda línea pasa por un
  validador de plantillas con huecos tipados; lo que viene del disco y no casa sale como «línea omitida». La parte
  completa (configuración, corridas, autoprueba y cifrado) llega en 161-D2.

**Lo que ve el cliente (161-C)**
- **Traza técnica.** Cada corrida deja `salida\<corrida>\local_only\diagnostico.txt`: versiones, Python, Windows,
  CPU, codificaciones, espacio libre, largo de la ruta del kit y si la carpeta está sincronizada; la verificación
  previa; la entrada contada por extensión y tamaño; por archivo, número, extensión, tamaño, SHA-256 corto, estado,
  equipos y duración, y la línea final con el código. Si un archivo falla, el tipo de excepción y su pila con rutas
  del producto. Nunca nombres de archivo, nombres de equipo, IP, contenido ni rutas del equipo. Se escribe mientras
  la corrida avanza: si se corta, termina en el archivo en curso. No va en `export.zip`, que no cambia.
- **Último error.** `salida\ultimo_error.txt` guarda el código de motivo, el comando, la versión, la fecha y la
  referencia del último error (nunca su texto); una corrida que pasa la verificación previa lo deja en «sin error».
- **Referencia legible.** El error interno y los archivos con error muestran `[ref corrida:244@1.6.1]` (módulo,
  línea y versión) para dictarla por teléfono.
- **Códigos nuevos.** Los avisos de la previa llevan código: `Aviso [PRE-09]` (carpeta sincronizada o de red),
  `Aviso [PRE-10]` (falta `SHA256SUMS.txt`) y `Aviso [PRE-11]` (un solo destinatario). El cifrado que no se pudo
  hacer (código 4) dice `ERROR [COR-01]: …`; `COR-02` (error fatal de Netcap) y `COR-03` (excepción inesperada) van a
  la traza y a `ultimo_error.txt`.

**Lo que ve el cliente (161-B)**
- **Marca de corrida en curso.** Mientras `procesar` corre existe `salida\EN_USO.txt` (versión y hora de inicio,
  sin rutas); se borra al terminar, también tras un error, una falla o Ctrl+C. Una segunda corrida en la misma
  carpeta termina con código 1: «Hay otra corrida de ConfigParser en curso en esta carpeta. Espere a que termine o
  cierre su ventana y vuelva a ejecutar». La marca de una corrida que murió no bloquea la siguiente. `comprobar` no
  la toma.
- **Aviso de carpeta sincronizada o de red.** `procesar` y `comprobar` avisan en una línea si la carpeta está en
  OneDrive, Google Drive, Dropbox, iCloud o una carpeta de red, y recomiendan moverla a un disco local que no se
  sincronice. El aviso no muestra la ruta ni cambia el código de salida.
- **Códigos de motivo.** Cada error de la verificación previa y de la configuración lleva un código que se puede
  dictar por teléfono: `ERROR [PRE-02]: <texto>`. `PRE-01` a `PRE-08` para la previa y `CFG-01` a `CFG-10` para la
  configuración (`CFG-07`: un archivo de `config\` u opción que rechaza Netcap). Catálogo en `motor/motivos.py`.
- **Copia dañada.** El texto ya no manda copiar la carpeta encima (se perdería la configuración): «La copia de
  ConfigParser está incompleta o dañada (…). No copie nada encima ni borre la carpeta: perdería su configuración.
  Ejecute diagnostico.cmd y siga la guía, sección "Reinstalar sin perder datos"». Vale también cuando falla la
  autoprueba del cifrado. (`diagnostico.cmd` llega en 161-D.)
- **Parche a medio aplicar.** Si existe `historial_parches\EN_CURSO.json`, `procesar` y `comprobar` terminan con
  código 1 (`PRE-07`) antes de todo lo demás y dicen qué `CONTINUAR.cmd` ejecutar. Sin `SHA256SUMS.txt` la
  verificación previa sigue como antes (lo fija una prueba: el aplicador de parches depende de eso).

**Pruebas**
- 161-G: `tests/test_documentos_161.py` (cada código del catálogo en la tabla de la guía, textos viejos fuera de los
  documentos del kit y de `docs/`, garantías iguales en los dos documentos); `PARCHE.txt` final en
  `tests/test_armar_parche.py`; la carpeta de parche extraída en `tests/test_diagnostico.py`; y el armado real
  `1.6.0_a_1.6.1` con la versión del árbol (zips de Python sintéticos), aplicado y comparado con el kit completo, en
  `tests/test_parche_invariante.py`.
- 161-E1: `tests/test_parche.py` (catálogo PAR igual al de `motivos.py`, plantillas del registro iguales a las del
  diagnóstico, compuerta, lanzadores) y `tests/test_parche_ensayos.py` (EP1, EP2, EP3 con 20 cortes simulados y uno
  real con SIGKILL, EP4, EP6, EP7, EP11, D69 y el contrato §3.4) sobre un kit armado en un temporal con la 1.6.0 real
  (`git archive b714045`; sin historia se omiten, en `ci_local` fallan). `tests/test_modulos.py`: `parche/` importa
  solo sus módulos hermanos por nombre, nunca `motor` ni la raíz; 25 KB por módulo.
- 161-D2: `tests/test_diagnostico_completo.py` (EG1 completo, EG5, EG13, resguardo del borrado, gancho por comando con
  el mismo `export.zip`, cifrado con y sin destinatarios y con falla, presupuesto, validador de trazas con huecos
  tipados y códigos del diagnóstico en el catálogo). Las plantillas y el validador pasan a
  `diagnostico_plantillas.py` (raíz, sin `motor`, solo lo importa `diagnostico.py`); la parte completa está en
  `motor/diagnostico_completo.py`. `orquestador.leer_config` se parte en `validar_mapa` y `leer_opciones`, y
  `comprobar` acepta `autoprueba`.
- 161-D1: `tests/test_diagnostico.py` (EG4, EG7, EG8 con una prueba por hueco, EG10, EG11, EG12, fuga con marcas
  sembradas, listas del aplicador y marca intacta). `tools/armar_entrega.py` empaqueta `diagnostico.py`,
  `diagnostico.cmd` y `diagnostico.sh`.
- 161-C: `tests/test_traza.py` (EG2, EG3 con un proceso real cortado, EG6, EG9, EG13 y fuga con marcas sembradas) y
  `tests/test_motivos.py` (avisos y salidas 1 y 4 con código). Netcap gana un observador opcional
  (`Options.observer`, `util.OBSERVER_EVENTS`); sin él se comporta igual. `_Consola` pasa a `motor/consola.py`.
- 161-B: `tests/test_marca.py` (procesos reales: dos a la vez y uno muerto a media corrida), `tests/test_motivos.py`
  y `tests/test_previa_161.py`; las pruebas que leían «ERROR: » ahora exigen el código.
- 161-A: `tests/test_modulos.py` extiende la prueba estática de módulos a todo el producto: `motor/` (con
  `motor/netcap/`), los guiones de la raíz y `parche/` cuando exista. Revisa las importaciones (listas de
  `tests/netcap/test_netcap_parser.py`, con excepciones declaradas por archivo), la regla de capas de Netcap, las
  llamadas prohibidas y `sys.dont_write_bytecode` en cada punto de entrada. Solo pruebas: el producto no cambia.

## 1.6.0 (2026-12-05)

Listo para sitio: el producto corre en el equipo del cliente sin instalar nada, comprueba antes de procesar lo que
puede fallar, no se cae a medias, deja la salida cifrada con llave pública y dice qué falta antes de irse (diseño:
`docs/ARQUITECTURA.md` §18). Diez decisiones, D39 a D48 (D45 reformula D31). Sin verificaciones ni tablas nuevas:
con una entrada que no ejercita un cambio, las tablas y los reportes son los de la 1.5.0 (salvo la versión).

**Cambios de comportamiento**
- Nombres de `export/` de más de 120 caracteres: quedan acotados y con huella (D39).
- `.docx` dañado (y RTF cortado o con más de 1000 grupos anidados): `skipped_corrupted` con instrucción; antes
  `error` o `skipped_unsupported` (D41).
- Texto del código 3: la consola y `local_only/run.log` agregan los archivos de entrada implicados y qué hacer
  (D46); la garantía no cambia.
- Código 4, nuevo: con `config/age_destinatarios.txt`, no se pudo cifrar o verificar `export.zip.age` (D45).
- `LEEME.txt` ya no pide instalar Python: lanzadores `procesar.cmd` y `procesar.sh` con el Python del kit (D43).

Además, una falla de escritura que antes terminaba en «ERROR interno» ahora sigue con aviso (salida derivada) o se
detiene con texto fijo (D40), y la verificación previa detiene la corrida antes de procesar si la copia, la
escritura, el espacio o los destinatarios del cifrado fallan (D44).

**Para el cliente**
- **D39: nombres derivados acotados — cambio de comportamiento.** Un nombre de archivo o carpeta de `export/` que
  sale de la entrada (equipo, ruta relativa de la captura, área OSPF, PDF del ACP) y pasa de 120 caracteres queda
  `<primeros 30>~<8 hex>~<últimos 80>` (8 hex = inicio del SHA-256 del original): el mismo en cada corrida y distinto
  para orígenes distintos. Los nombres de hasta 120 caracteres no cambian. Motivo: una captura bajo 8 niveles de
  carpetas daba un nombre de 275 en `raw_sanitized/` y la corrida terminaba en «ERROR interno», sin paquete.
- **D40: una falla de escritura por archivo no tumba el paquete — cambio de comportamiento.** Si no se puede escribir
  una salida derivada (`raw_sanitized/`, `configs_sanitized/`, `devices/`, `acp/`), se borra el parcial y la corrida
  sigue con advertencia (código 2): la consola, `00_LEEME_REVISION.md`, `manifest.json` (`outputs_not_written`, solo
  si hay alguna) y el `message` del archivo de origen en `files.csv` y en el Excel lo dicen. Una común (tablas,
  reportes, Excel, manifiesto, zip, `local_only/`), el disco lleno o más de 20 derivadas fallidas son fatales: texto
  fijo con tipo y `errno` («No se pudo escribir en la carpeta de salida…»), código 1 y sin paquete. Motivo: antes
  cualquier `OSError` terminaba en «ERROR interno», código 1, sin paquete y sin decir qué hacer. Las tablas se
  escriben ahora después de las derivadas (el zip no cambia: va ordenado por nombre).
- **D41: docx y rtf dañados — cambio de comportamiento.** Un `.docx` que no se puede leer (zip roto, sin
  `word/document.xml`, con un `document.xml` que no es XML, con los datos comprimidos dañados, con un método de
  compresión no soportado o cifrado) pasa de `error` («tipo de excepción: BadZipFile», «error»,
  «NotImplementedError» o «RuntimeError», sin instrucción) a `skipped_corrupted` con «El documento está dañado o
  no es un Word/RTF válido: ábralo en Word y guárdelo como texto (.txt), o vuelva a exportar la salida.». Lo mismo
  un RTF cortado (grupos sin cerrar al final), que antes se procesaba en parte sin aviso o salía
  `skipped_unsupported`, y un RTF con más de 1000 grupos anidados, que antes salía `skipped_unsupported` («RTF sin
  texto» o «sin prompts»). Motivo: un problema de la entrada debe decir qué hacer. Nueva batería permanente
  `tests/test_robustez.py`: 33 casos de entradas dañadas o raras y un control, en una sola corrida (código 2, sin
  trazas).
- **D43: lanzadores y Python — cambio de comportamiento.** Nuevos `procesar.cmd` (Windows; ASCII y CRLF) y
  `procesar.sh` (Linux; `#!/bin/sh`, POSIX, LF, modo 755 en el zip), en la raíz y en la entrega: corren el
  `procesar.py` de su carpeta (rutas con espacios, acentos, `&` y paréntesis) con el primer Python 3.8 o posterior
  que encuentran —`CONFIGPARSER_PYTHON`; en Windows, el del kit (`python\` en Windows 10 o posterior, `python38\` en
  uno anterior o si `python\` falta o no corre); `py -3` y `python` (Windows) o `python3` y `python` (Linux)— y devuelven su
  código. Sin ninguno: «No se encontro Python 3.8 o posterior. Use el kit completo (carpeta python) o defina
  CONFIGPARSER_PYTHON.», pausa si es interactivo y código 1. La consola agrega la línea «Python <versión> (<ruta>)»
  bajo la de versiones; con un Python anterior a 3.8, `procesar.py` remite al kit en vez de mandar a descargar
  Python. `LEEME.txt` ya no pide instalar Python. Motivo: en el equipo del cliente no se puede instalar nada y la
  consola no decía con qué Python corría.
- **D44: verificación previa y `comprobar` — cambio de comportamiento.** `procesar.py`, después de leer `config/` y
  antes de crear `salida/<fecha_hora>/`, comprueba (`motor/previa.py`): cada archivo de `SHA256SUMS.txt` fuera de
  `config/` existe y coincide («La copia de ConfigParser está incompleta o dañada (<ruta>)…»; sin la lista, «Integridad
  de la copia: no verificada» y sigue); `salida/` admite escribir, releer y borrar un archivo de prueba («No se puede
  escribir en <ruta> (<Tipo>)…»); y hay al menos máx(200 MB, 4 × `entrada/`) libres («Espacio libre insuficiente
  en <unidad>: hay X MB y se necesitan Y MB.»). Si algo falla: código 1 y nada procesado; si no, «Verificación
  previa: correcta (copia íntegra: N archivos; espacio libre: X MB)». Nuevos `comprobar.py`, `comprobar.cmd` y
  `comprobar.sh` (en la entrega y en `SHA256SUMS.txt`; los lanzadores son los de procesar con el argumento
  `comprobar`): la misma verificación y una corrida con la `config/` real sobre una captura sintética
  (`lab-sw-01`) en `salida/comprobacion_<fecha_hora>/entrada_sintetica/`, con el paquete en `resultado/`; sin
  leer `entrada/`. Termina con «LISTO: este equipo puede procesar.» y código 0, o con el error y su código.
  `LEEME.txt`: sección «Antes de procesar: comprobar». Motivo: en sitio no hay segunda oportunidad; una copia
  dañada, una carpeta sin escritura o un disco lleno se detectan antes de procesar y no a medias.
- **D45: salida cifrada en formato age, sin programa externo — cambio de comportamiento (reformula D31).** Si existe
  `config/age_destinatarios.txt` (llaves públicas X25519 `age1…`, una por línea; UTF-8 con o sin BOM; `#` y líneas
  vacías se ignoran; duplicadas cuentan una vez; de 1 a 20), la verificación previa corre una autoprueba del cifrado
  (un vector de cada primitiva y un caso de respuesta conocida) y valida las llaves: una línea mal formada, una llave
  post-cuántica (`age1pq1…`), una de las llaves de prueba públicas, un punto de orden bajo, un archivo sin llaves o
  más de 20 dan código 1 antes de procesar, con el número de línea y a lo sumo sus primeros 8 caracteres. La línea
  «Configuración:» lista el archivo. Tras una corrida con código 0 o 2, `export.zip` se cifra en formato age v1
  (`motor/cifrado.py`, Python puro, por trozos de 64 KiB) a `export.zip.age.tmp`, se vuelve a leer (MAC del
  encabezado, carga descifrada con la llave de archivo en memoria y SHA-256 igual al de `export.zip`) y solo entonces
  pasa a `export.zip.age`, con `export.zip.age.sha256`. Consola: «Cifrado: export.zip.age (N destinatarios)», su
  SHA-256 y «Lleve solo export.zip.age, export.zip.age.sha256 y export.zip.sha256. export/ y export.zip quedan en
  claro en este equipo para que el cliente los revise.»; con una sola llave, el aviso de que si se pierde su llave
  privada nadie podrá abrir la salida. Si el cifrado o su verificación fallan: se borran el `.tmp` y lo cifrado, «No
  se pudo cifrar la salida (<Tipo>); export.zip quedó en claro en <carpeta>. No lo lleve sin el acuerdo del cliente.»
  y **código 4** (nuevo). Una interrupción durante el cifrado borra lo mismo y da código 1. Con código 1 o 3 no hay
  paquete y no se cifra. `comprobar` también cifra su paquete sintético. Sin el archivo, la salida es la de antes y
  la consola agrega «Cifrado: no (no hay config/age_destinatarios.txt)». `local_only/` y la llave de seudónimos nunca
  se cifran; el determinismo se sigue midiendo sobre `export.zip`. La llave de archivo no se escribe ni se imprime.
  Nuevo `config/age_destinatarios.ejemplo.txt` (solo comentarios, sin llaves); el archivo real no se sube al
  repositorio ni va en la entrega. `LEEME.txt`: sección «Salida cifrada» y código 4. Motivo: la salida tiene que
  salir cifrada con llave pública; el diseño anterior (D31) llamaba a `age.exe`, que un equipo protegido bloquea;
  ahora el mismo formato sale del propio producto y lo abre `age` en la oficina.
  Sin el nombre exacto, otro `config/age_destinatarios*` (sin distinguir mayúsculas, salvo el ejemplo) da código 1.
  Corrección N2: también cualquier otro archivo de `config/` cuyo nombre contenga `destinatarios`
  (`age-destinatarios.txt`, `destinatarios.txt`, …).
  Una llave privada pegada (`AGE-SECRET-KEY-1…`) da código 1 con su propio motivo: borrarla del archivo y del equipo.
  Oficina (no va en la entrega): `tools/llaves.py` genera el par y `tools/descifrar.py` abre el `.age` y comprueba
  `export.zip.sha256`, sin age; procedimiento con dos destinatarios (cliente y consultor) en `docs/CIFRADO.md`.
  Corrección M2: el ejemplo de destinatarios y el error de archivo sin llaves piden una o dos (la del consultor
  responsable siempre; la del cliente si entregó la suya), y cada dueño genera su par en un equipo suyo, nunca en
  el equipo donde se procesa.
  Corrección N3: `tools/llaves.py generar <archivo>` se niega (código 1, sin crear nada) si `<archivo>` queda dentro
  de la carpeta de ConfigParser, y `.gitignore` excluye `*identidad*`, `*.age` y `*.age.tmp`.
- **D46: el código 3 dice qué archivos apartar y qué hacer — cambio de texto en consola.** La garantía no cambia: con
  una fuga se borra `export/`, no hay paquete y el código es 3. Después de las coincidencias (hasta 200), la consola y
  `local_only/run.log` agregan «Archivos de entrada implicados (N):» con sus nombres, calculados sobre **todas** las
  coincidencias. Una coincidencia se atribuye a un archivo de entrada solo por la línea de la fuente
  (`configs_sanitized/`, `raw_sanitized/`) o por el archivo de origen de una salida de manejador externo (`acp/`).
  Si todas se atribuyen: «Qué hacer: 1) mueva esos archivos fuera de entrada\ (todos); 2) vuelva a ejecutar: el
  paquete saldrá sin ellos; 3) recapture esos comandos con el filtro de secretos (LEEME.txt) y ejecute de nuevo.».
  Si alguna no (tablas, reportes, Excel, HTML, manifiesto, `local_only/`, o un archivo cuyo nombre contiene el
  valor): «Coincidencias sin archivo de entrada atribuible: N. No entregue nada y avise al equipo del proyecto con
  local_only\run.log.» y no hay «Qué hacer»; con el desbordamiento de candidatos, el mensaje de siempre y «No
  entregue nada y avise…». Nunca un valor. `LEEME.txt`: sección «Si la verificación encuentra un secreto (código
  3)». Motivo: en sitio, el código 3 dejaba al operador sin saber qué apartar.
- **D47: cierre de sitio — cambio de consola; `export/` no cambia.** (1) Mientras Netcap lee las entradas, si pasaron
  5 s desde la última línea (la primera cuenta desde el comienzo de la lectura): «Procesando archivo i de N»; una
  corrida corta no imprime nada. (2) Con paquete (códigos 0, 2 y 4), la consola termina con el bloque «CIERRE DE
  SITIO»: equipos procesados; «Comandos de solo lectura que faltan: M en K equipos (export/comandos_faltantes.txt)»
  y una línea «<equipo>: n» por equipo en orden (hasta 30; luego «… y N más»); «Verificaciones no evaluadas: N de
  T»; archivos omitidos o con error (hasta 30); y «Antes de irse: recapture lo que falte, cópielo en entrada\ y
  vuelva a ejecutar; cada corrida crea una carpeta nueva.». Con código 3 o 1 no hay bloque; `comprobar` tampoco lo
  muestra (captura sintética). (3) `config/equipos_esperados.txt` (opcional, por presencia; UTF-8 con o sin BOM; un
  nombre por línea; `#` y líneas vacías se ignoran; sin mayúsculas y sin dominio, como el `device_id` de Netcap): el
  bloque agrega «Equipos esperados sin captura (N): …» y «Equipos capturados que no estaban en la lista (N): …» (las
  políticas del PDF ACP no cuentan como equipos capturados). Se valida al leer `config/` (también en `comprobar`):
  ilegible, con bytes NUL o mal codificado → código 1 antes de procesar. No se pasa a Netcap ni entra a `export/`;
  la línea «Configuración:» lo lista. Ejemplo: `config/equipos_esperados.ejemplo.txt`. (4) `local_only/consola.txt`:
  todo lo que se imprimió (salida y error) desde la cabecera hasta el final, si la carpeta de la corrida existe
  (con cualquier código; con código 1 antes de crearla, no se escribe); la pantalla y la pausa no cambian. Solo conteos, id de equipo,
  nombres de archivo y textos fijos. `LEEME.txt`: sección «Antes de irse». Motivo: el operador no sabía qué faltaba
  antes de irse del sitio ni le quedaba guardado lo que vio.
- **D48: kit de campo — la entrega gana tres archivos; el producto no cambia.** La entrega agrega
  `COMANDOS_CAPTURA.txt` (de `COMMAND_CATALOG`: por plataforma y en el orden del catálogo, cada comando precedido de
  su para qué y, si depende de un protocolo, «si el equipo corre …»), `GUIA_CAMPO.txt` (`docs/GUIA_CAMPO.md`) y
  `CONSTANCIA_CIFRADO.txt` (copia exacta de `docs/CONSTANCIA_CIFRADO.txt`: plantilla de una hoja, sin nombres, para
  que el cliente y el consultor firmen qué llaves públicas van, si el cliente entregó la suya o declinó, el ensayo de
  llaves y el SHA-256 de `export.zip.age` de la última corrida); los tres entran a `SHA256SUMS.txt`.
  `tools/armar_kit.py --python <zip> [--python38 <zip>] [--destino] [--terceros]` arma
  `ConfigParser_kit_v<versión>.zip` = entrega + `python/` + `python38/` + `LICENCIAS/` + un único `SHA256SUMS.txt`
  de todo el kit; no descarga y rechaza un zip cuya huella no esté en `tools/terceros.json` (Python 3.15.2 y 3.8.10
  embebibles de python.org, PSF-2.0), de la otra carpeta, sin `python.exe` o `LICENSE.txt`, o con miembros de ruta
  absoluta, con unidad o con `..`; ante un error, código 1 y sin kit. `docs/CIFRADO.md`: de «dos destinatarios» a
  una o dos llaves (la del consultor responsable siempre; la del cliente si la acepta; con una sola, el aviso «un
  solo destinatario…» es lo esperado). Motivo: el kit del lunes se armaba a mano, sin lista de comandos ni guía, y
  la decisión del cliente sobre su llave no quedaba por escrito.
- **N1: textos de campo tras la auditoría final — solo texto; el comportamiento no cambia.**
  (1) `docs/GUIA_CAMPO.md` §3 y `LEEME.txt`: la carpeta va en un disco local que no se sincronice con la nube
  (`C:\cp\` o `%LOCALAPPDATA%\cp\`; no Escritorio, Documentos ni OneDrive, Google Drive, Dropbox o similar).
  (2) Guía §3 y `LEEME.txt`: la consola debe decir «Cifrado: export.zip.age (N destinatario…)»; con «Cifrado: no»
  falta `config\age_destinatarios.txt` o tiene otro nombre: detenerse, no llevarse nada y avisar al consultor.
  (3) Guía §2, `docs/CIFRADO.md` §2, el ejemplo de destinatarios y los motivos `MOTIVO_PQ` y `MOTIVO_ORDEN_BAJO`:
  `llaves.py generar <archivo>`, con la llave privada fuera de la carpeta de ConfigParser y de carpetas sincronizadas.
  (4) Ejemplo de destinatarios y `docs/CIFRADO.md` §3: cada comentario en su propia línea; al final de la línea de
  una llave, hace que se rechace.
  (5) Guía: sin «sin medir todavía» en «Límites»; códigos de §4 en lista, con cómo se reconoce cada uno en la
  consola. `LEEME.txt`: el código 1 no deja nada que llevarse; «Antes de enviar» pasa a «Antes de irse».

**Motores**
- Netcap 1.8.0 → 1.9.0 (detalle: `docs/netcap/CHANGELOG.md`): D39, D40, D41, D46, el avance de D47 y la fachada con
  el Python portátil (D42). Motor ACP sin cambios (1.2.0).

**Muestras y pruebas**
- Muestras: `export/` de `tests/netcap/samples` igual al de la 1.5.0 salvo la versión, las fechas y las huellas
  del programa; `expected_results.json` solo cambia la versión. Suite: 600 pruebas (en Linux se omiten 5: cuatro solo de
  Windows y la de LibreOffice); selftest 608/608.
- **D39, D40, D41 y D46: pruebas.** `tests/netcap/test_nombres.py` (carpetas profundas, 120 sin cambio y 121
  acotado, mismo nombre en dos corridas, orígenes distintos, nombres reservados de Windows, equipo de 200
  caracteres, mismas muestras), `tests/test_escritura.py` (falla derivada, también de la ACP; común, disco lleno y 21
  derivadas: fatales), `tests/test_robustez.py` (33 entradas dañadas o raras y un control, en una corrida) y
  `tests/test_codigo3.py` (archivos implicados, más de 200 coincidencias, desbordamiento, atribución por salida).
- **D42: guion de comprobación y flujo de CI.** `tools/ci_local.py` es el único guion de comprobación: suite,
  selftest, entrega armada dos veces con zips idénticos y `procesar.py` corrido desde la entrega extraída en una
  ruta con espacios y acentos (código 0 o 2, `export.zip` con su `.sha256`); resumen «paso: OK/FALLA» y código 0
  solo si todo pasa. `.github/workflows/ci.yml` lo corre en `push` y `pull_request` (Ubuntu y Windows × Python 3.8
  y 3.x; solo lectura, sin secretos ni artefactos). Pruebas en `tests/test_ci.py`; `tests/test_entrega.py`
  comprueba que la entrega no lleva `.github/` ni `tools/`. Motivo: hasta la 1.5.0 la suite, el selftest y el
  armado se corrían a mano y nada probaba la entrega extraída. El producto y la entrega no cambian.
- **D43: pruebas de los lanzadores.** `tests/test_lanzadores.py`: criterios (a) a (g); las que ejecutan
  `procesar.cmd` corren solo en Windows y las de `procesar.sh` solo en POSIX (el CI corre ambas). `.gitattributes`
  fija CRLF en `*.cmd` y LF en `*.sh` aunque `core.autocrlf` esté activo. `tools/armar_entrega.py` marca cada
  entrada del zip como de sistema Unix para que `unzip` respete el 755 aunque se arme en Windows (en Linux el zip
  solo cambia por los dos lanzadores).
- **D44: pruebas de la verificación previa.** `tests/test_previa.py`: criterios (a) a (i) sobre la entrega armada y
  extraída en una ruta con espacios, ñ, `&` y paréntesis; disco y escritura simulados parcheando `motor.previa`.
  `tools/ci_local.py` gana el paso `comprobar` (comprobar.py en la entrega extraída: código 0, «LISTO», paquete y
  `entrada/` vacía).
- **D45: pruebas del cifrado.** `tests/test_cifrado_primitivas.py`: vectores de los RFC 7748, 5869 y 8439 y de
  BIP-173; ChaCha20 por carriles contra una implementación simple. `tests/test_cifrado.py` y
  `tests/test_cifrado_salida.py` (las corridas): criterios (a) a (k) — los cuatro casos de respuesta conocida byte a
  byte, ida y vuelta con un descifrador que vive en la prueba (que también abre un archivo cifrado por age 1.4.0
  real), cada regla de `age_destinatarios.txt`, códigos 2, 3 y 4 (fallas simuladas), y con `CONFIGPARSER_AGE`
  apuntando a un `age` real, descifrado con él (si no, se omite). `tools/ci_local.py` gana el paso `cifrado` (corrida
  de la entrega con un destinatario generado en el momento: `export.zip.age` existe, empieza con
  `age-encryption.org/v1` y coincide con su `.sha256`).
- **D47: pruebas del cierre de sitio.** `tests/test_cierre.py`: criterios (a) a (g) — conteos del bloque contra
  `comandos_faltantes.txt`, `devices.csv` y `checks_coverage.csv`; tope de 30; lista de esperados con y sin dominio,
  BOM y comentarios; `export/` idéntico con y sin la lista; `consola.txt` igual a lo impreso y sin el secreto
  redactado (códigos 0, 1, 2, 3 y 4, y `comprobar`); avance con el reloj simulado (`motor.netcap.corrida._now`);
  lista latin-1, UTF-16, con NUL o carpeta → código 1. En `tests/test_cifrado_salida.py`, dos pruebas que pedían
  «Cifrado: no» como última línea lo buscan antes del bloque de cierre.
- **D48: pruebas del kit y flujo de CI.** `tests/test_kit.py`: criterios (a) a (e) con zips falsos pequeños y un
  `terceros.json` temporal — estructura y `SHA256SUMS.txt` completos, `comprobar.py` da «LISTO» en el kit extraído
  en una ruta con espacios y acentos; dos armados idénticos; huella desconocida, zip de la otra carpeta y miembros
  con ruta absoluta, con unidad o con `..` → código 1 sin kit; cada comando del catálogo en su plataforma y en
  orden; sin `tests/`, `tools/`, `docs/` ni destinatarios — y la constancia de la entrega real (idéntica a `docs/`,
  en `SHA256SUMS.txt`, 60 líneas o menos de 80 columnas o menos). `.github/workflows/ci.yml`: trabajo `kit` en
  `windows-latest` (descarga los dos zip, arma el kit, lo extrae en `C:\kit prueba ñá\` y corre `comprobar.cmd`,
  código 0, y `procesar.cmd` con las muestras, 0 o 2) y, en las celdas de Linux, age 1.4.0 verificado por SHA-256
  en `CONFIGPARSER_AGE` (las pruebas cruzadas con age real ya no se omiten en CI). `tests/test_ci.py` cuenta cinco
  pasos `run:`. Tras la auditoría (AUD-13), el trabajo `kit` pone en `config\age_destinatarios.txt` la llave pública
  de una identidad de prueba creada con `tools/llaves.py generar` en `RUNNER_TEMP`, exige «Cifrado: export.zip.age»
  en `comprobar.cmd` y un único `salida\*\export.zip.age` que `tools/descifrar.py` abre idéntico al `export.zip`, y
  lo repite con `python38\` (`CONFIGPARSER_PYTHON`); `tests/test_ci.py` lo pide, con acciones fijadas por SHA y
  `persist-credentials: false`.
- **M2: pruebas.** `tests/test_cifrado.py::test_ejemplo_sin_llaves` pide «una o dos» y «consultor responsable»
  (ya no «ponga dos»), también en `ERROR_VACIO`. `tests/test_entrega.py`: un argumento que empieza con «-» (`--help`)
  da el uso en stderr y código 2 sin escribir nada; antes `tools/armar_entrega.py` lo tomaba como carpeta.
- **N1: pruebas.** `tests/test_cifrado.py::test_textos_de_campo_n1`: la guía y `LEEME.txt` mencionan `OneDrive` y
  `Cifrado: no`; `MOTIVO_PQ` y `MOTIVO_ORDEN_BAJO` contienen `generar <`.

**Pospuesto** (no entra en la 1.6.0)
- Llave post-cuántica de age (`age1pq1…`): se rechaza con código 1.
- Python portátil para Linux: en Linux se usa el `python3` del sistema (3.8 o posterior).
- Windows de 32 bits: el kit trae solo los Python embebibles de 64 bits.
- R-06 a R-12 (decisiones D32 a D38) y los parsers nuevos: pasan a la 1.7.0. Lo pospuesto en la 1.5.0 sigue
  pendiente.

## 1.5.0 (2026-12-04)

Configuración filtrada, referencia de hora de la captura, CSV ajenos, LSDB de OSPF y comandos abreviados (diseño:
`docs/ARQUITECTURA.md` §17). Dos cambios de comportamiento, marcados abajo (D27 y D28). Con una entrada que no
ejercita ningún cambio, las tablas solo ganan las columnas nuevas (vacías).

**Para el cliente**
- **D26: configuración filtrada.** Una configuración capturada con un filtro que solo excluye líneas (por
  ejemplo, el filtro de secretos recomendado `show running-config | exclude password|…`) ya no se trata como
  parcial: las verificaciones cuyas líneas no quita el filtro se evalúan; las demás quedan «no evaluadas» con el
  motivo «línea excluida por el filtro de la captura», y `comandos_faltantes.txt` pide el comando operativo que las
  resuelve si existe (`show ntp associations`). Un filtro `include`, `section` o `begin` deja la configuración
  parcial, como antes.
- **D27: referencia de hora — cambio de comportamiento.** El desfase del reloj (MG-11, `clock_offset_s`)
  nunca se mide contra la hora de la corrida, sino contra una referencia con zona explícita de la captura, en este
  orden: la anotación tras `show clock`, un sello ISO 8601 en el prefijo de su línea, en el encabezado del archivo o
  en su nombre con la hora UTC (`<equipo>_<AAAAMMDDTHHMM[SS]Z>.<ext>`). Sin referencia, el desfase queda vacío y
  MG-11 no evaluada con el motivo «sin referencia de hora con zona explícita en la captura»; la marca `*`/`.` de
  `show clock` se sigue reportando (MG-11 «si»). La hora del equipo usa su `clock timezone`/`clock summer-time`. El
  hallazgo de desfase pasa a `inferido`. Consecuencias: el desfase ya no exige procesar poco después de capturar, y
  dos corridas sobre la misma entrada dan las mismas tablas, también en `clock_offset_s`.
- **D28: CSV no reconocido — cambio de comportamiento.** Un `.csv` que no es de eventos de conexión del FMC
  se omite sin procesarlo como texto, con un mensaje fijo que no cita ni cuenta su contenido; nada del archivo
  llega al paquete y la corrida termina con código 2. Una captura con prompts guardada como `.csv` ya no se procesa:
  guárdela como `.txt`.
- **D29: LSDB de OSPF.** Si varios equipos reportan la misma LSDB, lo derivado cuenta cada LSA una vez
  (`ospf_routers`, aristas y DOT); un LSA refrescado entre dos capturas cuenta una vez. Aristas `via = lsdb` al
  final de `topology_edges` (el diagrama de topología no las usa) y un `diagrams/ospf_area_<área>.dot` por área;
  `ospf_graph.dot` no cambia. Se corrigieron métricas, banderas ABR/ASBR y el área de la LSA de red de NX-OS.
- **D30: comandos abreviados.** Una sola regla en todo el registro: `sh ip int b`, `sh vlan b`, `sh span`,
  `sh int des`, `sh int trans` y la LSDB abreviada (`sh ip os data ro`) ya tienen parser, y `sh vl b` va a
  `show vlan brief` (antes al de VLT). Un comando abreviado da las mismas tablas que el completo; en las salidas se
  conserva el texto tecleado. El verbo pide al menos dos letras, como en los equipos: `sh ver` tiene parser y
  `s ver` no.

**Columnas nuevas** (al final de cada tabla, con su entrada en el diccionario del libro)
- `devices`: `config_filter` (patrones del filtro de exclusión, separados por `;`) y `clock_ref` (`archivo:línea`
  de la referencia de hora, o el nombre del archivo).
- `ospf_lsdb_router`: `process`, `age`, `seq`. `ospf_lsdb_external`: `tag_decoded` («BGP AS n»), `seq`.

**Motores**
- Netcap 1.7.0 → 1.8.0 (detalle: `docs/netcap/CHANGELOG.md`). Motor ACP sin cambios (1.2.0).

**Muestras y pruebas**
- Muestras: `devices.csv` gana las dos columnas; lab-asa-01, lab-core-01, lab-pf-01 y lab-wan-r1 (sin referencia de
  hora) pierden el desfase contra la hora de la corrida (MG-11 no evaluada, salvo lab-core-01, que con la marca `*`
  queda «si»); lab-sw-30 y lab-fw-31 ganan `clock_ref` y su desfase pasa a
  `inferido`; `topology_edges` gana las aristas `lsdb` y aparece un `ospf_area_*.dot`. `expected_results.json` solo
  cambia la versión; el fixture `p6_funcionalidad` espera el desfase vacío.
- Pruebas nuevas: `tests/netcap/test_v150.py` (D26, D27, D28), `tests/netcap/test_lsdb_ospf.py` (D29),
  `tests/netcap/test_abreviaturas.py` (D30); la prueba de que las demás tablas no cambian
  (`test_inventario_ip.py`) ya no exceptúa `clock_offset_s`. Suite: 403 pruebas (1 omitida); selftest 608/608.

**Pospuesto** (1.6.0 o cuando haya salida real)
- Manejador del export «Network Devices» de ISE.
- Parsers nuevos de NX-OS, Dell OS9/OS10, HiOS, WLC e ISE, hasta tener salida real.
- Dominio por VRF y dominio de terceros.
- Túnel sin cifrar entre dominios.
- Acceso remoto directo a OT.
- NTP y syslog operativos.
- Último cambio de configuración.
- Verificaciones de SPAN (el parser y la tabla ya existen).
- Fabricante por OUI.

## 1.4.0 (2026-12-03)

Netcap por módulos, sin cambios de comportamiento (arquitectura: `docs/ARQUITECTURA.md` §16): con las mismas
entradas, las tablas, los reportes, los hallazgos y el código de salida son los de la 1.3.0. Cambian solo la
versión, la huella del programa, la lista de archivos del manifiesto y, como en toda corrida, las fechas.

**Para el cliente**
- Se usa igual (`python procesar.py`). El zip trae la carpeta `motor/netcap/` con el código de Netcap; se
  descomprime completo, como siempre.

**Motores**
- Netcap 1.6.0 → 1.7.0 (ver `docs/netcap/CHANGELOG.md`). Motor ACP sin cambios (1.2.0). El código de Netcap vive en
  el paquete `motor/netcap/` (51 módulos ordenados por capas) y `motor/netcap_parser.py` es la fachada que lo carga y
  reexporta: `from motor import netcap_parser`, `import netcap_parser` y la línea de comandos siguen igual.
- `script_sha256` del manifiesto (y la fila «SHA-256 del script» del libro) pasa a ser la huella de la fachada y de
  todos los módulos del paquete, y `product_files_sha256` los lista (64 archivos: `procesar.py`, los 6 de `motor/`
  y los 57 de `motor/netcap/`).

**Pruebas**
- `tests/netcap/test_estructura.py` (nuevo): la fachada carga los mismos módulos, en el mismo orden y con el alias
  `_m_<módulo>`, en sus dos ramas; cada módulo importa solo módulos anteriores en el orden de capas; ninguna prueba
  parchea la fachada; las dos formas de carga exportan los mismos nombres.
- En las pruebas se parchea el módulo de `motor/netcap/` que usa el nombre
  (`mock.patch('motor.netcap.tablas.inventario_ip_rows', ...)`), no la fachada: un parche sobre la fachada no surte
  efecto.
- La prueba estática revisa la fachada y cada archivo de `motor/netcap/`. Suite: 356 pruebas (1 omitida); selftest
  608/608 (solo cambia la versión esperada).

## 1.3.0 (2026-12-03)

`show tech-support` de Cisco y diagnóstico de archivos omitidos (diseño: `docs/ARQUITECTURA.md` §15, D22–D25).

**Para el cliente**
- Se puede entregar la salida completa de `show tech-support` de un switch o router Cisco, un archivo por equipo, tal
  como sale (también en Word o RTF, en subcarpetas y sin extensión). Cada sección (`show version`,
  `show running-config`, `show interfaces`, `show vlan`, `show cdp neighbors detail`, `show mac address-table`…) se
  procesa como un comando del mismo equipo con los parsers que ya existían.
- Se acepta la captura que empieza con `sh tech` sin el prompt del equipo (lo más común al copiar la salida): el
  nombre del equipo sale de `show version`, del `hostname` de la configuración o del prompt final.
- Las secciones sin parser (`show buffers`, `show stacks`, `show platform …`, `show logging`…) quedan en
  `commands.csv` con el estado nuevo `tech_section`: no son advertencias ni cambian el código de salida. Su salida no
  se copia a `raw_sanitized/` (puede traer volcados de memoria o comandos registrados con secretos), salvo una lista
  corta de comandos inofensivos.
- La consola dice por qué se omitió cada archivo (texto fijo, nunca su contenido) y dónde está el detalle
  (`export/tables/files.csv`). `LEEME.txt` documenta `show tech-support` y qué hacer si un archivo sale omitido.

**Motores**
- Netcap 1.5.0 → 1.6.0 (ver `docs/netcap/CHANGELOG.md`). Motor ACP sin cambios (1.2.0). Las 48 tablas y
  `raw_sanitized/` de las muestras son idénticos a los de la 1.2.0.

**Pruebas**
- `tests/netcap/test_show_tech.py` con fixtures sintéticos en `tests/netcap/fixtures_v130/` (IOS 12.2 en stack sin
  prompt, IOS-XE 16.12 con prompt, `SH TECH` sin prompt final y dos negativos) y un show tech de ~70,000 líneas;
  pruebas del orquestador con las capturas en subcarpetas y sin extensión.

## 1.2.0 (2026-12-03)

IP reales por defecto e inventario de IP (diseño: `docs/ARQUITECTURA.md` §14; D20 reemplaza a D5).

**Para el cliente**
- `seudonimizar` pasa a `no` por defecto: el paquete lleva las direcciones IP reales. La consola lo dice
  (`seudonimización: no (el paquete lleva las direcciones IP reales)`) y `00_LEEME_REVISION.md` y la portada de
  `reporte.html` llevan un aviso para el revisor. Con `seudonimizar = si` en `config/opciones.ini` todo funciona como
  en la 1.1.0 (llave persistente `salida/llave_seudonimos.txt`). Sin seudonimización la llave no se crea ni se toca.
- Inventario de IP: `tables/inventario_ip.csv` y la hoja "Inventario IP" del Excel reúnen cada IPv4 de las demás
  tablas con su equipo, rol (interfaz, secundaria, standby, vip, red conectada, gestión, ARP, vecino, next-hop, red
  enrutada, VPN, NTP, servicio de gestión, NAT, objeto, objeto de la ACP, flujo), interfaz, VRF, MAC, red conectada y
  dominio. `resumen.md`, `reporte.html`, la guía de revisión y la consola dicen
  `Inventario de IP: N hosts y M redes únicos (K filas)`.

**Motores**
- Netcap 1.4.0 → 1.5.0: tabla `inventario_ip` (solo lee las tablas ya construidas; las otras 47 no cambian) y aviso
  de IP reales o seudonimizadas. Motor ACP sin cambios (1.2.0).

**Pruebas**
- `tests/test_inventario_ip.py` (muestras, captura IOS sintética, fixture v2) y pruebas nuevas del orquestador
  (aviso, llave previa intacta, ninguna IP real con `seudonimizar = si`, incluido el interior de los `.xlsx`). Las
  pruebas que verifican la seudonimización la activan en `config/opciones.ini`.

## 1.1.0 (2026-12-03)

Fase 2: la Access Control Policy del FMC dentro de las verificaciones (diseño: `docs/ARQUITECTURA.md` §13; reemplaza
la decisión D4).

**Para el cliente**
- Las reglas del PDF "Access Control Policy Report" se revisan con las mismas verificaciones de firewall que
  `show access-control-config` del FTD: FW-01, FW-03, FW-04, FW-05, FW-06, FW-09 y FW-10. Cada política aparece como
  un equipo virtual `acp-<política>` (plataforma `cisco_fmc_acp`) y la evidencia cita `archivo.pdf:p.N` (página).
- Con el CSV de eventos de conexión del FMC: FL-03 reconoce las reglas any-any del PDF en los equipos destino y la
  verificación nueva **FL-05** señala las reglas con registro activo sin conexiones en los eventos exportados
  (catálogo de 44 verificaciones).
- Varias versiones de la misma política: solo se evalúa la más reciente (las demás: "reemplazada por <archivo>").
  Si la CLI del FTD destino trae la misma política, gana la CLI. Un PDF con validación ERROR no se evalúa.
- Reglas con "(disable)" en el nombre: el PDF no indica si la regla está habilitada; se evalúan con severidad
  informativa y la nota "regla marcada como deshabilitada en su nombre", y no participan en el sombreado.
- `files.csv`, el resumen, el informe HTML, la guía de revisión y la consola dicen qué pasó con cada política.

**Motores**
- Nuevo `motor/acp_politica.py`: conversión pura del reporte analizado a la política normalizada (expansión de
  grupos con tope 8 y detección de ciclos, rangos a CIDR exactos; FQDN, geolocalización, negados, IPv6 y objetos
  desconocidos quedan sin resolver y nunca son "any" por sí solos; un campo con el literal `any` es any aunque
  además traiga algo sin resolver). Los valores de un objeto simple son siempre literales, así que un host o un
  rango nombrado como su propio valor se resuelve y no se toma por ciclo.
- Netcap 1.3.0 → 1.4.0: equipos virtuales, vistas de reglas desde el PDF, compuertas de FW-03/05/06/09 para
  `cisco_fmc_acp`, FL-05, D14/D16 en un solo lugar (`CheckEngine.add`), glosario. Sin PDF, las tablas de las muestras
  son las de la 1.3.0 (salvo `clock_offset_s`) y el selftest sigue en 608/608.
- Netcap 1.4.0 corrige además un defecto heredado de la redacción: un secreto reusado en un texto libre y seguido
  de `.`, `-` o `_` (`clave Zq9vLx7Kp3. reusada`) quedaba visible en las salidas y el autochequeo daba OK. Ahora un
  valor con forma de secreto cuenta si no lo rodean alfanuméricos ASCII, y con 8 caracteres o más, en cualquier
  aparición (detalle en `docs/netcap/CHANGELOG.md`).
- Manejador ACP: `politicas(carga)`. Motor ACP sin cambios (1.2.0).

**Pruebas**
- Fixture sintético v2 (htmldoc): dos versiones de una política, una segunda política con acción por defecto
  permisiva, la política del FTD de muestra (la CLI gana) y un CSV de eventos; `tests/acp/test_fase2.py` con los
  resultados esperados por verificación y `tests/acp/test_acp_politica.py` con la conversión.

## 1.0.0 (2026-12-03)

Primera versión del producto unificado (diseño: `docs/ARQUITECTURA.md`).

**Para el cliente**
- Un solo punto de entrada sin banderas: `python procesar.py` (o doble clic). Entradas en `entrada/`, resultado en
  `salida/<AAAAMMDD_HHMMSS>/` (una carpeta nueva por corrida).
- Paquete único: los PDF "Access Control Policy Report" del FMC se convierten en la misma corrida y su Excel va en
  `export/acp/`, cubierto por la seudonimización, el autochequeo de secretos, el manifiesto y `export.zip`. Un
  "NAT Policy Report" queda como `skipped_unsupported`; un ACP con validación ERROR termina con código 2.
- Seudonimización de IPv4 activa por defecto, con el mismo seudónimo para la misma IP en todo el paquete (capturas y
  ACP, incluidos rangos y CIDR) y entre corridas gracias a `salida/llave_seudonimos.txt`, que nunca va en el paquete.
- Ajustes opcionales en `config/` (`opciones.ini`, mapas de zonas y redes, ciclo de vida, logo), detectados por
  nombre exacto; un `opciones.ini` inválido detiene la corrida con un mensaje claro.
- Pausa "Presione Enter para cerrar..." solo con consola interactiva.

**Motores**
- Netcap 1.2.5 → 1.3.0: punto de extensión por extensión de archivo (`Options.external_handlers`), salidas
  externas en `export/<kind>/` antes del autochequeo, manifiesto con datos del producto (`manifest_extra`),
  `options_from_args()` y `run_guarded()`: una interrupción (Ctrl+C) también ejecuta la limpieza de emergencia. Sin
  manejadores, el comportamiento y las tablas de las muestras son los de la 1.2.5.
- ACP (`fmc_acp_pdf_a_excel.py` 1.1.0 → `motor/fmc_acp.py` 1.2.0): `transformar` en `XlsxBook`, `to_bytes()` y
  `build_workbook_bytes()`. Sin `transformar`, el libro es idéntico al de la 1.1.0.

**Repositorio y entrega**
- Estructura `motor/`, `tests/`, `docs/`, `config/`, `tools/`; documentación heredada sin datos de clientes ni de
  reportes reales. Las huellas SHA-256 publicadas de las versiones anteriores dejan de ser vigentes: cada entrega
  trae su `SHA256SUMS.txt`.
- Fixture ACP sintético generado con htmldoc (`tests/acp/fixture/`), con validación CORRECTO.
- `tools/armar_entrega.py`: `dist/ConfigParser_v1.0.0.zip` reproducible y `SHA256SUMS.txt`.

**Correcciones de la auditoría (antes de la entrega)**
- Seguridad: con la seudonimización (activa por defecto), un secreto que contenía una IPv4 quedaba visible en parte
  en los Excel (el de Netcap y el de la ACP), porque se seudonimizaba antes de redactar. Ahora se redacta primero en
  todas las salidas y el autochequeo busca además la forma seudonimizada de cada secreto (si aparece: código 3, sin
  paquete). Defecto heredado de Netcap 1.2.x con `--pseudonymize`; ver `docs/netcap/CHANGELOG.md`.
- Un PDF que no es un "Access Control Policy Report" (otro reporte del FMC o cualquier otro PDF) queda
  `skipped_unsupported` (código 2) con un mensaje fijo que no cita nada del PDF, y nada de su contenido entra al
  paquete. Antes, un PDF ajeno se procesaba como ACP con código 0.
- La hoja Resumen y `docProps/app.xml` del Excel de la ACP dicen `ConfigParser 1.0.0 (motor ACP 1.2.0)` en lugar
  del nombre del script anterior.

**Limitaciones conocidas** (detalle en `README.md`): truncado ACP medido antes de seudonimizar y redactar (la celda
muestra la marca de truncado); PDF sin tope de descompresión (zip bomb); Ctrl+C después de escrito el paquete sale
con 1; `clock_offset_s` de `devices.csv` depende de la hora de corrida.
