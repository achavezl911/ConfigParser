# ConfigParser: guía de campo (1.6.0)

Para quien corre ConfigParser en el equipo del cliente. Regla de oro: **las capturas no salen del sitio y no hay
segunda visita**; todo se comprueba antes de irse. Esta guía va en la entrega como `GUIA_CAMPO.txt`.

## 1. Preguntas al cliente (una semana antes)

1. ¿Qué equipo nos prestan? Pedimos Windows 10/11 de 64 bits. También sirve Linux con `python3` 3.8 o posterior
   (que nos digan qué responde `python3 --version`). Windows 7, 8.1 o Server anterior a 2016: avisar, va «a mejor
   esfuerzo» (usa `python38\`).
2. ¿Podemos copiar una carpeta de unos 40 MB a su disco local y ejecutar ahí `python.exe` (firmado por la Python
   Software Foundation)? Les enviamos las huellas del kit (`SHA256SUMS.txt`) por si usan lista blanca.
3. ¿Hay 2 GB libres y una carpeta donde un usuario normal pueda escribir?
4. ¿Cómo sale la información: nuestra memoria USB, la suya, su canal de transferencia?
5. ¿Qué equipos de red entran al alcance? (lista de nombres, para `config\equipos_esperados.txt`).

## 2. En la oficina (antes de salir)

1. Llaves: la del **consultor responsable**, siempre, y la del **cliente** si la acepta. Al cliente se le informa
   y se le ofrece generar su propio par; si lo hace, entrega solo la llave pública (confirmada por un segundo medio,
   por ejemplo sus últimos caracteres por teléfono). Cada dueño genera el suyo en un equipo suyo; cada privada la
   guarda su dueño y nunca va al equipo donde se procesa. La llave privada: créela fuera de la carpeta de
   ConfigParser y de cualquier carpeta sincronizada; al terminar el proyecto, guárdela en el gestor de secretos.
   Por ejemplo, desde la carpeta del repositorio:
   - Windows (Símbolo del sistema): `mkdir "%USERPROFILE%\llaves_configparser"` y después
     `python tools\llaves.py generar "%USERPROFILE%\llaves_configparser\<nombre>_configparser.txt"`.
   - Linux o macOS: `mkdir -p ~/llaves_configparser` y después
     `python3 tools/llaves.py generar ~/llaves_configparser/<nombre>_configparser.txt`.
   - Con age, la misma ruta: `age-keygen -pq=false -o <ruta>`.

   Lo que el cliente decida queda en la constancia (punto 5). Detalle: `docs/CIFRADO.md`.
2. Armar el kit: `python tools/armar_kit.py --python <zip> --python38 <zip>`, con los zip de Python embebible de
   las URL oficiales de `tools/terceros.json` (rechaza cualquier otro). Deja `dist/ConfigParser_kit_v<versión>.zip`
   y su `.sha256`.
3. Extraer el kit y poner en su `config\`: `age_destinatarios.txt` (la llave pública del consultor y, si la hay, la
   del cliente), `equipos_esperados.txt` y, si los hay, `zones_map.csv`, `networks_map.csv`, `ciclo.csv`,
   `logo.png` y los ajustes de `opciones.ini`. Copiar la carpeta a la memoria USB.
4. **Ensayo de llaves:** en el kit ya preparado, `comprobar.cmd`; debe terminar en «LISTO: este equipo puede
   procesar.» y dejar `salida\comprobacion_<fecha_hora>\resultado\export.zip.age`. Cada dueño lo descifra con su
   llave privada (`python tools/descifrar.py <identidad> export.zip.age` o `age -d`). Si la del consultor no abre,
   no se sale; si la del cliente no abre, se corrige su llave pública y se repite. Borrar esa carpeta de `salida\`.
5. Llevar impresos (están en la carpeta del kit): `GUIA_CAMPO.txt`, `COMANDOS_CAPTURA.txt`, `SHA256SUMS.txt` y la
   **constancia de cifrado** (`CONSTANCIA_CIFRADO.txt`): qué llaves públicas van (sus últimos 8 caracteres), si el
   cliente entregó la suya o declinó, resultado del ensayo y, al final de la visita, el SHA-256 de
   `export.zip.age`; la firman el cliente y el consultor.

## 3. En sitio

1. Copiar la carpeta del kit a un **disco local que no se sincronice con la nube** (no trabajar desde la USB), por
   ejemplo `C:\cp\`; si no se puede crear, `%LOCALAPPDATA%\cp\`. No en Escritorio, Documentos ni otra carpeta de
   OneDrive, Google Drive, Dropbox o similar: mientras se procesa, la sincronización subiría a la nube las capturas
   y el `export.zip` en claro.
2. `comprobar.cmd` (Linux: `sh comprobar.sh`). Debe terminar en «LISTO: este equipo puede procesar.». Si no, ver §4
   **antes de capturar nada**. Antes de «LISTO» debe estar la línea del cifrado activo: «Cifrado: export.zip.age (1
   destinatario)» o «Cifrado: export.zip.age (2 destinatarios)». Si en cambio dice «Cifrado: no (no hay
   config/age_destinatarios.txt)»: falta `config\age_destinatarios.txt` o tiene otro nombre. **Deténgase:** no
   procese y no se lleve nada; avise al consultor responsable.
3. Capturar según `COMANDOS_CAPTURA.txt`: un archivo de texto por equipo, con el prompt en cada comando, `show
   clock` al inicio y la configuración con el filtro de secretos tal como está en la lista. Los marcados «si el
   equipo corre …» solo si el equipo tiene esa función. Guardar en `entrada\` (un `.zip` se omite: descomprimir
   antes).
4. `procesar.cmd` (Linux: `sh procesar.sh`). Leer el bloque «CIERRE DE SITIO» del final: «Comandos de solo lectura
   que faltan» (`export\comandos_faltantes.txt`), «Equipos esperados sin captura», «Archivos omitidos o con error».
   Antes del bloque debe estar «Cifrado: export.zip.age (1 destinatario)» o «(2 destinatarios)». Si dice «Cifrado:
   no (no hay config/age_destinatarios.txt)»: falta `config\age_destinatarios.txt` o tiene otro nombre.
   **Deténgase:** no procese más y no se lleve nada; avise al consultor responsable.
5. Recapturar lo que falte, copiarlo en `entrada\` junto a lo anterior y volver a ejecutar. Repetir hasta que solo
   falte lo que el equipo no soporta. Cada corrida crea su carpeta en `salida\`.
6. Anotar con el cliente en la constancia la carpeta `salida\<fecha_hora>` de la **última** corrida y su línea
   «SHA-256 (export.zip.age): …» (64 caracteres), y firmarla los dos.

Con una sola llave, después de «Lleve solo…», la consola dice «Aviso: un solo destinatario: si se pierde su llave
privada nadie podrá abrir la salida.»: es lo esperado si el cliente declinó.

## 4. Qué hacer con cada código

La consola no imprime el número del código: cada uno se reconoce por sus líneas.

- **Código 0: todo procesado.** Termina con el bloque «CIERRE DE SITIO», con «Archivos omitidos o con error: 0», y
  antes dice «Cifrado: export.zip.age (…)». Qué hacer: revisar el cierre de sitio.

- **Código 2: terminó con advertencias** (archivos omitidos, comandos sin procesar). También termina con «CIERRE DE
  SITIO» y «Cifrado: export.zip.age (…)», pero «Archivos omitidos o con error: N» es distinto de 0, o la línea
  «Comandos: …» del resumen cuenta `unparsed`, `truncated` o `error_parser` (otras advertencias quedan en
  `local_only\run.log`, en líneas «ADVERTENCIA: …»). Hay paquete y va cifrado. Qué hacer: leer el motivo de cada
  archivo; recapturar; volver a ejecutar.

- **Código 1: no procesó** (copia dañada, sin permiso de escritura, sin espacio, configuración inválida, `entrada\`
  vacía o interrupción). Hay una línea «ERROR: …» (o «ERROR interno: …») o una que empieza por «Interrumpido», y no
  termina con «CIERRE DE SITIO». Con código 1 no se lleva nada, aunque haya archivos en `salida\`. Qué hacer: el
  mensaje dice cuál fue. «La copia de ConfigParser está incompleta o dañada»: volver a copiar el kit. Permiso o
  espacio: mover la carpeta a otro disco local que no se sincronice (§3, paso 1). Si dice «ERROR interno»: anotar el
  texto completo, apartar el último archivo agregado y volver a ejecutar.

- **Código 3: encontró un secreto en la salida; no hay paquete.** La consola dice «Verificación de secretos:
  FALLÓ; se borró export/ y no hay paquete (código 3).». Qué hacer: seguir «Qué hacer» de la consola: mover fuera
  de `entrada\` **todos** los archivos que lista; volver a ejecutar; recapturar esos comandos con el filtro de
  secretos y ejecutar otra vez. Si dice «No entregue nada y avise al equipo del proyecto con
  local_only\run.log.»: eso.

- **Código 4: el paquete se generó pero no se pudo cifrar.** La consola dice «ERROR: No se pudo cifrar la salida
  (…); export.zip quedó en claro en …. No lo lleve sin el acuerdo del cliente.» y después sigue el bloque «CIERRE DE
  SITIO». Qué hacer: volver a ejecutar. Si persiste: `export.zip` se queda en el equipo del cliente; no se lleva en
  claro sin su acuerdo por escrito. Alternativas, en este orden: que el cliente lo proteja con su herramienta
  aprobada, o que lo envíe por su canal seguro.

Si `procesar.cmd` no arranca o dice «No se encontro Python 3.8 o posterior»: probar `python\python.exe procesar.py`
desde una consola; si la protección del equipo bloquea `python.exe`, pedir al cliente que lo autorice por su huella
(`SHA256SUMS.txt`) o que indique un Python suyo (`set CONFIGPARSER_PYTHON=C:\ruta\python.exe`).

## 5. Qué se lleva y qué no

- **Se lleva:** `export.zip.age`, `export.zip.age.sha256` y `export.zip.sha256` de la última corrida, y la
  constancia firmada.
- **Se queda en el equipo del cliente:** `export\` y `export.zip` (en claro, para su revisión), `local_only\`,
  `salida\llave_seudonimos.txt`, `entrada\`. Qué hacer con ello lo decide el cliente.
- Nunca se llevan capturas, ni `local_only\`, ni un `export.zip` sin cifrar.

## 6. Al volver

1. Comprobar la huella de `export.zip.age` contra la anotada en la constancia.
2. `python tools/descifrar.py <identidad> export.zip.age` (comprueba sola `export.zip.sha256`).
3. Guardar otra vez la llave privada; borrar cualquier copia en claro.

## Límites (medidos el 2026-12-05 y el 2026-12-06)

- 46 archivos de captura: 26 a 47 s según la versión de Python. Cifrado: unos 18 MB por segundo.
- Memoria: con esos 46 archivos (31 MB), el pico fue de 157 MB con `python\` y de 173 MB con `python38\`; cuente
  con 200 MB libres.
- Rutas de entrada muy profundas y nombres largos: soportados.
