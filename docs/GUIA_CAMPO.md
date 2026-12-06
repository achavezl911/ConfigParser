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
   por ejemplo sus últimos caracteres por teléfono). Cada dueño genera el suyo (`python tools/llaves.py generar
   <archivo>` o `age-keygen -pq=false -o <archivo>`); cada privada la guarda su dueño y nunca va al equipo donde se
   procesa. Lo que el cliente decida queda en la constancia (punto 5). Detalle: `docs/CIFRADO.md`.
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

1. Copiar la carpeta del kit al **disco local** (no trabajar desde la USB). Una ruta corta ayuda: `C:\cp\`.
2. `comprobar.cmd` (Linux: `sh comprobar.sh`). Debe terminar en «LISTO: este equipo puede procesar.». Si no, ver la
   tabla de abajo **antes de capturar nada**.
3. Capturar según `COMANDOS_CAPTURA.txt`: un archivo de texto por equipo, con el prompt en cada comando, `show
   clock` al inicio y la configuración con el filtro de secretos tal como está en la lista. Los marcados «si el
   equipo corre …» solo si el equipo tiene esa función. Guardar en `entrada\` (un `.zip` se omite: descomprimir
   antes).
4. `procesar.cmd` (Linux: `sh procesar.sh`). Leer el bloque «CIERRE DE SITIO» del final: «Comandos de solo lectura
   que faltan» (`export\comandos_faltantes.txt`), «Equipos esperados sin captura», «Archivos omitidos o con error».
5. Recapturar lo que falte, copiarlo en `entrada\` junto a lo anterior y volver a ejecutar. Repetir hasta que solo
   falte lo que el equipo no soporta. Cada corrida crea su carpeta en `salida\`.
6. Anotar con el cliente en la constancia la carpeta `salida\<fecha_hora>` de la **última** corrida y su línea
   «SHA-256 (export.zip.age): …» (64 caracteres), y firmarla los dos.

Con una sola llave, después de «Lleve solo…», la consola dice «Aviso: un solo destinatario: si se pierde su llave
privada nadie podrá abrir la salida.»: es lo esperado si el cliente declinó.

## 4. Qué hacer con cada código

| Código | Qué pasó | Qué hacer |
|---|---|---|
| 0 | Todo procesado | Revisar el cierre de sitio |
| 2 | Terminó con advertencias (archivos omitidos, comandos sin procesar) | Leer el motivo de cada archivo; recapturar; volver a ejecutar. Hay paquete y va cifrado |
| 1 | No procesó: copia dañada, sin permiso de escritura, sin espacio, configuración inválida, `entrada\` vacía o «Interrumpido.» | El mensaje («ERROR: …») dice cuál. «La copia de ConfigParser está incompleta o dañada»: volver a copiar el kit. Permiso o espacio: mover la carpeta a otro disco local. Si dice «ERROR interno»: anotar el texto completo, apartar el último archivo agregado y volver a ejecutar |
| 3 | Encontró un secreto en la salida: **no hay paquete** | Seguir «Qué hacer» de la consola: mover fuera de `entrada\` **todos** los archivos que lista; volver a ejecutar; recapturar esos comandos con el filtro de secretos y ejecutar otra vez. Si dice «No entregue nada y avise al equipo del proyecto con local_only\run.log.»: eso |
| 4 | El paquete se generó pero **no se pudo cifrar** («No se pudo cifrar la salida…») | Volver a ejecutar. Si persiste: `export.zip` se queda en el equipo del cliente; no se lleva en claro sin su acuerdo por escrito. Alternativas, en este orden: que el cliente lo proteja con su herramienta aprobada, o que lo envíe por su canal seguro |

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

## Límites (medidos el 2026-12-05)

- 46 archivos de captura: 26 a 47 s según la versión de Python. Cifrado: unos 18 MB por segundo.
- Rutas de entrada muy profundas y nombres largos: soportados.
- Tiempo y memoria con el conjunto más grande: sin medir todavía.
