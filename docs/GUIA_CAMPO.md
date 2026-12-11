# ConfigParser: guía de campo (1.6.1)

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
   y el `export.zip` en claro. Tampoco en una carpeta de red: ahí no hay protección contra dos corridas a la vez
   (D85). Si la consola dice `Aviso [PRE-09]`, mueva la carpeta completa (cortar y pegar) a un disco local; nunca
   copie nada encima.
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

Con una sola llave, después de «Lleve solo…», la consola dice «Aviso [PRE-11]: un solo destinatario: si se pierde su
llave privada nadie podrá abrir la salida.»: es lo esperado si el cliente declinó.

## 4. Qué hacer con cada código

La consola no imprime el número del código de salida: cada uno se reconoce por sus líneas. Cada error y cada aviso
lleva además un código de motivo entre corchetes (`ERROR [PRE-02]: …`, `Aviso [PRE-09]: …`); qué hacer con cada uno
está en §11.

- **Código 0: todo procesado.** Termina con el bloque «CIERRE DE SITIO», con «Archivos omitidos o con error: 0», y
  antes dice «Cifrado: export.zip.age (…)». Qué hacer: revisar el cierre de sitio.

- **Código 2: terminó con advertencias** (archivos omitidos, comandos sin procesar). También termina con «CIERRE DE
  SITIO» y «Cifrado: export.zip.age (…)», pero «Archivos omitidos o con error: N» es distinto de 0, o la línea
  «Comandos: …» del resumen cuenta `unparsed`, `truncated` o `error_parser` (otras advertencias quedan en
  `local_only\run.log`, en líneas «ADVERTENCIA: …»). Hay paquete y va cifrado. Qué hacer: leer el motivo de cada
  archivo; recapturar; volver a ejecutar.

- **Código 1: no procesó** (copia dañada, sin permiso de escritura, sin espacio, configuración inválida, `entrada\`
  vacía, otra corrida en curso, un parche a medias o interrupción). Hay una línea «ERROR [PRE-…]: …» o
  «ERROR [CFG-…]: …», o «ERROR interno: … [ref …]», o una que empieza por «Interrumpido», y no termina con «CIERRE
  DE SITIO». Con código 1 no se lleva nada, aunque haya archivos en `salida\`. Qué hacer: buscar el código en §11.
  «La copia de ConfigParser está incompleta o dañada» (`PRE-01`): no copiar nada encima ni borrar la carpeta;
  `diagnostico.cmd` y §10. Permiso o espacio (`PRE-02`, `PRE-03`): mover la carpeta completa a otro disco local que
  no se sincronice (§3, paso 1). Si dice «ERROR interno»: anotar la referencia `[ref …]`, apartar el último archivo
  agregado y volver a ejecutar; si se repite, §9.

- **Código 3: encontró un secreto en la salida; no hay paquete.** La consola dice «Verificación de secretos:
  FALLÓ; se borró export/ y no hay paquete (código 3).». Qué hacer: seguir «Qué hacer» de la consola: mover fuera
  de `entrada\` **todos** los archivos que lista; volver a ejecutar; recapturar esos comandos con el filtro de
  secretos y ejecutar otra vez. Si dice «No entregue nada y avise al equipo del proyecto con
  local_only\run.log.»: eso.

- **Código 4: el paquete se generó pero no se pudo cifrar.** La consola dice «ERROR [COR-01]: No se pudo cifrar la
  salida (…); export.zip quedó en claro en …. No lo lleve sin el acuerdo del cliente.» y después sigue el bloque
  «CIERRE DE SITIO». Qué hacer: volver a ejecutar. Si persiste: `export.zip` se queda en el equipo del cliente; no
  se lleva en claro sin su acuerdo por escrito. Alternativas, en este orden: que el cliente lo proteja con su
  herramienta aprobada, o que lo envíe por su canal seguro.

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

## 7. Aplicar un parche

Desde la 1.6.1 los cambios llegan como un parche: `ConfigParser_parche_<base>_a_<destino>.zip`, con su `PARCHE.txt`.
Cambia solo el programa: nunca `config\`, `entrada\`, `salida\` ni el Python del kit.

1. **Comprobar la huella:** en la carpeta del zip, `certutil -hashfile <zip> SHA256`. Windows 8, Server 2012 y
   posteriores la muestran en 64 caracteres seguidos; Windows 7 y Server 2008 R2, en 32 pares separados por espacios.
   Es la misma huella: sin espacios, debe coincidir con la que dicta por teléfono el equipo del proyecto. Si no
   coincide, no se extrae y se avisa.
2. **Cerrar** todas las ventanas de ConfigParser (`procesar`, `comprobar`, `diagnostico`).
3. **Extraer** el zip **dentro** de la carpeta del kit (la que tiene `procesar.cmd`), con «Extraer aquí» o «Extraer
   todo». Queda la carpeta `ConfigParser_parche_…\`.
4. **Doble clic** en `ConfigParser_parche_…\APLICAR_PARCHE.cmd`, con el mismo usuario de Windows que usa
   ConfigParser (Linux: `sh aplicar_parche.sh`). Verifica la copia, cambia el programa y al final corre `comprobar`:
   debe terminar en «LISTO». Si la copia no coincide del todo, lista los archivos y ofrece `REPARAR`; solo si se
   escribe, deja la copia en la versión del parche y guarda los archivos distintos para poder regresar.
5. **Si algo falla, no borrar ni copiar nada:** seguir la pantalla o §8. Si no se resuelve, mandar
   `historial_parches\aplicacion_<fecha>.txt` (el más reciente) o dictar el código `PAR-…` (§11).
6. **Con «LISTO»**, borrar la carpeta extraída `ConfigParser_parche_…\` (y el zip, si se quiere).
   `historial_parches\` **no se borra**: ahí queda cómo regresar.

**Regresar (`REVERTIR`).** `historial_parches\<versión>\REVERTIR.cmd` deja el programa como estaba antes del parche;
`config\`, `entrada\` y `salida\` no se tocan. Solo si después del parche `procesar` o `comprobar` fallan donde antes
funcionaban, o si lo pide el equipo del proyecto. Con varios parches, primero el del último.

**Carpeta en la nube o en red (D85).** La carpeta del kit no debe estar en OneDrive, Google Drive, Dropbox, iCloud ni
en una carpeta de red (en red, el parche no se aplica: `PAR-23`). Si lo está, moverla completa (cortar y pegar) a un
disco local antes de aplicar; nunca copiar nada encima. En una carpeta de red no hay protección contra dos corridas a
la vez.

## 8. Parche a medias: no copie nada encima

Si un parche se corta (se cerró la ventana, se apagó el equipo, un archivo siguió bloqueado), la copia queda
protegida: `procesar` y `comprobar` terminan con `ERROR [PRE-07]` y dicen qué ejecutar, y en la carpeta del kit
aparece `PARCHE_A_MEDIAS_LEAME.txt`.

1. **No copiar nada encima ni borrar la carpeta:** se perderían la configuración y lo que el parche guardó para
   regresar.
2. Ejecutar `historial_parches\<versión>\CONTINUAR.cmd`: termina lo que dice el diario
   (`historial_parches\EN_CURSO.json`). Para volver a como estaba, `historial_parches\<versión>\REVERTIR.cmd`.
3. Un archivo bloqueado (`PAR-19`, `PAR-20`): cerrar los programas que lo usen (editor, antivirus) y volver a
   ejecutar `CONTINUAR.cmd`.
4. Si no se resuelve: §9.

## 9. Si algo falla

1. **Anotar el código** entre corchetes (`PRE-…`, `CFG-…`, `COR-…`, `PAR-…`) y, si la hay, la referencia
   `[ref …]` de «ERROR interno» (por ejemplo `[ref corrida:244@1.6.1]`): se dictan por teléfono. §11 dice qué hacer
   con cada código.
2. **`salida\ultimo_error.txt`** guarda el código, el comando, la versión, la fecha y la referencia del último error
   (nunca su texto): sirve si la ventana ya se cerró.
3. **`diagnostico.cmd`** (Linux: `sh diagnostico.sh`). Funciona aunque la copia esté dañada o haya un parche a
   medias, no se conecta a la red y solo escribe en `salida\`. Deja `salida\diagnostico_<fecha_hora>\` con:
   - `diagnostico.txt`, el resumen en claro (se puede leer antes de mandarlo);
   - `diagnostico.zip.age` si hay `config\age_destinatarios.txt` válido; si no, `diagnostico.zip` en claro, con
     aviso;
   - `local_only\correspondencia.txt`, con los nombres de los archivos de `entrada\`: **no se manda**.

   Nunca lleva capturas, contraseñas, nombres de equipo ni IP. Si no puede escribir en `salida\`, muestra el resumen
   con sus códigos en la consola (código 1).
4. **Qué mandar** al equipo del proyecto: `diagnostico.txt` y `diagnostico.zip.age` (o `diagnostico.zip`, con el
   acuerdo del cliente) y, si fue un parche, `historial_parches\aplicacion_<fecha>.txt`. Nunca capturas,
   `local_only\` ni un `export.zip` en claro. Si no se puede mandar nada: dictar el código, la referencia y las
   líneas de `diagnostico.txt` que se pidan.

## 10. Reinstalar sin perder datos

Cuando la copia está dañada (`PRE-01`, `PRE-04`), el Python del kit está alterado (`PAR-03`) o un parche no puede
avanzar ni regresar (`PAR-15`). **Nunca copiar el kit encima de la carpeta:** se perderían `config\` (llaves
públicas, equipos esperados, mapas) y `salida\`.

Primero, reparar con el último parche: extraer su zip dentro del kit y ejecutar `APLICAR_PARCHE.cmd`; si la copia no
coincide del todo, ofrece `REPARAR`. Si no se puede, el último recurso:

1. Extraer el zip del kit (el cliente lo conserva) en una **carpeta nueva**.
2. **Mover** (cortar y pegar) a la carpeta nueva `config\`, `entrada\` y `salida\` de la carpeta vieja.
3. Aplicar el último parche en la carpeta nueva, o reparar con él (`REPARAR`).
4. No borrar la carpeta vieja hasta que `comprobar` dé «LISTO» en la nueva.

## 11. Códigos de motivo

La consola los muestra como `ERROR [PRE-02]: …` o `Aviso [PRE-09]: …`; un aviso no detiene nada. `diagnostico.txt`,
`ultimo_error.txt` y el registro del parche dan solo el código. «Sin cambios»: el parche no tocó nada.

| Código | Qué pasó | Qué hacer |
|---|---|---|
| PRE-01 | Copia incompleta o dañada (falta un archivo o no coincide con `SHA256SUMS.txt`) | No copiar nada encima; `diagnostico.cmd` y §10 |
| PRE-02 | No se puede escribir en `salida\` | Mover la carpeta completa a un disco local con permiso de escritura (§3, paso 1) |
| PRE-03 | Espacio libre insuficiente | Liberar espacio o mover la carpeta completa a otra unidad local |
| PRE-04 | Falló la autoprueba del cifrado (copia dañada) | Como `PRE-01` |
| PRE-05 | `config\age_destinatarios.txt` ilegible o no válido | Corregir la línea que dice la consola (una llave pública `age1…` por línea) y volver a comprobar |
| PRE-06 | Destinatarios con otro nombre en `config\` | Renombrarlo a `age_destinatarios.txt` (Windows oculta el `.txt`) |
| PRE-07 | Parche a medio aplicar o a medio revertir | §8: el `CONTINUAR.cmd` que dice la consola |
| PRE-08 | Otra corrida en curso en esta carpeta | Esperar a que termine o cerrar su ventana; volver a ejecutar |
| PRE-09 | Carpeta sincronizada o de red (aviso) | Mover la carpeta completa (cortar y pegar) a un disco local; nunca copiar encima |
| PRE-10 | Falta `SHA256SUMS.txt`; la copia no se verificó (aviso) | Usar la carpeta del kit entregado; si falta, avisar |
| PRE-11 | Un solo destinatario (aviso) | Lo esperado si el cliente declinó; si no, agregar su llave pública |
| CFG-01 | `config\opciones.ini` ilegible o no es un INI | Corregirlo o volver al de la entrega |
| CFG-02 | `opciones.ini`: sección desconocida | Corregir el nombre de la sección que dice la consola |
| CFG-03 | `opciones.ini`: clave desconocida | Corregir o quitar la clave que dice la consola |
| CFG-04 | `opciones.ini`: `seudonimizar` no es «si» ni «no» | Escribir `si` o `no` |
| CFG-05 | `config\equipos_esperados.txt` ilegible | Guardarlo como texto UTF-8, un nombre por línea |
| CFG-06 | Un mapa de `config\` (`zones_map.csv`, `networks_map.csv`, `ciclo.csv`) ilegible | Guardarlo como CSV UTF-8 y revisar la línea que dice la consola |
| CFG-07 | Netcap rechazó un archivo de `config\` o una opción | Corregir lo que dice la consola; si no se entiende, §9 |
| CFG-08 | `salida\llave_seudonimos.txt` no es válida | Reponerla de un respaldo; si se borra, los seudónimos cambian |
| CFG-09 | No hay archivos en `entrada\` | Copiar las capturas en `entrada\` |
| CFG-10 | No se pudo crear `entrada\` | Mover la carpeta completa a un disco local con permiso de escritura |
| COR-01 | No se pudo cifrar la salida (código 4) | §4, código 4 |
| COR-02 | Netcap se detuvo durante la corrida (código 1) | Anotar el texto; `diagnostico.cmd` y §9 |
| COR-03 | Error interno (código 1), con `[ref …]` | Anotar la referencia, apartar el último archivo agregado y volver a ejecutar; si se repite, §9 |
| PAR-01 | No se encontró la carpeta del kit | Extraer el zip **dentro** de la carpeta del kit (§7, paso 3) |
| PAR-02 | La copia no es de ninguna versión que acepta el parche; sin cambios | Confirmar que es el parche para esa versión; `diagnostico.cmd` y §9 |
| PAR-03 | Python del kit alterado o incompleto; sin cambios | §10 (hace falta el kit completo) |
| PAR-04 | La versión ya estaba aplicada e íntegra (aviso) | Nada |
| PAR-05 | No se puede escribir en la carpeta del kit; sin cambios | El mismo usuario de Windows que usa ConfigParser; carpeta en disco local |
| PAR-06 | Espacio libre insuficiente; sin cambios | Liberar espacio y volver a aplicar |
| PAR-07 | La carpeta del parche está incompleta o dañada; sin cambios | Borrar la carpeta extraída, comprobar la huella y volver a extraer |
| PAR-08 | La versión destino está con archivos que no coinciden; sin cambios | Volver a aplicar y escribir `REPARAR` si lo ofrece |
| PAR-09 | Hay un parche a medias de otra versión | El `CONTINUAR.cmd` que dice la consola |
| PAR-10 | El diario del parche no se puede leer | No copiar nada encima; `diagnostico.cmd` y §9 |
| PAR-11 | `REVERTIR` sin nada que revertir: la copia ya está en la versión anterior, o no coincide con la del parche | Si ya está en la anterior, nada. Si no coincide: `APLICAR_PARCHE.cmd` del zip, escribir `REPARAR` y después revertir |
| PAR-12 | El respaldo para regresar falta o está dañado | No copiar nada encima; §9 |
| PAR-13 | Los archivos nuevos del parche faltan o están dañados | `REVERTIR.cmd`, o `APLICAR_PARCHE.cmd` del zip del parche |
| PAR-14 | La verificación falló y la copia regresó a como estaba | Mandar `aplicacion_<fecha>.txt` (§9) |
| PAR-15 | El parche no pudo avanzar ni regresar | No copiar nada encima; §9 (puede hacer falta §10) |
| PAR-16 | El aplicador se detuvo (corte o error interno) | Seguir la consola o `PARCHE_A_MEDIAS_LEAME.txt` (§8) |
| PAR-17 | `CONTINUAR` sin parche a medias (aviso) | Nada |
| PAR-18 | La versión instalada es más nueva que la del parche; sin cambios | No hace falta; para regresar, el `REVERTIR.cmd` del último parche |
| PAR-19 | Un archivo es de solo lectura o está abierto; sin cambios | Cerrar ConfigParser y lo que lo use (editor, antivirus); volver a aplicar |
| PAR-20 | Un archivo siguió bloqueado: el parche quedó a medias | Cerrar lo que lo use; `CONTINUAR.cmd` o `REVERTIR.cmd` (§8) |
| PAR-21 | Hay una corrida en curso en esta copia; sin cambios | Esperar a que termine o cerrar su ventana; volver a aplicar |
| PAR-22 | No se confirmó que no haya una corrida en curso; sin cambios | Sin ventanas de ConfigParser abiertas, volver a aplicar y escribir `SEGUIR` |
| PAR-23 | La carpeta del kit está en una ruta de red; sin cambios | Moverla completa a un disco local y aplicar allí (§7) |
| PAR-24 | Se revirtió una copia reparada (aviso) | Lo esperado: vuelven también los archivos que no coincidían |

## Límites (medidos el 2026-12-05 y el 2026-12-06)

- 46 archivos de captura: 26 a 47 s según la versión de Python. Cifrado: unos 18 MB por segundo.
- Memoria: con esos 46 archivos (31 MB), el pico fue de 157 MB con `python\` y de 173 MB con `python38\`; cuente
  con 200 MB libres.
- Rutas de entrada muy profundas y nombres largos: soportados.
