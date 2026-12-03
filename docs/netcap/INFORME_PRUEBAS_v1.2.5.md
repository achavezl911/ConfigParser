# netcap_parser 1.2.5: pruebas de pérdida de información

Objetivo: el script se entrega al cliente para que genere el paquete que nos envía. El paquete debe traer todo lo que el cliente capturó, salvo los secretos. Este informe resume las pruebas, lo que se encontró y lo que se corrigió. No incluye datos de clientes: los conteos salen de capturas reales procesadas localmente y los ejemplos son sintéticos.

## 1. Cómo se midió

- **Herramienta independiente de pérdida.** Para cada comando de la captura, toma las palabras de su salida y busca cada una en todo el paquete (tablas, `configs_sanitized`, `raw_sanitized`, fichas de equipo). Una palabra que no aparece en ninguna salida es información perdida. Las abreviaturas de interfaz se comparan expandidas.
- **Captura en Word.** Una captura real de un switch IOS-XE pegada en Word (2 128 líneas, 15 comandos: `show run`, `show ver`, `show inven`, `show ip int br`, `show interfaces status`, `show int descrip`, `show sw`, `show cdp ne [de]`, `show lldp ne [de]`, `show vlan brief`, `show mac add`). Existe también como archivo de texto, lo que permite comparar las dos vías.
- **Tres juegos de capturas reales** (texto y RTF): 8, 13 y 10 equipos.

## 2. Lectura del Word

| Prueba | Resultado |
|---|---|
| Texto extraído del Word frente al archivo de texto de la misma captura | 2 128 de 2 128 líneas idénticas (también los espacios) |
| Tablas y configuración del Word frente a las del texto | Idénticas (todas las tablas y `configs_sanitized`) |

La lectura del Word no pierde nada. Se agregó el guion no separable de Word (`w:noBreakHyphen`), que antes desaparecía (`C9200L-48P` habría quedado `C9200L48P`).

## 3. Pérdida antes y después

Palabras de la salida de los comandos que no aparecen en ninguna parte del paquete:

| Captura | Palabras | 1.2.4 | 1.2.5 | Lo que sigue sin copiarse |
|---|---|---|---|---|
| Word (1 switch) | 8 121 | 1 568 (19 %) | 9 (0,1 %) | los 9 secretos del `show run` |
| Juego 1 (8 equipos) | 93 718 | 18 121 | 1 892 (2 %) | secretos; `show snmp community|host` (muestran las comunidades en tabla) |
| Juego 2 (13 equipos) | 137 451 | 28 845 | 0 | nada |
| Juego 3 (10 equipos) | 202 901 | 31 815 | 28 | secretos |

En la 1.2.4, de cada comando con parser solo llegaban al paquete las columnas que el parser guarda; la salida cruda (`--include-raw`) copiaba únicamente los comandos sin parser. En el Word se perdían, entre otros: dúplex, velocidad y tipo de cada puerto; el método de IP (`NVRAM`, `DHCP`, `unset`); de `show version`, el bootloader, la imagen, la licencia, el registro de configuración, la memoria y las MAC del stack; de CDP/LLDP en detalle, la versión de software, las capacidades, la VLAN nativa y el dúplex de cada vecino; de `show switch`, la MAC, la prioridad y la versión de hardware de cada miembro.

## 4. Errores encontrados y corregidos

| # | Hallazgo | Desde | Corrección |
|---|---|---|---|
| 1 | Los comandos con parser no llegaban a la salida cruda; lo que el parser no guarda se perdía | anterior | `raw_sanitized/` trae todos los comandos con salida, por defecto (`--no-raw` la omite) |
| 2 | La salida cruda omitía comandos sin secretos (`show license`, `show crypto ipsec sa`, `show users`, `dir`, `show aaa`, `show startup-config`, `show standby brief`...) | 1.2.4 | Lista corta: solo los comandos que muestran secretos sin palabra clave |
| 3 | Una descripción de interfaz como `key Server01` en `show interfaces status` hacía terminar la corrida **sin paquete** (código 3) | 1.2.4 | La salida de los comandos de estado es texto libre, como `description` en la configuración |
| 4 | `/export` de RouterOS no se escribía en ningún lado | 1.2.4 | Va a `configs_sanitized`, con los cuerpos de scripts redactados |
| 5 | Un `/export` sin prompt con tres líneas `set` se tomaba por EdgeOS (plataforma, parser y hallazgos equivocados) | anterior | El encabezado `# ... by RouterOS` se revisa primero; sus reglas actúan desde la primera línea |
| 6 | Un valor secreto de RouterOS cortado en la misma línea (`valor\n    resto`) quedaba a medias (caso G18 del auditor; antes no se notaba porque `/export` no se escribía) | 1.2.4 | Se redacta completo |
| 7 | En la topología, el mismo enlace aparecía con dos nombres (`Ten1/1/1` y `TenGigabitEthernet1/1/1`): faltaban las abreviaturas de CDP `Ten`, `Gig`, `Fas`, `For`, `Hun`, `Two`, `Fiv`, `App`, `Por` | anterior | Abreviaturas agregadas; la topología normaliza la interfaz remota |
| 8 | `--diff` contra una corrida idéntica marcaba «modificado» un secreto reusado en una descripción | 1.2.4 | Compara el valor ya depurado |
| 9 | Una anotación de la herramienta de captura con sangría se colaba en la salida cruda | anterior (oculto) | Se descarta como las demás |
| 10 | El volcado hexadecimal de los certificados no llegaba al paquete (era la mayor parte de lo que se perdía en los juegos reales) | 1.2.0 (especificación) | Por decisión del usuario se conserva: los certificados son públicos. Las llaves privadas PEM siguen omitidas, ahora contadas como secreto |
| 11 | Un certificado o un bloque PEM cortado (sin `quit` o sin `END`) se tragaba el resto de la captura | anterior | Termina en la primera línea que no es hexadecimal o base64; esa línea pasa por las reglas |

Columnas nuevas: `interfaces.csv` (`port_status`, `duplex`, `speed`, `media_type`, `ip_method`), `devices.csv` (`rom_version`, `image_file`, `config_register`, `license`) y `neighbors.csv` (`remote_version`, `capabilities`, `native_vlan`, `duplex`).

## 5. Decisiones que se probaron y se descartaron

- **Copiar el texto sin prompt** (antes del primer prompt y archivos sin prompts). Se probó y se descartó. Un CSV `admin,<clave>` (caso `v12` del auditor) se copiaba entero: ninguna regla ni el autochequeo pueden reconocer un secreto sin palabra clave. Ese texto sigue sin copiarse, y `files.csv` lo informa.
- **Normalizar los nombres de interfaz en `neighbors.csv`.** Se descartó: la tabla conserva el texto de la captura y solo la topología normaliza.

## 6. Regresión

| Prueba | 1.2.4 | 1.2.5 |
|---|---|---|
| `--selftest` | 572 | 608 aserciones, todas pasan (2 muestras nuevas, sección `v125`; corre con salida cruda) |
| `unittest` | 175 | 188 pruebas, todas pasan (1 omitida: necesita LibreOffice) |
| Arnés de secretos del auditor (349 casos) | 348 OK | 347 OK. A101 y A104 dan «FUGA» por diseño: tratan el contenido de un certificado como secreto, y ahora se conserva; la llave privada de A104 y las de A100, A102 y A103 no aparecen. Antes de conservar los certificados: 349 OK (G18 y G19 incluidos) |
| Desbordamiento del registro de candidatos | PASS | PASS |
| Verificaciones (848 esperados) | 0 BUG, 0 FAIL | 0 BUG, 0 FAIL |
| Parsers Cisco (108) | 104 | 104 |
| Parsers no Cisco (66) | 60 | 60 |
| Robustez (171) | 2 sin clasificar | 2 sin clasificar (los mismos `a07` y `d01`, en conflicto entre revisores) |
| Integridad de la CLI | 2 FAIL documentados | 2 FAIL documentados (`127.0.0.1` sin seudónimo, `--logo` no PNG da advertencia); la sección de rutas largas del arnés sigue cayendo por el límite de 260 caracteres de Windows |
| 28 muestras originales: tablas 1.2.4 frente a 1.2.5 | | Idénticas en todas las columnas comunes |
| Tres juegos reales: tablas 1.2.4 frente a 1.2.5 | | Idénticas salvo `topology_edges`: mismos pares de equipos y referencias; sin nombres de interfaz duplicados |
| Tres juegos reales y Word: hallazgos | 42 / 27 / 52 / 4 | 42 / 27 / 52 / 4 |
| Verificación de secretos por valor en los cuatro | OK | OK; una auditoría independiente no encontró valores secretos de la fuente en ninguna salida |

## 7. Lo que el paquete no trae, a propósito

- Los secretos (contraseñas, llaves privadas, comunidades, hashes).
- Los comandos cuya salida muestra secretos sin palabra clave: `show snmp ...`, `show tech`, `show key chain`, `show crypto isakmp key`, `show standby` (salvo `brief`), `/ppp secret`, scripts, `wg showconf` y similares. Su información útil (sin el secreto) está en la configuración.
- El texto antes del primer prompt y los archivos sin prompts.
- Las imágenes pegadas en Word (se cuentan en `files.csv`).

## 8. No verificado

- Python 3.8 y 3.12: no están instalados en este equipo (se probó con 3.13).
- El arnés de integridad del auditor con rutas de más de 260 caracteres.
