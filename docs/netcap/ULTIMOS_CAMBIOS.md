# netcap_parser: últimos cambios (1.10.0, 1.2.5 y 1.2.4)

## 1.10.0 (28 de diciembre de 2026): motor de ConfigParser 1.8.0

- **«Evaluated» solo con la fuente entera a la vista.** Una salida cortada, vacía, con filtro o sin lector deja sus
  verificaciones en `partly evaluated: …`, y `missing_commands.txt` la vuelve a pedir.
- **Secretos por contexto:** lo que sigue a una palabra clave se tapa por su lugar, no por su forma.
- **Nueve verificaciones nuevas (53):** FW-13, FW-14, FL-06, FL-07, RT-04, MG-12, MG-13, L2-02 y L2-03.
- **Datos nuevos:** tabla `tunnels` (49 tablas) y columnas al final de `devices`, `interfaces`, `arp`, `mac_table`,
  `span_sessions` e `ip_inventory`.
- **Dos equipos con el mismo nombre** y distinta serie ya no se mezclan.
- **Una sola regla** decide qué copia de un comando vale.

El diseño está en `docs/ARQUITECTURA.md` §21; las muestras que faltan, en `SUPUESTOS.md`.

## Versiones 1.2.4 y 1.2.5

El detalle completo está en `CHANGELOG.md`, `INFORME_CORRECCIONES_v1.2.4.md` e `INFORME_PRUEBAS_v1.2.5.md`.

## 1.2.5 (3 de diciembre de 2026): sin pérdida de información

Objetivo: que el paquete que envía el cliente traiga todo lo que capturó, salvo los secretos. Se probó con una captura real en Word (un switch IOS-XE, 2 128 líneas) y con tres juegos de capturas reales.

**Qué se perdía en la 1.2.4.** De cada comando con parser solo llegaban al paquete las columnas que el parser guarda, y la salida cruda (`--include-raw`) copiaba únicamente los comandos sin parser. En la captura en Word se perdía el 19 % de las palabras: dúplex, velocidad y tipo de puerto; el método de IP; casi todo `show version` (bootloader, imagen, licencia, registro de configuración); la versión, capacidades y VLAN nativa de los vecinos CDP/LLDP; los detalles del stack. Además, el volcado de los certificados no se copiaba.

**Cambios:**

- **Salida cruda completa y por defecto.** `raw_sanitized/` trae, ya redactada, la salida de todos los comandos, también los que tienen parser. `--no-raw` la desactiva; `--include-raw` se acepta por compatibilidad.
- **Lista de omisiones corta.** Solo se omiten los comandos que muestran secretos sin una palabra clave que permita redactarlos (`show snmp ...`, `show key chain`, `show standby`, `/ppp secret`, scripts...). Ya no se omiten `show license`, `show crypto ipsec sa`, `show users`, `dir`, `show aaa`, `show startup-config`, `show standby brief` ni otros.
- **Candidatos en la salida cruda.** Un posible secreto junto a `password`, `secret`, `key`, `community`, `clave` o `contraseña` que ninguna regla redactó queda como `<REDACTED:candidato>`.
- **Certificados.** Se conservan completos: son públicos. Las llaves privadas PEM siguen omitidas (`<REDACTED:private_key>`). Un certificado o un bloque PEM cortado ya no se traga el resto de la captura.
- **Corridas sin paquete.** Una descripción de interfaz como `key Server01` en `show interfaces status` hacía terminar la corrida sin paquete (código 3). Ya pasaba en la 1.2.4. Ahora la salida de los comandos de estado es texto libre, como `description` en la configuración.
- **RouterOS.**
  - `/export` va a `configs_sanitized`, con los cuerpos de scripts redactados.
  - Un `/export` sin prompt se identificaba como EdgeOS; ahora se reconoce como RouterOS.
  - Un valor secreto cortado en la misma línea se redacta completo.
- **Columnas nuevas.**
  - `interfaces.csv`: `port_status`, `duplex`, `speed`, `media_type`, `ip_method`.
  - `devices.csv`: `rom_version`, `image_file`, `config_register`, `license`.
  - `neighbors.csv`: `remote_version`, `capabilities`, `native_vlan`, `duplex`.
- **Otros.**
  - Topología sin enlaces repetidos: las abreviaturas `Ten`, `Gig`, `Twe` y otras de CDP se normalizan.
  - En Word, el guion no separable se lee como `-`.
  - `--diff` ya no marca como modificado un secreto reusado.
  - Las anotaciones de la herramienta de captura con sangría se descartan.

**Pérdida antes y después:**

| Captura | 1.2.4 | 1.2.5 |
|---|---|---|
| Word (1 switch, 8 121 palabras) | 1 568 | 9 (los secretos) |
| Juego 1 (93 718 palabras) | 18 121 | 1 892 (secretos y `show snmp`, que muestra comunidades) |
| Juego 2 (137 451 palabras) | 28 845 | 0 |
| Juego 3 (202 901 palabras) | 31 815 | 28 (secretos) |

**Pruebas:**

- Selftest 608/608 y 188 pruebas unitarias (1 omitida por falta de LibreOffice).
- Arneses del auditor:
  - **secretos:** 347/349; A101 y A104 marcan «fuga» por diseño porque tratan un certificado como secreto, y las llaves privadas no aparecen;
  - **verificaciones:** 848/848;
  - **parsers:** Cisco 104/108 y otros 60/66, igual que la 1.2.4;
  - **robustez e integridad:** igual que la 1.2.4.
- En los datos reales:
  - los hallazgos no cambiaron;
  - las tablas son idénticas a las de la 1.2.4, salvo la topología, que ya no repite enlaces;
  - una auditoría independiente no encontró secretos en ningún paquete.
- No verificado: Python 3.8 y 3.12 reales (la sintaxis es compatible con 3.8).

## 1.2.4 (3 de diciembre de 2026): correcciones de la auditoría independiente

Una auditoría independiente de la 1.2.3 reportó 125 bugs con reproducción mínima (13 críticos, 35 altos, 57 medios, 20 bajos). Quedaron 118 corregidos, 6 parciales y 1 documentado. Lo principal:

- **Redacción.**
  - **Reglas nuevas:** HSRP/VRRP/GLBP, NHRP, OSPFv3 IPsec, `snmp-server host` por nombre, contraseñas de varias palabras, comandos tecleados en modo configuración (se publica solo el verbo) y formas de RouterOS, HiOS, AireOS y `wg showconf`.
  - **XML:** reescrito para pfSense.
- **Autochequeo por posición.**
  - Un secreto en la misma línea de donde salió detiene la corrida.
  - Un secreto reusado en otra parte se depura.
  - La búsqueda es lineal, de 94 s a 6 s con 32 000 secretos.
  - Si hay demasiados candidatos, la corrida falla cerrada.
- **Parsers.**
  - BGP con el estado pegado y ACL estándar del ASA.
  - Contextos de ASA como equipos distintos.
  - RouterOS por columnas, pfSense `config.xml` y EdgeOS/VyOS con llaves.
- **Verificaciones.** Con configuraciones parciales o filtradas, las que afirman una ausencia quedan «no evaluada» en lugar de dar hallazgos falsos.
- **Robustez.**
  - Errores internos sin traza.
  - Nombres reservados de Windows.
  - CSV y RTF raros.
  - Fines de línea CR.
