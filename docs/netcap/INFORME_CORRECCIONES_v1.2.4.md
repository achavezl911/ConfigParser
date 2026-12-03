# Correcciones de la auditoría de netcap_parser 1.2.3 (versión 1.2.4)

- **Base:** `INFORME_AUDITORIA_netcap_parser_1.2.3.md`, con 125 bugs: 13 críticos, 35 altos, 57 medios y 20 bajos.
- **Resultado:** 118 corregidos por completo, 6 corregidos en parte y 1 documentado sin cambio de código. En la sección 3 se explica por qué cada uno de los 7 no queda completo.
- **Verificación:** se volvieron a correr los arneses del propio auditor (`pruebas_auditoria_netcap_1.2.3.zip`) sobre la 1.2.4, sin modificarlos. También se corrieron la suite, el selftest y las tres capturas reales anteriores. Todos los datos de prueba son ficticios.
- **Entorno:** Windows 11, Python 3.13.14. Python 3.8 y 3.12 siguen sin probarse: no están instalados. El código no usa construcciones posteriores a 3.8 (revisado con `ast`).

## 1. Resultado de los arneses

| Arnés | 1.2.3 (auditoría) | 1.2.4 | Lo que no pasa |
|---|---|---|---|
| `secretos/harness.py` (349 casos) | 275 OK, 52 fugas con paquete | 348 OK, 0 fugas | `G19_ros_user_fp_raw`: con `--include-raw`, un `/export` ya no se copia a `raw_sanitized/` (S-08), así que tampoco aparecen sus líneas no secretas |
| `secretos/desbordamiento.py` | código 2, fuga | código 3, ninguna fuga | — |
| `verificaciones/run_all.py` (306 casos, 848 esperados) | 775 PASS, 71 BUG, 2 FAIL | 848 PASS (73 «FIXED?»), 0 BUG, 0 FAIL, 0 invariantes violados | — |
| `parsers_cisco/run_all.py` (108 casos) | 41 PASS | 104 PASS | ninguno corresponde a un bug numerado: parser de `show access-lists` de IOS y de `show nat` sin `detail` (el auditor los anotó como observación, 2.5); nombre de puerto en lugar de número (`neq smtp`); formato de versión del FTD distinto del que fija el selftest |
| `parsers_otros/run_all.py` (66 casos) | 10 PASS | 60 PASS | ninguno corresponde a un bug numerado: serie de VyOS, IPv6 de la configuración de EdgeOS en `secondary_ips`, ruta inactiva de HiOS, `port a >< b` de pf, sincronía NTP de RouterOS 6; `r07` esperaba `unparsed` porque no había parser de `/export`, y ahora lo hay |
| `robustez/run_all.py` (171 casos) | 125 PASS | 163 PASS | 3 limitaciones documentadas por el propio auditor (`g02`, `g07`, `m10`); `e07` (Z-15); `m09` ×2 y `m15` (Z-13); `a07` (Z-16, choca con ROB-05); `d01` (choca con OTR-18) |
| `robustez/mk_repro.py` (ROB-01 a ROB-21) | 21 reproducidos | 0 reproducidos | — |
| `integridad_cli/integ.py` | 41 de 42 y 26 de 32 | 76 PASS y 2 FAIL antes de que el arnés se detuviera | `127.0.0.1` sin seudónimo (C-07, a propósito y documentado); `--logo` que no es PNG da advertencia, no error (el informe aceptaba «error o aviso»). El arnés cae en su propia sección 10 por la longitud de ruta de Windows (MAX_PATH) al crear sus archivos; los nombres reservados (C-05) se verificaron aparte |
| Rendimiento, serie de secretos | 32 000 secretos: 94 s | 32 000: 6 s; 8 000: 2,2 s | — |
| Selftest | 538/538 | 572/572 (con las muestras 26 a 28) | — |
| `unittest` | 148 (1 omitida) | 175 (1 omitida), 27 de ellas nuevas en `TestV124` | — |

**Capturas reales.** Las tres corridas anteriores generan paquete con la 1.2.4:
- verificación de secretos OK;
- auditoría independiente sin fugas ni restos de RTF;
- `configs_sanitized` igual a la fuente línea por línea (10 425, 12 666 y 9 898 líneas).

Solo cambiaron cuatro hallazgos, todos por las correcciones:
- un L2-01 menos (puerto en modo acceso con un `trunk allowed` sobrante, CHK-3);
- un FW-11 más (ACL que antes parecía referenciada porque un tunnel-group tiene su mismo nombre, CHK-5);
- dos RT-01 nuevos (next-hop con ARP «Incomplete», CHK-8).

En la primera corrida de prueba, la versión en desarrollo bloqueó una de esas capturas por dos falsos candidatos:
- `!Shared License : Disabled`, del encabezado RANCID de un ASA;
- `authentication ms-chap-v2`.

Los dos se corrigieron antes de cerrar.

## 2. Estado por bug

**C** = corregido · **P** = corregido en parte (ver sección 3) · **D** = documentado, sin cambio de código.

### Críticos (13)

| ID | Estado | Corrección |
|---|---|---|
| S-01 | C | Reglas FHRP (HSRP/VRRP/GLBP, también indentadas de NX-OS), NHRP y OSPFv3 IPsec; `key-string` sin ancla (fuera de descripciones); candidato FHRP |
| S-02 | C | `snmp-server host` con nombre, IPv6, `inform`; palabras que no son comunidad; no aplica al ASA |
| S-03 | C | Resto de la línea en enable, username, line, TACACS/RADIUS, `server-private`, BGP; comunidad entre comillas |
| S-04 | C | XML: CDATA, atributos, valor en su propia línea o truncado, `tls` y demás etiquetas; llaves públicas excluidas |
| S-05 | C | Autochequeo por acierto: en salidas alineadas, la posición secreta es fuga siempre; un valor por regla con forma de secreto es fuga en cualquier salida; depuración de valores conocidos |
| S-06 | C | Comandos en modo configuración: contexto del submodo, abreviaturas expandidas y solo el verbo publicado; `do ... \| include` sin patrón; `test aaa` |
| S-07 | C | Avisos solo con conteo y líneas; `run.log` sin líneas con valores al fallar |
| S-08 | C | `raw_sanitized/` omite los bloques cuyo comando muestra secretos; reglas nuevas para RouterOS, HiOS, AireOS y `wg showconf` |
| S-09 | C | Continuación de hash, valor cortado y `\` de RouterOS |
| S-10 | C | Sin tope para valores redactados; tope de 1 000 000 candidatos que falla cerrado |
| S-11 | C | `password-encrypt(?:ion)` |
| ROB-01 | C | El mensaje no cita celdas; el CSV se intenta como captura |
| ROB-03 | C | Regla `Password: X` y candidato con `:` |

### Altos (35)

| ID | Estado | Corrección |
|---|---|---|
| A-01 | C | Ver S-02 |
| CIS-1, CIS-2 | C | Estado de BGP por columnas, también pegado a la red; estado pendiente del prefijo largo |
| CIS-3 | C | ACL `standard` en `show access-list` |
| CIS-4 | C | Dos `object-group`: destino + puertos destino salvo evidencia contraria; grupos conocidos de la configuración; expansión con `object-group-search` |
| CIS-5 | C | `vrf *`: tabla global antes del primer encabezado |
| CIS-7 | C | `host_key` conserva el contexto del ASA y quita solo los sufijos de failover |
| CIS-12 | C | Puerto por la columna del encabezado (Catalyst 4500) |
| OTR-1 a OTR-4 | C | Lector de tablas de RouterOS por columnas (banderas, `;;;`, ECMP, filas sin número, nombres con R/X/D/S) |
| OTR-5 | C | Gana la `label` `USER_RULE` |
| OTR-7 | C | Formato de llaves convertido a `set`; sin registros, no es configuración completa |
| OTR-9 | C | Rutas de FRR (`O>*`, `weight`), sin colgar continuaciones de rutas no reconocidas; `show interfaces` de VyOS 1.4 |
| CHK-1, CHK-2 | C | Ausencias solo con configuración completa; con filtro de secretos, ACL estándar «no concluyente»; coberturas «no evaluada» con captura parcial |
| CHK-3 | C | L2-01 por `switchport mode` |
| CHK-4 | C | `time-range`: la ACE no cubre a las siguientes |
| CHK-5 | C | Referencias de ACL solo tras palabras que remiten a una ACL |
| CHK-6 | C | HA-01 también con la otra unidad |
| CHK-7 | C | ST-02 con `This host`/`Other host` sin `Failover On` |
| CHK-8, CHK-9 | C | ARP `Incomplete` no cuenta; ARP por VRF (sin ARP de la VRF, no se afirma) |
| CHK-10 | C | El dominio de `--zones` manda sobre la heurística EXTERNAL |
| CHK-11 | C | MG-09 con `default-action accept` |
| CHK-12 | C | Dirección resuelta por la red conectada de una interfaz con dominio conocido |
| CHK-13 | C | VTI del ASA (`tunnel destination` + `tunnel protection ipsec`) |
| CHK-14 | C | NX-OS completo sin `end`; `feature telnet` |
| CHK-15 | C | MG-01 inferido (media) en IOS clásico sin `transport input`, con configuración completa |
| CHK-16 / ROB-04 | P | Interfaces y campos de la configuración reemplazada se eliminan; el estado administrativo no se infiere (Z-13) |
| CHK-17 | C | RT-03 no compara tramos de tránsito |
| ROB-05 | C | `;` del nombre de archivo se reemplaza por `_` |
| ROB-06 | C | Filas con columnas corridas se omiten y se cuentan |
| ROB-15 | C | BOM en medio del texto |

### Medios (57)

| ID | Estado | Corrección |
|---|---|---|
| B-01 | C | `priv [aes-128\|aes 128\|des] <llave> localizedkey`; tokens nuevos que se saltan |
| B-02 | C | Sin candidatos en texto libre ni banners; palabras nuevas que no son valor; llaves públicas; mayúscula inicial; forma de palabra común = advertencia |
| B-03 | C | Reglas nuevas (ver CHANGELOG); reglas de Cisco sin distinguir mayúsculas |
| B-04 | C | Asteriscos no son candidatos |
| P-01 | C | Búsqueda lineal por índice de palabras |
| C-01, C-02 | C | `ERROR` sin traza; enlaces y uniones en `export/`/`local_only/` |
| CIS-6 | C | Sin `truncated` con filtro de protocolo o `\|` |
| CIS-8 | C | Tokens después de `neighbors` |
| CIS-9 | C | Subcomando después de la interfaz |
| CIS-10, CIS-11 | C | `show vrf` y LLDP detail de NX-OS |
| CIS-13, CIS-14 | C | `Interface ID`; LSA tipo 4 |
| CIS-15, CIS-16 | C | ECMP `is directly connected`; vecino dinámico `*` |
| CIS-17 a CIS-19 | C | Modelo del ISR G2; serie y motivo de reinicio de NX-OS; IOS 12.x |
| CIS-20 | C | Líneas de guiones y `--` |
| CIS-21 | C | CLISH usa los parsers de lina |
| CIS-22 | C | Tablas breves de CDP/LLDP de IOS y `show ip ospf interface brief` |
| CIS-23 | C | `Translated (PAT):` |
| OTR-6 | C | Prefijo `@N` |
| OTR-8 | C | ECMP con `[AD/métrica]` |
| OTR-10 | C | LLDP de EdgeOS en tabla |
| OTR-11 | C | `inet A --> B` |
| OTR-12 | C | `config.xml` suelto: hostname, plataforma, interfaces, gestión, NAT, reglas, alias |
| OTR-13 | C | Prompt `!(...)` |
| OTR-14 a OTR-16 | C | Tablas y `detail` de RouterOS; claves con punto de RouterOS 7 |
| OTR-17 | C | Dirección propia `local` |
| OTR-19 | C | Encabezado repetido |
| OTR-22 | C | Errores de RouterOS; `<SAFE>`; prompt dentro de un menú |
| OTR-23 | C | Rutas estáticas y NAT desde `show configuration commands` |
| OTR-26 | C | Parser de `/export` (archivo `.rsc` o comando), sin escribirlo en `configs_sanitized` (Z-08) |
| CHK-18 | C | Expresión con retrocesos literales corregida (`\bntp\b`); evidencia de HA-01 simple |
| CHK-19 | C | `status_ref` de `show ip interface brief` |
| CHK-20 | C | Evidencia de FTD en la primera ACE; FW-09 en la línea `Default Action` |
| CHK-21 | C | Confianza por fuente; sin `mixta` |
| CHK-22 | C | `.` inicial de `show clock` |
| CHK-23 | C | Encabezado de `--zones` validado |
| CHK-24 | C | zone-policy con zona local |
| CHK-25 | C | Par de respaldo de un crypto map |
| CHK-26 | C | Reinicio administrativo de BGP no es inestabilidad |
| CHK-27 | C | Zonas distintas con dominio desconocido: FW-04/FW-06 con la severidad menor |
| CHK-28 | C | NAT de destino hacia EXTERNAL |
| ROB-07 | C | Pares sustitutos; `main` sin traza; limpieza de `export/` |
| ROB-08, ROB-09 | C | Caracteres de control; variantes ANSI |
| ROB-10, ROB-11 | C | Prompts sin forma de comando |
| ROB-12 | C | Tabla de una columna y cuadro de texto |
| ROB-13 | P | De cuadrático a casi lineal (108 000 caracteres: 4 s); tope de 20 000 coincidencias por regla y línea (Z-04) |
| ROB-14 | P | CR solo con un LF final; un CR suelto en un archivo LF sigue siendo sobrescritura (Z-15) |
| ROB-16 | C | Repetidos dentro de una captura |

### Bajos (20)

| ID | Estado | Corrección |
|---|---|---|
| C-03 | C | `--logo` inexistente: error; no PNG: advertencia |
| C-04 | C | Valores negativos y `--max-file-mb 0`: error |
| C-05 | C | Nombres reservados de Windows con `_` |
| C-06 | P | Las pruebas usan `fs_path`; no se volvió a correr la suite desde una ruta de más de 260 caracteres |
| C-07 | D | Exención documentada en `LEEME_USO.md` (sin cambio de código) |
| C-08 | P | El dominio se quita solo si tiene forma de dominio; los hostnames con espacio o tabulador siguen usando la primera palabra y no se registra el conflicto |
| CIS-24, CIS-25, CIS-26 | C | `Port 1`; edad del ARP, error `does not exist`, ruta `V`; objeto sin fila repetida |
| OTR-18 | C | Cualquier estado; separador correcto con `;` en el comentario (Z-14) |
| OTR-20 | C | `BOARD` por columna |
| OTR-24 / ROB-17 | C | Delimitador `;` o tabulador |
| OTR-25 | C | WireGuard IPv6, `nat ... all`, `laggport`, `vlan` |
| CHK-29, CHK-30, CHK-31 | C | Umbral 0; `ntp peer`; unidades sin repetir |
| ROB-18, ROB-19, ROB-20, ROB-21 | C | `inf`/`1e999` y celdas enormes; `--input` dentro de `--output`; uniones no se siguen; `\binN` |

Además, de las observaciones del auditor que no contó como bug:
- 2WAY contra DR/BDR genera ST-01;
- FW-02 no cuenta reglas inactivas;
- MG-11 queda «no evaluada» con una zona horaria desconocida.

## 3. Lo que no queda completo y por qué

- **CHK-16 / ROB-04: estado administrativo.** Los residuos de la configuración reemplazada ya no sobreviven. Los arneses `m09` y `m15` esperan además `admin_status=up` para una interfaz sin `shutdown`. Una captura única de esa misma configuración también da vacío: el script no infiere el estado desde la configuración, porque el valor por defecto depende del tipo de interfaz y de la plataforma (Z-13).
- **ROB-13: líneas patológicas.** El costo ya no crece con el cuadrado. Una regla redacta como máximo 20 000 valores por línea; si quedan más, el autochequeo detiene la corrida (código 3), así que nunca hay fuga.
- **ROB-14: CR suelto.** Un archivo con CR solo y un LF al final ya se divide por CR. Un único CR suelto dentro de un archivo LF (`e07`) se sigue tratando como sobrescritura de la terminal. Dividir ahí rompería la correspondencia línea N = línea N, y es la misma regla que protege los paginadores (Z-15).
- **C-06: rutas largas.** Las pruebas usan `fs_path`, pero no se volvieron a correr desde una ruta de más de 260 caracteres.
- **C-07: seudónimos.** La exención es a propósito; quedó documentada.
- **C-08: hostname con espacio.** Un hostname con espacio o tabulador no es válido en IOS. No se cambió la regla de la primera palabra, ni se agregó el aviso de conflicto en `files.csv`.
- **Expectativas que chocan entre revisores del auditor:**
  - ROB-05 pide que `;` no rompa las referencias, y `a07` espera conservar `;` en el nombre del archivo. Se priorizó ROB-05.
  - OTR-18 pide aceptar estados como `ticketed` o `maintenance` en `router.db`, y `d01` espera rechazar `maybe`. Se priorizó OTR-18, que es el bug numerado.

## 4. Cambios de comportamiento que el usuario nota

- En `commands.csv`, lo tecleado en modo configuración aparece como `<verbo> <comando de configuración omitido>`.
- `files.csv` ya no repite el texto de los comandos que modifican el equipo; solo da sus líneas.
- Con `--include-raw`, los bloques de comandos que muestran secretos quedan omitidos, con su motivo.
- Un secreto reusado en otra parte (una descripción, un filtro) aparece redactado también ahí.
- Puede salir código 2 por un candidato con forma de palabra común en su posición; el detalle está en `local_only/run.log`.
- El ASA multicontexto da un equipo por contexto: `fw_contexto` en lugar de `fw`.
- Más verificaciones quedan «no evaluada» con una configuración parcial o filtrada, en lugar de afirmar una ausencia.

## 5. Archivos

| Archivo | Cambio |
|---|---|
| `netcap_parser.py` | 1.2.4 |
| `test_netcap_parser.py` | `TestV124`, rutas largas y expectativas actualizadas |
| `samples/inputs/26_v124_*`, `27_v124_*`, `28_v124_*` y `samples/expected/expected_results.json` | Muestras y valores esperados nuevos |
| `CHANGELOG.md`, `ESPECIFICACION_v1.2.4.md`, `LEEME_USO.md`, `SUPUESTOS.md` (sección Z) | Documentación |
| `selftest_output.txt` | Salida del selftest de la 1.2.4 |
| `netcap_parser_1.2.4.zip` | Script, pruebas, muestras, fixtures y documentación, sin datos de clientes |
